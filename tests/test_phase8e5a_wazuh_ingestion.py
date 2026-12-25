"""Tests for TrustSOC Phase 8E.5A: Wazuh adapter, auth, idempotency, and durable jobs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from api.security import (  # noqa: E402
    IntegrationTokenAuthenticator,
    extract_integration_token,
)
from decision.contracts import (  # noqa: E402
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    InvestigationContext,
    ReportStatus,
    RetrievalServiceError,
    investigation_context_from_alert,
)
from feedback.models import DecisionAuditRecord  # noqa: E402
from feedback.store import CURRENT_SCHEMA_VERSION, FeedbackStore  # noqa: E402
from ingestion.adapters import AdapterError, WazuhAlertAdapter, normalize_event  # noqa: E402
from ingestion.jobs import (  # noqa: E402
    IngestionWorker,
    IngestionWorkerConfig,
    build_public_job_payload,
    canonical_event_from_storage_json,
    canonical_event_to_storage_json,
    classify_processing_error,
    compute_ingestion_idempotency_key,
    compute_retry_backoff_seconds,
    enqueue_canonical_alert_job,
)
from ingestion.models import NormalizedSeverity  # noqa: E402
from policy.models import DEFAULT_ORG_ID  # noqa: E402

try:
    from fastapi.testclient import TestClient  # noqa: E402
    from api.main import LocalWorkflowRunner, create_app  # noqa: E402

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


def sample_wazuh_alert(**overrides):
    base = {
        "timestamp": "2026-12-25T10:15:30.000+0000",
        "id": "1735121730.48291",
        "rule": {
            "level": 12,
            "description": "Multiple SSH authentication failures followed by success.",
            "id": "5712",
            "groups": ["syslog", "sshd", "authentication_failures"],
            "mitre": {
                "id": ["T1110", "T1078"],
                "tactic": ["Credential Access", "Initial Access"],
                "technique": ["Brute Force", "Valid Accounts"],
            },
        },
        "agent": {
            "id": "004",
            "name": "prod-bastion-01",
            "ip": "10.20.30.40",
        },
        "manager": {
            "name": "wazuh-mgr-01",
        },
        "decoder": {
            "name": "sshd",
        },
        "location": "/var/log/auth.log",
        "data": {
            "srcip": "198.51.100.77",
            "dstip": "10.20.30.40",
            "srcport": "51822",
            "dstport": "22",
            "protocol": "tcp",
            "srcuser": "admin",
        },
        "full_log": "sshd[1234]: Accepted password for admin from 198.51.100.77 port 51822 ssh2",
    }
    base.update(overrides)
    return base


def _fake_workflow_result(alert, *, organization_id=DEFAULT_ORG_ID, **_kwargs):
    wf_alert = alert.to_workflow_alert() if hasattr(alert, "to_workflow_alert") else dict(alert)
    ctx = investigation_context_from_alert(wf_alert, ())
    now = datetime.now(timezone.utc)
    ev = EvidenceItem(
        evidence_id=f"ev-{uuid4().hex[:8]}",
        kind=EvidenceKind.OBSERVED,
        value={"rule_id": wf_alert.get("security_event_context", {}).get("rule_id")},
        source_id="wazuh:wazuh-mgr-01",
        source_name="Wazuh manager",
        provenance={"category": "security_event_context", "field_path": "security_event_context.rule_id"},
        relevance="Test observed rule id",
    )
    threat = AgentReport(
        agent_id="threat_intelligence",
        agent_version="1.0.0",
        investigation_id=ctx.investigation_id,
        status=ReportStatus.COMPLETED,
        evidence=(ev,),
        timestamp=now,
    )
    context_rep = AgentReport(
        agent_id="context_analysis",
        agent_version="1.0.0",
        investigation_id=ctx.investigation_id,
        status=ReportStatus.COMPLETED,
        evidence=(ev,),
        timestamp=now,
    )
    risk = AgentReport(
        agent_id="risk_assessment",
        agent_version="1.0.0",
        investigation_id=ctx.investigation_id,
        status=ReportStatus.COMPLETED,
        evidence=(ev,),
        timestamp=now,
        metadata={"risk_assessment": {"priority": "medium", "risk_index": 45}},
    )
    decision = AgentReport(
        agent_id="decision_intelligence",
        agent_version="1.0.0",
        investigation_id=ctx.investigation_id,
        status=ReportStatus.COMPLETED,
        evidence=(ev,),
        timestamp=now,
        metadata={
            "decision": {
                "decision_status": "escalate",
                "human_review": {"required": True, "reasons": ["Test review"]},
                "recommended_action": {"action": "investigate_manually"},
            }
        },
    )
    return {
        "alert": wf_alert,
        "context": ctx,
        "specialist_reports": {
            "threat_intelligence": threat,
            "context_analysis": context_rep,
            "risk_assessment": risk,
        },
        "decision_report": decision,
    }


class TestWazuhAdapter(unittest.TestCase):
    def test_valid_wazuh_alert_normalization_and_metadata(self) -> None:
        alert = normalize_event(sample_wazuh_alert(), source_type="wazuh")
        self.assertEqual(alert.source_type, "wazuh")
        self.assertEqual(alert.source_system, "wazuh:wazuh-mgr-01")
        self.assertEqual(alert.event_id, "1735121730.48291")
        self.assertEqual(alert.rule_id, "5712")
        self.assertEqual(alert.severity_original, 12)
        self.assertIs(alert.severity_normalized, NormalizedSeverity.HIGH)
        self.assertEqual(alert.source_ip, "198.51.100.77")
        self.assertEqual(alert.destination_ip, "10.20.30.40")
        self.assertEqual(alert.source_port, 51822)
        self.assertEqual(alert.destination_port, 22)
        self.assertEqual(alert.protocol, "tcp")
        self.assertEqual(alert.host["name"], "prod-bastion-01")
        self.assertEqual(alert.host["agent_id"], "004")
        self.assertEqual(alert.host["ip"], "10.20.30.40")
        self.assertEqual(alert.user["username"], "admin")
        self.assertEqual(alert.source_metadata["manager_name"], "wazuh-mgr-01")
        self.assertEqual(alert.source_metadata["decoder_name"], "sshd")
        self.assertEqual(alert.source_metadata["location"], "/var/log/auth.log")
        self.assertIn("authentication_failures", alert.source_metadata["rule_groups"])

    def test_mitre_fields_stay_candidate_references_never_observed_evidence(self) -> None:
        alert = normalize_event(sample_wazuh_alert(), source_type="wazuh")
        mitre = alert.source_metadata["mitre_candidates"]
        self.assertEqual(mitre["ids"], ["T1110", "T1078"])
        self.assertEqual(mitre["tactics"], ["Credential Access", "Initial Access"])
        self.assertEqual(mitre["techniques"], ["Brute Force", "Valid Accounts"])
        self.assertEqual(mitre["kind"], "retrieved_reference")
        self.assertEqual(mitre["source_attribution"], "wazuh_rule_mitre_candidate")
        self.assertIs(mitre["treat_as_factual_evidence"], False)
        self.assertEqual(alert.evidence_references, ())

        # Verify downstream workflow alert & ContextAnalysisAgent do NOT promote MITRE IDs to observed evidence.
        wf_alert = alert.to_workflow_alert()
        self.assertNotIn("mitre", wf_alert.get("security_event_context", {}))
        self.assertNotIn("T1110", json.dumps(wf_alert.get("security_event_context", {})))
        ctx = investigation_context_from_alert(wf_alert, ())
        for ev in ctx.evidence:
            if ev.kind is EvidenceKind.OBSERVED:
                self.assertNotIn("T1110", json.dumps(ev.value))
                self.assertNotIn("T1078", json.dumps(ev.value))
        rep = ContextAnalysisAgent().analyze(ctx, ())
        for ev in rep.evidence:
            if ev.kind is EvidenceKind.OBSERVED:
                self.assertNotIn("T1110", json.dumps(ev.value))

    def test_missing_optional_fields_never_invent_severity_or_identity(self) -> None:
        minimal = {"rule": {"id": "100001", "description": "Custom minimal event"}}
        alert = normalize_event(minimal, source_type="wazuh")
        self.assertIsNone(alert.severity_normalized)
        self.assertIsNone(alert.severity_original)
        self.assertEqual(alert.user, {})
        self.assertIsNone(alert.source_ip)
        self.assertNotIn("mitre_candidates", alert.source_metadata)

    def test_malformed_inputs_and_oversized_log_truncation(self) -> None:
        with self.assertRaises(AdapterError):
            normalize_event("not-a-dict", source_type="wazuh")
        with self.assertRaises(AdapterError):
            normalize_event({"foo": "bar"}, source_type="wazuh")
        with self.assertRaises(AdapterError):
            normalize_event(
                sample_wazuh_alert(data={"srcip": "999.999.999.999"}),
                source_type="wazuh",
            )

        bad_level = normalize_event(
            sample_wazuh_alert(rule={"id": "5712", "level": 99}, agent={"name": "h1", "ip": "bad-ip"}),
            source_type="wazuh",
        )
        self.assertIs(bad_level.severity_normalized, NormalizedSeverity.UNKNOWN)
        self.assertIn("severity", bad_level.invalid_fields)
        self.assertNotIn("ip", bad_level.host)

        huge_log = "A" * 12000
        truncated = normalize_event(sample_wazuh_alert(full_log=huge_log), source_type="wazuh")
        self.assertIn("full_log", truncated.source_metadata["truncated_fields"])
        self.assertEqual(len(truncated.raw_event["full_log"]), 8192)

    def test_existing_adapters_remain_registered(self) -> None:
        siem = normalize_event({"event_id": "s1", "severity": "high"})
        self.assertEqual(siem.source_type, "generic_siem_json")
        self.assertIsInstance(WazuhAlertAdapter(), object)


class TestIntegrationTokenAuth(unittest.TestCase):
    def test_token_rotation_constant_time_and_extraction(self) -> None:
        auth = IntegrationTokenAuthenticator({
            "org-a": {"tokens": ["tok-old-1234567890abcdef", "tok-new-1234567890abcdef"], "integration_name": "wazuh-a"},
            "org-b": ["tok-b-1234567890abcdef"],
        })
        self.assertTrue(auth.configured)
        self.assertEqual(auth.authenticate("tok-old-1234567890abcdef"), ("org-a", "wazuh-a"))
        self.assertEqual(auth.authenticate("tok-new-1234567890abcdef"), ("org-a", "wazuh-a"))
        self.assertEqual(auth.authenticate("tok-b-1234567890abcdef"), ("org-b", "wazuh"))
        self.assertIsNone(auth.authenticate("tok-invalid-1234567890"))
        self.assertIsNone(auth.authenticate(""))
        self.assertIsNone(auth.authenticate(None))

        self.assertEqual(
            extract_integration_token({"x-trustsoc-token": "tok-abc"}),
            "tok-abc",
        )
        self.assertEqual(
            extract_integration_token({"authorization": "Bearer tok-bearer"}),
            "tok-bearer",
        )
        self.assertIsNone(extract_integration_token({"authorization": "Basic dXNlcjpwYXNz"}))

        with self.assertRaises(ValueError):
            IntegrationTokenAuthenticator({"org-a": ["too-short"]})


class TestSchemaMigrationAndIdempotency(unittest.TestCase):
    def test_v5_database_upgrades_cleanly_to_v6_preserving_existing_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "v5.sqlite3"
            # Build a real v5 DB without ingestion_jobs table.
            with FeedbackStore(db_path) as store:
                store._connection.execute("DROP TABLE ingestion_jobs")
                store._connection.execute("PRAGMA user_version = 5")
                store._connection.execute(
                    "INSERT INTO organizations (organization_id, name, status, created_at, updated_at) "
                    "VALUES ('org-legacy', 'Legacy Org', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
                )
            with FeedbackStore(db_path) as upgraded:
                version = upgraded._connection.execute("PRAGMA user_version").fetchone()[0]
                self.assertEqual(version, CURRENT_SCHEMA_VERSION)
                self.assertEqual(version, 6)
                org = upgraded.get_organization("org-legacy")
                self.assertIsNotNone(org)
                self.assertEqual(org["name"], "Legacy Org")
                tables = {
                    row[0]
                    for row in upgraded._connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                self.assertIn("ingestion_jobs", tables)

    def test_idempotency_distinguishes_events_and_handles_concurrent_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "idem.sqlite3"
            with FeedbackStore(db_path):
                pass

            a1 = normalize_event(sample_wazuh_alert(id="evt-1"), source_type="wazuh")
            a2 = normalize_event(sample_wazuh_alert(id="evt-2"), source_type="wazuh")
            self.assertNotEqual(
                compute_ingestion_idempotency_key("wazuh", a1),
                compute_ingestion_idempotency_key("wazuh", a2),
            )

            # Without event_id, payload fingerprint fallback is deterministic.
            p_raw = {"rule": {"id": "9001", "description": "Same"}, "agent": {"name": "h1"}}
            n1 = normalize_event(p_raw, source_type="wazuh")
            n2 = normalize_event(p_raw, source_type="wazuh")
            self.assertEqual(
                compute_ingestion_idempotency_key("wazuh", n1),
                compute_ingestion_idempotency_key("wazuh", n2),
            )

            # 8 concurrent threads submitting the exact same alert create exactly 1 job.
            results = []
            lock = threading.Lock()
            barrier = threading.Barrier(8)

            def submit_dup():
                barrier.wait()
                with FeedbackStore(db_path, initialize=False) as s:
                    job, created = enqueue_canonical_alert_job(
                        s.for_organization(DEFAULT_ORG_ID), a1, integration_name="wazuh"
                    )
                    with lock:
                        results.append((job["job_id"], created))

            threads = [threading.Thread(target=submit_dup) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(len(results), 8)
            self.assertEqual(sum(1 for _, created in results if created), 1)
            self.assertEqual(len({job_id for job_id, _ in results}), 1)


class TestDurableIngestionWorker(unittest.TestCase):
    def test_storage_roundtrip_and_public_projection_redacts_payload(self) -> None:
        alert = normalize_event(sample_wazuh_alert(), source_type="wazuh")
        raw = canonical_event_to_storage_json(alert)
        rebuilt = canonical_event_from_storage_json(raw)
        self.assertEqual(rebuilt.event_id, alert.event_id)
        self.assertEqual(rebuilt.source_metadata["mitre_candidates"]["ids"], ["T1110", "T1078"])

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "pub.sqlite3"
            with FeedbackStore(db_path) as store:
                job, _ = enqueue_canonical_alert_job(store.for_organization(DEFAULT_ORG_ID), alert)
                public = build_public_job_payload(job)
                self.assertNotIn("canonical_event_json", public)
                self.assertNotIn("payload_fingerprint", public)
                self.assertEqual(public["status"], "queued")

    def test_normal_completion_retry_dead_letter_and_permanent_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "jobs.sqlite3"
            with FeedbackStore(db_path) as store:
                scoped = store.for_organization(DEFAULT_ORG_ID)
                ok_job, _ = enqueue_canonical_alert_job(
                    scoped, normalize_event(sample_wazuh_alert(id="job-ok"), source_type="wazuh")
                )
                transient_job, _ = enqueue_canonical_alert_job(
                    scoped,
                    normalize_event(sample_wazuh_alert(id="job-tr"), source_type="wazuh"),
                    max_attempts=2,
                )
                perm_job, _ = enqueue_canonical_alert_job(
                    scoped, normalize_event(sample_wazuh_alert(id="job-perm"), source_type="wazuh")
                )

            now_holder = [datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)]
            attempts = {"job-tr": 0}

            def runner(*, alert, top_k, feedback_database_path, organization_id):
                if alert.event_id == "job-tr":
                    attempts["job-tr"] += 1
                    raise RetrievalServiceError("FAISS temporarily unavailable")
                if alert.event_id == "job-perm":
                    raise ValueError("Permanent invalid configuration")
                return _fake_workflow_result(alert, organization_id=organization_id)

            worker = IngestionWorker(
                db_path,
                runner,
                config=IngestionWorkerConfig(
                    concurrency=1,
                    max_attempts=2,
                    retry_base_seconds=5.0,
                    retry_max_seconds=30.0,
                ),
                clock=lambda: now_holder[0],
            )
            self.assertEqual(compute_retry_backoff_seconds(1, base_seconds=5.0, max_seconds=30.0), 5.0)
            self.assertEqual(compute_retry_backoff_seconds(4, base_seconds=5.0, max_seconds=30.0), 30.0)

            # 1) ok_job completes
            self.assertTrue(worker.process_one())
            # 2) transient_job attempt 1 -> retrying
            self.assertTrue(worker.process_one())
            # 3) perm_job -> failed immediately (not retried)
            self.assertTrue(worker.process_one())

            with FeedbackStore(db_path, initialize=False) as store:
                scoped = store.for_organization(DEFAULT_ORG_ID)
                self.assertEqual(scoped.get_ingestion_job(ok_job["job_id"])["status"], "completed")
                tr1 = scoped.get_ingestion_job(transient_job["job_id"])
                self.assertEqual(tr1["status"], "retrying")
                self.assertEqual(tr1["attempt_count"], 1)
                self.assertIsNotNone(tr1["next_attempt_at"])
                perm = scoped.get_ingestion_job(perm_job["job_id"])
                self.assertEqual(perm["status"], "failed")
                self.assertEqual(perm["attempt_count"], 1)

                # Not yet due for retry
                self.assertFalse(worker.process_one())

                # Advance clock past backoff -> attempt 2 exhausts retries -> dead_letter
                now_holder[0] = now_holder[0] + timedelta(seconds=10)
                self.assertTrue(worker.process_one())
                tr2 = scoped.get_ingestion_job(transient_job["job_id"])
                self.assertEqual(tr2["status"], "dead_letter")
                self.assertEqual(tr2["attempt_count"], 2)

                # Manual requeue resets cleanly
                requeued = scoped.requeue_ingestion_job(transient_job["job_id"])
                self.assertIsNotNone(requeued)
                self.assertEqual(requeued["status"], "queued")
                self.assertEqual(requeued["attempt_count"], 0)

    def test_lease_recovery_duplicate_claim_prevention_and_stale_worker_fencing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "lease.sqlite3"
            with FeedbackStore(db_path) as store:
                job, _ = enqueue_canonical_alert_job(
                    store.for_organization(DEFAULT_ORG_ID),
                    normalize_event(sample_wazuh_alert(id="evt-crash"), source_type="wazuh"),
                )
                base_time = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
                claimed_by_dead = store.claim_next_ingestion_job(
                    "dead-worker",
                    now_iso=base_time.isoformat().replace("+00:00", "Z"),
                    lease_expires_iso=(base_time + timedelta(seconds=30)).isoformat().replace("+00:00", "Z"),
                )
                self.assertIsNotNone(claimed_by_dead)

                # Active lease blocks second worker
                second = store.claim_next_ingestion_job(
                    "worker-2",
                    now_iso=(base_time + timedelta(seconds=10)).isoformat().replace("+00:00", "Z"),
                    lease_expires_iso=(base_time + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
                )
                self.assertIsNone(second)

                # Expired lease allows recovery by worker-2
                recovered = store.claim_next_ingestion_job(
                    "worker-2",
                    now_iso=(base_time + timedelta(seconds=31)).isoformat().replace("+00:00", "Z"),
                    lease_expires_iso=(base_time + timedelta(seconds=90)).isoformat().replace("+00:00", "Z"),
                )
                self.assertIsNotNone(recovered)
                self.assertEqual(recovered["locked_by"], "worker-2")
                self.assertEqual(recovered["attempt_count"], 2)

                # Stale dead-worker cannot overwrite worker-2's reclaimed job
                self.assertFalse(
                    store.complete_ingestion_job(
                        job["job_id"],
                        worker_id="dead-worker",
                        decision_id="stale-dec",
                        investigation_id="stale-inv",
                    )
                )
                self.assertTrue(
                    store.complete_ingestion_job(
                        job["job_id"],
                        worker_id="worker-2",
                        decision_id="good-dec",
                        investigation_id="good-inv",
                    )
                )

    def test_release_on_graceful_shutdown_and_parallel_independent_jobs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "parallel.sqlite3"
            with FeedbackStore(db_path) as store:
                scoped = store.for_organization(DEFAULT_ORG_ID)
                j1, _ = enqueue_canonical_alert_job(
                    scoped, normalize_event(sample_wazuh_alert(id="par-1"), source_type="wazuh")
                )
                j2, _ = enqueue_canonical_alert_job(
                    scoped, normalize_event(sample_wazuh_alert(id="par-2"), source_type="wazuh")
                )
                # Verify release_ingestion_job returns job to queued without burning an attempt.
                claimed = store.claim_next_ingestion_job(
                    "w-shutdown",
                    lease_expires_iso=(datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
                )
                self.assertIsNotNone(claimed)
                self.assertEqual(claimed["attempt_count"], 1)
                self.assertTrue(store.release_ingestion_job(claimed["job_id"], worker_id="w-shutdown"))
                after = scoped.get_ingestion_job(claimed["job_id"])
                self.assertEqual(after["status"], "queued")
                self.assertEqual(after["attempt_count"], 0)

            # Prove two independent jobs run CONCURRENTLY inside IngestionWorker using a Barrier(2).
            both_entered = threading.Barrier(2, timeout=5.0)
            concurrency_ok = []

            def concurrent_runner(*, alert, top_k, feedback_database_path, organization_id):
                both_entered.wait()
                concurrency_ok.append(alert.event_id)
                return _fake_workflow_result(alert, organization_id=organization_id)

            worker = IngestionWorker(
                db_path,
                concurrent_runner,
                config=IngestionWorkerConfig(concurrency=2, poll_interval_seconds=0.05),
            )
            worker.start()
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    with FeedbackStore(db_path, initialize=False) as check:
                        counts = check.ingestion_job_counts_for_org(DEFAULT_ORG_ID, source_type="wazuh")
                        if counts["completed"] == 2:
                            break
                    time.sleep(0.05)
                self.assertEqual(sorted(concurrency_ok), ["par-1", "par-2"])
                with FeedbackStore(db_path, initialize=False) as check:
                    counts = check.ingestion_job_counts_for_org(DEFAULT_ORG_ID, source_type="wazuh")
                    self.assertEqual(counts["completed"], 2)
                    self.assertEqual(counts["failed"], 0)
            finally:
                worker.stop(timeout=5.0)
                self.assertFalse(worker.is_running)

    def test_error_classification_bounds_diagnostics(self) -> None:
        is_tr, cat, msg = classify_processing_error(ValueError("x" * 1000))
        self.assertFalse(is_tr)
        self.assertEqual(cat, "permanent_validation_error")
        self.assertLessEqual(len(msg), 512)

        is_tr2, cat2, _ = classify_processing_error(sqlite3.OperationalError("database is locked"))
        self.assertTrue(is_tr2)
        self.assertEqual(cat2, "database_transient")


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed in this environment")
class TestWazuhFastApiEndpoints(unittest.TestCase):
    def test_wazuh_ingest_auth_idempotency_org_isolation_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "api.sqlite3"
            app = create_app(
                db_path,
                workflow_runner=_fake_workflow_result,
                analyst_config={"admin": {"password": "StrongAdminPassword1!", "role": "admin"}},
                wazuh_token_config={
                    DEFAULT_ORG_ID: ["wazuh-secret-token-1234567890", "wazuh-rotated-token-1234567890"],
                },
                ingestion_worker_config=IngestionWorkerConfig(enabled=False, concurrency=1),
            )
            with TestClient(app) as client:
                # Missing / invalid auth -> 401
                self.assertEqual(
                    client.post("/integrations/wazuh/alerts", json=sample_wazuh_alert()).status_code,
                    401,
                )
                self.assertEqual(
                    client.post(
                        "/integrations/wazuh/alerts",
                        headers={"X-TrustSOC-Token": "wrong-token"},
                        json=sample_wazuh_alert(),
                    ).status_code,
                    401,
                )
                # Cross-org mismatch -> 403
                self.assertEqual(
                    client.post(
                        "/integrations/wazuh/alerts",
                        headers={
                            "X-TrustSOC-Token": "wazuh-secret-token-1234567890",
                            "X-TrustSOC-Organization": "other-org",
                        },
                        json=sample_wazuh_alert(),
                    ).status_code,
                    403,
                )
                # Invalid content type -> 415
                self.assertEqual(
                    client.post(
                        "/integrations/wazuh/alerts",
                        headers={"X-TrustSOC-Token": "wazuh-secret-token-1234567890", "Content-Type": "text/plain"},
                        content="hello",
                    ).status_code,
                    415,
                )
                # Valid first ingest -> 202 Accepted
                r1 = client.post(
                    "/integrations/wazuh/alerts",
                    headers={"Authorization": "Bearer wazuh-secret-token-1234567890"},
                    json=sample_wazuh_alert(),
                )
                self.assertEqual(r1.status_code, 202)
                body1 = r1.json()
                self.assertEqual(body1["status"], "queued")
                self.assertFalse(body1["duplicate"])

                # Duplicate using rotated token -> 200 OK
                r2 = client.post(
                    "/integrations/wazuh/alerts",
                    headers={"X-TrustSOC-Token": "wazuh-rotated-token-1234567890"},
                    json=sample_wazuh_alert(),
                )
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r2.json()["job_id"], body1["job_id"])
                self.assertTrue(r2.json()["duplicate"])

                # Analyst status endpoint returns safe diagnostics without raw payload/token
                jobs_res = client.get(
                    "/integrations/wazuh/jobs",
                    auth=("admin", "StrongAdminPassword1!"),
                )
                self.assertEqual(jobs_res.status_code, 200)
                self.assertEqual(jobs_res.json()["total"], 1)
                self.assertNotIn("canonical_event_json", jobs_res.text)
                self.assertNotIn("wazuh-secret-token", jobs_res.text)


if __name__ == "__main__":
    unittest.main()
