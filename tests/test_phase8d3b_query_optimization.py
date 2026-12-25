"""Focused tests for Phase 8D.3B: consolidated database query optimization."""

from __future__ import annotations

import ast
import base64
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

from agents.decision_intelligence import DecisionIntelligenceAgent
from decision.contracts import (
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)
from feedback.admin import bootstrap_default_org_analysts
from feedback.models import (
    Action,
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    EvaluationBasis,
    FindingAssessment,
    FindingDisposition,
    report_fingerprint,
)
from feedback.reviews import ReviewService, ReviewState
from feedback.service import FeedbackService
from feedback.store import FeedbackStore
from policy.models import (
    DEFAULT_ORG_ID,
    OrganizationPolicy,
    PolicyStatus,
    build_default_policy,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
API_MAIN_PATH = REPO_ROOT / "api" / "main.py"
HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)


class _SqlTracer:
    """Record SQL statements executed on one SQLite connection."""

    def __init__(self, store: FeedbackStore) -> None:
        self._store = store
        self.statements: list[str] = []

    def __enter__(self) -> "_SqlTracer":
        self.statements.clear()
        self._store._connection.set_trace_callback(self.statements.append)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._store._connection.set_trace_callback(None)

    @property
    def write_transactions(self) -> list[str]:
        return [
            stmt for stmt in self.statements
            if stmt.strip().upper().startswith("BEGIN IMMEDIATE")
        ]


def _make_record(
    decision_id: str,
    *,
    timestamp: datetime = NOW,
    investigation_id: str | None = None,
    policy: OrganizationPolicy | None = None,
) -> DecisionAuditRecord:
    inv_id = investigation_id or f"investigation-{decision_id}"
    evidence = EvidenceItem(
        evidence_id=f"ev-{decision_id}",
        kind=EvidenceKind.OBSERVED,
        value="custom_beacon.exe --c2",
        source_id="source:edr",
        source_name="EDR telemetry",
        provenance={
            "category": "endpoint_telemetry",
            "field_path": "process.command_line",
            "source": {"status": "observed", "value": "source:edr"},
        },
        relevance="Test evidence for Phase 8D.3B.",
    )
    finding = AgentFinding(
        finding_id=f"finding-{decision_id}",
        statement="Observed suspicious command line.",
        status=FindingStatus.SUPPORTED,
        evidence_ids=(evidence.evidence_id,),
        attributes={"decision_target": "threat_activity"},
    )
    threat = AgentReport(
        investigation_id=inv_id,
        agent_id="threat_intelligence",
        agent_version="test",
        timestamp=timestamp,
        status=ReportStatus.COMPLETED,
        findings=(finding,),
        evidence=(evidence,),
    )
    context_report = AgentReport(
        investigation_id=inv_id,
        agent_id="context_analysis",
        agent_version="test",
        timestamp=timestamp,
        status=ReportStatus.COMPLETED,
        findings=(
            AgentFinding(
                finding_id=f"ctx-{decision_id}",
                statement="Context finding.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(evidence.evidence_id,),
            ),
        ),
        evidence=(evidence,),
    )
    risk_report = AgentReport(
        investigation_id=inv_id,
        agent_id="risk_assessment",
        agent_version="test",
        timestamp=timestamp,
        status=ReportStatus.INSUFFICIENT_INFORMATION,
        metadata={"risk_assessment": {"priority": "unassessed", "risk_index": None}},
    )
    context = InvestigationContext(
        investigation_id=inv_id,
        alert_id=f"alert-{decision_id}",
        evidence=(evidence,),
    )
    source_reports = (threat, context_report, risk_report)
    decision = DecisionIntelligenceAgent().decide(
        context,
        source_reports,
        timestamp=timestamp,
        policy=policy,
    )
    return DecisionAuditRecord(
        decision_id=decision_id,
        created_at=timestamp,
        context=context,
        source_reports=source_reports,
        decision_report=decision,
    )


def _seed_store(
    store: FeedbackStore,
    count: int,
    *,
    org_id: str = DEFAULT_ORG_ID,
    now: datetime = NOW,
) -> list[DecisionAuditRecord]:
    if org_id != DEFAULT_ORG_ID and store.get_organization(org_id) is None:
        store.create_organization(org_id, name=f"Org {org_id}", status="active")
    scoped = store.for_organization(org_id)
    reviews = ReviewService(scoped)
    records: list[DecisionAuditRecord] = []
    for idx in range(count):
        rec = _make_record(
            f"dec-{idx:03d}",
            timestamp=now - timedelta(minutes=count - idx),
        )
        scoped.record_decision(rec)
        reviews.ensure_review(rec, now=now)
        records.append(rec)
    return records


class TestStoreBatchingAndIsolation(unittest.TestCase):
    """F-05, F-09: batched list/lookup queries, integrity checks, and tenant isolation."""

    def test_list_decisions_and_reviews_eliminate_n_plus_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "batch.sqlite3"
            with FeedbackStore(db_path) as store:
                _seed_store(store, 15)
                scoped = store.for_organization(DEFAULT_ORG_ID)

                with _SqlTracer(store) as tracer:
                    page, total = scoped.list_decisions(limit=10, offset=0)
                self.assertEqual(total, 15)
                self.assertEqual(len(page), 10)
                self.assertEqual(len(tracer.statements), 2)

                with _SqlTracer(store) as tracer:
                    all_records = scoped.list_all_decisions()
                self.assertEqual(len(all_records), 15)
                self.assertEqual(len(tracer.statements), 1)

                with _SqlTracer(store) as tracer:
                    reviews = scoped.list_reviews()
                self.assertEqual(len(reviews), 15)
                self.assertEqual(len(tracer.statements), 1)

                with _SqlTracer(store) as tracer:
                    found = scoped.find_decisions_by_investigation(
                        "investigation-dec-007"
                    )
                self.assertEqual([item.decision_id for item in found], ["dec-007"])
                self.assertEqual(len(tracer.statements), 1)

    def test_batched_helpers_enforce_tenant_isolation_and_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "iso.sqlite3"
            with FeedbackStore(db_path) as store:
                store.create_organization("org-b", name="Org B", status="active")
                rec_a = _make_record("shared-id", investigation_id="inv-a")
                rec_b = _make_record(
                    "shared-id",
                    investigation_id="inv-b",
                    policy=build_default_policy(organization_id="org-b"),
                )
                scoped_a = store.for_organization(DEFAULT_ORG_ID)
                scoped_b = store.for_organization("org-b")
                scoped_a.record_decision(rec_a)
                scoped_b.record_decision(rec_b)
                ReviewService(scoped_a).ensure_review(rec_a, now=NOW)
                ReviewService(scoped_b).ensure_review(rec_b, now=NOW)

                dec_map_a = scoped_a.get_decisions_by_ids(("shared-id",))
                dec_map_b = scoped_b.get_decisions_by_ids(("shared-id",))
                self.assertEqual(dec_map_a["shared-id"].context.investigation_id, "inv-a")
                self.assertEqual(dec_map_b["shared-id"].context.investigation_id, "inv-b")

                self.assertEqual(
                    scoped_a.find_decisions_by_investigation("inv-b"), ()
                )
                self.assertEqual(
                    [r.context.investigation_id for r in scoped_b.find_decisions_by_investigation("inv-b")],
                    ["inv-b"],
                )

                rev_map_a = scoped_a.get_reviews_by_ids(("shared-id",))
                rev_map_b = scoped_b.get_reviews_by_ids(("shared-id",))
                self.assertEqual(rev_map_a["shared-id"]["investigation_id"], "inv-a")
                self.assertEqual(rev_map_b["shared-id"]["investigation_id"], "inv-b")

                # Tampered record must still fail SHA-256 integrity verification.
                store._connection.execute(
                    "UPDATE decision_audit SET content_hash = 'tampered' "
                    "WHERE organization_id = ? AND decision_id = ?",
                    ("org-b", "shared-id"),
                )
                with self.assertRaisesRegex(ValueError, "integrity check failed"):
                    scoped_b.list_decisions(limit=10, offset=0)
                with self.assertRaisesRegex(ValueError, "integrity check failed"):
                    scoped_b.find_decisions_by_investigation("inv-b")
                # Org A remains unaffected.
                self.assertEqual(len(scoped_a.list_all_decisions()), 1)

    def test_empty_batch_lookups_issue_zero_queries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "empty.sqlite3") as store:
                scoped = store.for_organization(DEFAULT_ORG_ID)
                with _SqlTracer(store) as tracer:
                    self.assertEqual(scoped.get_decisions_by_ids(()), {})
                    self.assertEqual(scoped.get_reviews_by_ids(()), {})
                    self.assertEqual(scoped.feedback_bundle_by_decisions(()), ({}, {}))
                    self.assertEqual(scoped.existing_notification_dedupe_keys(()), set())
                self.assertEqual(tracer.statements, [])

    def test_schema_version_matches_current(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "ver.sqlite3") as store:
                version = store._connection.execute("PRAGMA user_version").fetchone()[0]
                self.assertEqual(version, 6)


class TestReviewAndFeedbackOptimizations(unittest.TestCase):
    """F-01, F-02, F-08, F-10, F-12, F-13: write avoidance, reuse, and consistency."""

    def test_process_time_events_read_only_when_clean_and_writes_when_expired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "time.sqlite3") as store:
                bootstrap_default_org_analysts(
                    store,
                    {
                        "mgr-1": {"password": "manager-password", "role": "review_manager"},
                        "rev-1": {"password": "reviewer-password", "role": "reviewer"},
                    },
                )
                records = _seed_store(store, 10, now=NOW)
                svc = ReviewService(store.for_organization(DEFAULT_ORG_ID))

                # Warm DB, nothing due/expired: zero BEGIN IMMEDIATE.
                with _SqlTracer(store) as tracer:
                    svc.process_time_events(now=NOW + timedelta(minutes=5))
                self.assertEqual(tracer.write_transactions, [])

                # Expire two reviews and confirm manager directory is read once (F-13).
                past_due = (NOW - timedelta(hours=10)).isoformat().replace("+00:00", "Z")
                past_exp = (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
                for rec in records[:2]:
                    review = store.get_review(rec.decision_id)
                    review["due_at"] = past_due
                    review["expires_at"] = past_exp
                    with store.transaction():
                        store.update_review(rec.decision_id, review)

                with mock.patch.object(
                    store,
                    "list_analysts_for_org",
                    wraps=store.list_analysts_for_org,
                ) as mock_analysts:
                    with _SqlTracer(store) as tracer:
                        svc.process_time_events(now=NOW)
                self.assertEqual(len(tracer.write_transactions), 1)
                # Once in pre-check + once authoritatively inside BEGIN IMMEDIATE (F-13, F-8D4-01).
                self.assertEqual(mock_analysts.call_count, 2)
                self.assertEqual(
                    store.get_review(records[0].decision_id)["status"],
                    ReviewState.EXPIRED.value,
                )
                self.assertEqual(
                    store.get_review(records[1].decision_id)["status"],
                    ReviewState.EXPIRED.value,
                )

                # Subsequent sweep after expiry + notifications persisted: zero BEGIN IMMEDIATE.
                with _SqlTracer(store) as tracer:
                    svc.process_time_events(now=NOW)
                self.assertEqual(tracer.write_transactions, [])

    def test_custom_policy_expiring_notice_window_still_triggers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "policy_notice.sqlite3") as store:
                bootstrap_default_org_analysts(
                    store,
                    {"mgr-1": {"password": "manager-password", "role": "review_manager"}},
                )
                store.create_organization("org-custom", name="Custom Org", status="active")
                store.create_analyst_for_org(
                    "org-custom",
                    "mgr-custom",
                    "review_manager",
                    "00" * 16,
                    "11" * 32,
                    NOW.isoformat(),
                    enabled=True,
                )
                base = build_default_policy(organization_id="org-custom")
                from dataclasses import replace

                custom_policy = replace(
                    base,
                    version=1,
                    status=PolicyStatus.ACTIVE,
                    effective_from=NOW - timedelta(days=1),
                    created_at=NOW - timedelta(days=1),
                    review=replace(
                        base.review,
                        due_hours=12,
                        expiry_hours=96,
                        expiring_notice_hours=48,
                    ),
                    content_hash="",
                ).with_computed_hash()
                store.save_policy_for_org("org-custom", custom_policy)

                scoped = store.for_organization("org-custom")
                rec = _make_record("cust-1", timestamp=NOW, policy=custom_policy)
                scoped.record_decision(rec)
                svc = ReviewService(scoped)
                svc.ensure_review(rec, now=NOW)

                # At +55h, remaining is 41h (> default 24h, <= custom 48h).
                check_time = NOW + timedelta(hours=55)
                with _SqlTracer(store) as tracer:
                    svc.process_time_events(now=check_time)
                self.assertEqual(len(tracer.write_transactions), 1)
                notices = scoped.list_notifications("mgr-custom")
                self.assertTrue(
                    any(n["event"] == "review_expiring" for n in notices)
                )

    def test_ensure_review_and_project_challenge_resolutions_reuse_preloaded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "reuse.sqlite3") as store:
                rec = _seed_store(store, 1, now=NOW)[0]
                scoped = store.for_organization(DEFAULT_ORG_ID)
                existing = scoped.get_review(rec.decision_id)
                svc = ReviewService(scoped)
                fb_svc = FeedbackService(scoped)

                with _SqlTracer(store) as tracer:
                    result = svc.ensure_review(
                        rec,
                        now=NOW,
                        existing_review=existing,
                        feedback_rows=(),
                    )
                self.assertEqual(tracer.write_transactions, [])
                self.assertEqual(tracer.statements, [])
                self.assertEqual(result["decision_id"], rec.decision_id)

                with _SqlTracer(store) as tracer:
                    proj = fb_svc.project_challenge_resolutions(
                        rec.decision_id, decision=rec, rows=()
                    )
                self.assertEqual(tracer.statements, [])
                self.assertEqual(proj["decision_id"], rec.decision_id)

                with self.assertRaisesRegex(ValueError, "does not match"):
                    fb_svc.project_challenge_resolutions(
                        "other-id", decision=rec, rows=()
                    )

    def test_feedback_projection_bulk_reads_and_single_rows_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with FeedbackStore(Path(tmp) / "fb_opt.sqlite3") as store:
                rec = _make_record("fb-dec-1", timestamp=NOW)
                scoped = store.for_organization(DEFAULT_ORG_ID)
                scoped.record_decision(rec)
                fb_svc = FeedbackService(scoped)

                threat_report = rec.source_reports[0]
                context_report = rec.source_reports[1]
                event = AnalystFeedbackEvent(
                    feedback_id="fb-1",
                    idempotency_key="idem-fb-1",
                    decision_id=rec.decision_id,
                    analyst_id="rev-1",
                    recorded_at=NOW + timedelta(minutes=1),
                    action=Action.APPROVE,
                    selected_action="retain_for_monitoring",
                    rationale="Upheld findings for two agents.",
                    finding_assessments=(
                        FindingAssessment(
                            agent_id="threat_intelligence",
                            report_fingerprint=report_fingerprint(threat_report),
                            finding_id=threat_report.findings[0].finding_id,
                            disposition=FindingDisposition.UPHELD,
                            evidence_ids=(threat_report.evidence[0].evidence_id,),
                            evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
                            rationale="Observed command line confirmed.",
                        ),
                        FindingAssessment(
                            agent_id="context_analysis",
                            report_fingerprint=report_fingerprint(context_report),
                            finding_id=context_report.findings[0].finding_id,
                            disposition=FindingDisposition.UPHELD,
                            evidence_ids=(context_report.evidence[0].evidence_id,),
                            evaluation_basis=EvaluationBasis.CONTEXT_ACCURACY,
                            rationale="Context assessment confirmed.",
                        ),
                    ),
                )
                with mock.patch.object(
                    store,
                    "feedback_rows_for_org",
                    wraps=store.feedback_rows_for_org,
                ) as mock_fb_rows:
                    receipt = fb_svc.record_feedback(event)
                self.assertEqual(
                    receipt.updated_agents,
                    ("context_analysis", "threat_intelligence"),
                )
                # Once for projecting both affected agents (not once per agent).
                self.assertEqual(mock_fb_rows.call_count, 1)

                with mock.patch.object(
                    store,
                    "feedback_rows_for_org",
                    wraps=store.feedback_rows_for_org,
                ) as mock_fb_rows:
                    rebuilt = fb_svc.rebuild_reliability_projection(timestamp=NOW)
                self.assertEqual(mock_fb_rows.call_count, 1)
                self.assertEqual(rebuilt["threat_intelligence"].outcome_sum, 1.0)
                self.assertEqual(rebuilt["context_analysis"].outcome_sum, 1.0)

                with (
                    mock.patch.object(
                        store,
                        "list_projections_for_org",
                        wraps=store.list_projections_for_org,
                    ) as mock_list_proj,
                    mock.patch.object(
                        store,
                        "get_projection_for_org",
                        wraps=store.get_projection_for_org,
                    ) as mock_get_proj,
                ):
                    profiles = fb_svc.get_reliability_profiles()
                self.assertEqual(mock_list_proj.call_count, 1)
                self.assertEqual(mock_get_proj.call_count, 0)
                self.assertEqual(profiles["threat_intelligence"].sample_count, 1)
                self.assertEqual(profiles["context_analysis"].sample_count, 1)

    def test_history_route_does_not_call_get_review_detail_or_decision_payload(self) -> None:
        source = API_MAIN_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(API_MAIN_PATH))
        fn = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "get_review_history"
        )
        called_names = {
            node.func.id
            for node in ast.walk(fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertNotIn("get_review_detail", called_names)
        self.assertNotIn("_decision_payload", called_names)


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed in this environment")
class TestFastApiQueryCountBudgets(unittest.TestCase):
    """End-to-end API SQL budget, zero-write read path, expiry, and isolation checks."""

    def _auth_header(self, user: str, password: str, org_id: str | None = None) -> dict[str, str]:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        headers = {"Authorization": f"Basic {token}"}
        if org_id:
            headers["X-TrustSOC-Organization"] = org_id
        return headers

    def _trace_request(self, client, method: str, url: str, headers: dict[str, str]):
        statements: list[str] = []
        real_init = FeedbackStore.__init__

        def traced_init(store_self, *args, **kwargs):
            real_init(store_self, *args, **kwargs)
            store_self._connection.set_trace_callback(statements.append)

        with mock.patch.object(FeedbackStore, "__init__", traced_init):
            response = client.request(method, url, headers=headers)
        writes = [
            s for s in statements
            if s.strip().upper().startswith("BEGIN IMMEDIATE")
        ]
        return response, statements, writes

    def test_warm_read_budgets_and_no_linear_growth(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "budget.sqlite3"
            with FeedbackStore(db_path) as store:
                _seed_store(store, 10, now=datetime.now(timezone.utc))

            app = create_app(
                database_path=db_path,
                analyst_config={
                    "mgr-1": {"password": "manager-password", "role": "review_manager"},
                    "rev-1": {"password": "reviewer-password", "role": "reviewer"},
                },
            )
            client = TestClient(app)
            mgr_headers = self._auth_header("mgr-1", "manager-password")
            try:
                dec_10, stmts_dec_10, writes_dec_10 = self._trace_request(
                    client, "GET", "/decisions?limit=10&offset=0", mgr_headers
                )
                rev_10, stmts_rev_10, writes_rev_10 = self._trace_request(
                    client, "GET", "/reviews", mgr_headers
                )
                not_10, _, writes_not_10 = self._trace_request(
                    client, "GET", "/notifications", mgr_headers
                )
                self.assertEqual(dec_10.status_code, 200)
                self.assertEqual(rev_10.status_code, 200)
                self.assertEqual(not_10.status_code, 200)
                self.assertEqual(writes_dec_10, [])
                self.assertEqual(writes_rev_10, [])
                self.assertEqual(writes_not_10, [])
                self.assertLessEqual(len(stmts_dec_10), 6, stmts_dec_10)
                self.assertLessEqual(len(stmts_rev_10), 8, stmts_rev_10)

                # Grow org from 10 to 50 decisions; query counts must stay flat.
                with FeedbackStore(db_path) as store:
                    now = datetime.now(timezone.utc)
                    scoped = store.for_organization(DEFAULT_ORG_ID)
                    reviews = ReviewService(scoped)
                    for idx in range(10, 50):
                        rec = _make_record(
                            f"dec-{idx:03d}",
                            timestamp=now - timedelta(minutes=60 - idx),
                        )
                        scoped.record_decision(rec)
                        reviews.ensure_review(rec, now=now)

                dec_50, stmts_dec_50, writes_dec_50 = self._trace_request(
                    client, "GET", "/decisions?limit=10&offset=0", mgr_headers
                )
                rev_50, stmts_rev_50, writes_rev_50 = self._trace_request(
                    client, "GET", "/reviews", mgr_headers
                )
                self.assertEqual(dec_50.status_code, 200)
                self.assertEqual(dec_50.json()["total"], 50)
                self.assertEqual(rev_50.status_code, 200)
                self.assertEqual(rev_50.json()["total"], 50)
                self.assertEqual(writes_dec_50, [])
                self.assertEqual(writes_rev_50, [])
                self.assertLessEqual(len(stmts_dec_50), 6, stmts_dec_50)
                self.assertLessEqual(len(stmts_rev_50), 8, stmts_rev_50)
                self.assertEqual(len(stmts_dec_50), len(stmts_dec_10))
                self.assertEqual(len(stmts_rev_50), len(stmts_rev_10))

                # History endpoint must not touch decision_audit on warm DB.
                hist_resp, hist_stmts, hist_writes = self._trace_request(
                    client, "GET", "/reviews/dec-000/history", mgr_headers
                )
                self.assertEqual(hist_resp.status_code, 200)
                self.assertEqual(hist_writes, [])
                self.assertFalse(
                    any("decision_audit" in s for s in hist_stmts), hist_stmts
                )
            finally:
                client.close()

    def test_role_filtering_and_expiry_write_path_over_http(self) -> None:
        from api.main import create_app
        from fastapi.testclient import TestClient

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "role_exp.sqlite3"
            now = datetime.now(timezone.utc)
            with FeedbackStore(db_path) as store:
                records = _seed_store(store, 3, now=now)

            app = create_app(
                database_path=db_path,
                analyst_config={
                    "mgr-1": {"password": "manager-password", "role": "review_manager"},
                    "rev-1": {"password": "reviewer-password", "role": "reviewer"},
                    "rev-2": {"password": "reviewer-password-2", "role": "reviewer"},
                },
            )
            client = TestClient(app)
            mgr_headers = self._auth_header("mgr-1", "manager-password")
            rev1_headers = self._auth_header("rev-1", "reviewer-password")
            rev2_headers = self._auth_header("rev-2", "reviewer-password-2")
            try:
                assign = client.post(
                    f"/reviews/{records[0].decision_id}/assign",
                    headers=mgr_headers,
                    json={"analyst_id": "rev-1", "idempotency_key": "a-1"},
                )
                self.assertEqual(assign.status_code, 200)

                rev2_queue = client.get("/reviews", headers=rev2_headers)
                self.assertEqual(rev2_queue.status_code, 200)
                visible_ids = {r["decision_id"] for r in rev2_queue.json()["reviews"]}
                self.assertNotIn(records[0].decision_id, visible_ids)
                self.assertEqual(
                    client.get(
                        f"/reviews/{records[0].decision_id}/history",
                        headers=rev2_headers,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(
                        f"/reviews/{records[0].decision_id}/history",
                        headers=rev1_headers,
                    ).status_code,
                    200,
                )

                # Expire record 1 and confirm GET /reviews transitions it to EXPIRED.
                with FeedbackStore(db_path) as store:
                    review = store.get_review(records[1].decision_id)
                    review["due_at"] = (now - timedelta(hours=10)).isoformat().replace("+00:00", "Z")
                    review["expires_at"] = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
                    with store.transaction():
                        store.update_review(records[1].decision_id, review)

                exp_resp, _, exp_writes = self._trace_request(
                    client, "GET", "/reviews", mgr_headers
                )
                self.assertEqual(exp_resp.status_code, 200)
                self.assertEqual(len(exp_writes), 1)
                expired_item = next(
                    item for item in exp_resp.json()["reviews"]
                    if item["decision_id"] == records[1].decision_id
                )
                self.assertEqual(expired_item["status"], "EXPIRED")
            finally:
                client.close()


if __name__ == "__main__":
    unittest.main()
