"""Focused tests for the TrustSOC local FastAPI workflow."""

import base64
from datetime import datetime, timedelta, timezone
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from api.main import create_app  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
    RetrievalArtifactError,
    RetrievalEmbeddingError,
    RetrievalIndexError,
    RetrievalModelError,
)
from decision.provenance import build_sample_provenance  # noqa: E402
from feedback.models import (  # noqa: E402
    Action,
    AnalystFeedbackEvent,
    ChallengeResolution,
    ChallengeResolutionStatus,
    DecisionAuditRecord,
    report_fingerprint,
)
from feedback.reviews import ReviewService  # noqa: E402
from feedback.service import FeedbackService  # noqa: E402
from feedback.store import FeedbackStore  # noqa: E402
from scripts.run_trustsoc import run_full_workflow  # noqa: E402


class FakeThreatIntelAgent:
    def __init__(self, received_alerts):
        self.received_alerts = received_alerts

    def analyze_alert(self, alert, top_k=5):
        self.received_alerts.append(alert)
        return {
            "alert_id": alert["alert_id"],
            "agent": "Threat Intelligence Agent",
            "overall_assessment": "insufficient_information",
            "observed_telemetry": {
                "network_flow": alert.get("service", {}),
            },
            "evidence_provenance": alert.get("evidence_provenance", {}),
            "missing_context": [
                "endpoint_telemetry",
                "identity_telemetry",
                "asset_and_vulnerability_context",
                "security_event_context",
            ],
            "limitations": ["Retrieval candidates are reference-only."],
            "mitre_candidates": [
                {
                    "technique_id": "T1021",
                    "technique_name": "Remote Services",
                    "source": "MITRE ATT&CK",
                    "retrieval_status": "candidate_retrieved",
                    "retrieval_distance": 0.3,
                }
            ],
        }


class TrustSOCAPITests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "api.sqlite"
        self.received_alerts = []

        def workflow_runner(*, alert, top_k, feedback_database_path):
            return run_full_workflow(
                top_k=top_k,
                alert=alert,
                feedback_database_path=feedback_database_path,
                threat_agent=FakeThreatIntelAgent(self.received_alerts),
                context_agent=ContextAnalysisAgent(),
                risk_agent=RiskAssessmentAgent(),
                decision_agent=DecisionIntelligenceAgent(),
            )

        self.app = create_app(
            self.database_path,
            workflow_runner=workflow_runner,
            analyst_config={
                "analyst-1": {"password": "analyst-password", "role": "reviewer"},
                "analyst-2": {"password": "second-password", "role": "reviewer"},
                "manager-1": {"password": "manager-password", "role": "review_manager"},
            },
        )
        self.client = TestClient(self.app)
        self.client.headers["Authorization"] = "Basic " + base64.b64encode(
            b"analyst-1:analyst-password"
        ).decode("ascii")
        self.manager_client = TestClient(self.app)
        self.manager_client.headers["Authorization"] = "Basic " + base64.b64encode(
            b"manager-1:manager-password"
        ).decode("ascii")
        self.other_client = TestClient(self.app)
        self.other_client.headers["Authorization"] = "Basic " + base64.b64encode(
            b"analyst-2:second-password"
        ).decode("ascii")

    def tearDown(self):
        self.client.close()
        self.manager_client.close()
        self.other_client.close()
        self.temporary_directory.cleanup()

    @staticmethod
    def alert(alert_id="API-ALERT-1"):
        row = {"Destination Port": 443, "Total Fwd Packets": 10}
        return {
            "alert_id": alert_id,
            "evidence_provenance": build_sample_provenance(row),
            "service": {
                "destination_port": 443,
                "Label": "MUST_NOT_REACH_INFERENCE",
            },
            "flow": {"forward_packets": 10},
            "Label": "MUST_NOT_REACH_INFERENCE",
        }

    def submit_alert(self, alert_id="API-ALERT-1"):
        return self.client.post(
            "/alerts",
            json={"alert": self.alert(alert_id), "top_k": 3},
        )

    def test_health_and_reliability_profiles_use_feedback_store(self):
        health = self.client.get("/health")
        profiles = self.client.get("/reliability")

        self.assertEqual(health.status_code, 200)
        self.assertEqual(
            health.json(),
            {"status": "ok", "database": "available"},
        )
        self.assertEqual(profiles.status_code, 200)
        self.assertEqual(
            set(profiles.json()["agents"]),
            {
                "threat_intelligence",
                "context_analysis",
                "risk_assessment",
            },
        )
        self.assertTrue(all(
            profile["tier"] == "unrated"
            for profile in profiles.json()["agents"].values()
        ))

    def test_alert_executes_workflow_persists_auditable_decision_and_scrubs_labels(self):
        response = self.submit_alert()

        self.assertEqual(response.status_code, 201)
        result = response.json()
        self.assertEqual(result["investigation_id"], "API-ALERT-1")
        self.assertEqual(
            set(result["specialist_reports"]),
            {
                "threat_intelligence",
                "context_analysis",
                "risk_assessment",
            },
        )
        self.assertIn("confidence", result)
        self.assertIn("trust_weighted_consensus", result)
        self.assertIn("review_status", result)
        self.assertIn("provenance", result)
        self.assertEqual(
            set(result["report_fingerprints"]),
            {
                "threat_intelligence",
                "context_analysis",
                "risk_assessment",
                "decision_intelligence",
            },
        )
        self.assertNotIn("MUST_NOT_REACH_INFERENCE", json.dumps(result))
        self.assertNotIn("Label", json.dumps(self.received_alerts[0]))

        listing = self.client.get("/decisions")
        page = self.client.get("/decisions?limit=1&offset=1")
        by_decision_id = self.client.get(
            f"/decisions/{result['decision_id']}"
        )
        by_investigation_id = self.client.get(
            f"/decisions/{result['investigation_id']}"
        )

        self.assertEqual(by_decision_id.status_code, 200)
        self.assertEqual(by_investigation_id.status_code, 200)
        self.assertEqual(by_decision_id.json(), result)
        self.assertEqual(by_investigation_id.json(), result)
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["total"], 1)
        self.assertEqual(
            listing.json()["decisions"][0]["decision_id"],
            result["decision_id"],
        )
        self.assertEqual(listing.json()["decisions"][0]["review_status"],
                         result["review_status"]["status"])
        self.assertEqual(page.json()["total"], 1)
        self.assertEqual(page.json()["decisions"], [])

    def test_investigation_lookup_reports_ambiguous_decisions(self):
        first = self.submit_alert("API-REPEATED-ALERT")
        second = self.submit_alert("API-REPEATED-ALERT")

        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 201)
        response = self.client.get("/decisions/API-REPEATED-ALERT")

        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            set(response.json()["detail"]["decision_ids"]),
            {
                first.json()["decision_id"],
                second.json()["decision_id"],
            },
        )

    def test_feedback_validation_idempotency_and_corrections(self):
        decision_id = self._seed_required_unchallenged_decision("API-LEGACY-FB-1")
        assigned = self.manager_client.post(
            f"/reviews/{decision_id}/assign",
            json={"analyst_id": "analyst-1", "idempotency_key": "api-assign-1"},
        )
        started = self.client.post(
            f"/reviews/{decision_id}/start",
            json={"idempotency_key": "api-start-1"},
        )
        self.assertEqual(assigned.status_code, 200)
        self.assertEqual(started.status_code, 200)
        store = FeedbackStore(self.database_path)
        try:
            record = store.get_decision(decision_id)
        finally:
            store.close()
        report = next(
            item
            for item in record.source_reports
            if item.agent_id == "threat_intelligence"
        )
        finding = report.findings[0]
        assessment = {
            "agent_id": report.agent_id,
            "report_fingerprint": report_fingerprint(report),
            "finding_id": finding.finding_id,
            "disposition": "upheld",
            "evaluation_basis": "factual_accuracy",
            "rationale": "The cited telemetry matches the audited report.",
            "evidence_ids": list(finding.evidence_ids),
        }
        feedback = {
            "feedback_id": "api-feedback-1",
            "idempotency_key": "api-feedback-idempotency-1",
            "analyst_id": "analyst-1",
            "action": "approve",
            "rationale": "Reviewed against the stored evidence.",
            "selected_action": "retain_for_monitoring",
            "finding_assessments": [assessment],
        }

        invalid = {
            **feedback,
            "feedback_id": "api-feedback-invalid",
            "idempotency_key": "api-feedback-invalid-key",
            "finding_assessments": [{
                **assessment,
                "finding_id": "not-in-the-audited-report",
            }],
        }
        rejected = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json=invalid,
        )
        created = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json=feedback,
        )
        duplicate = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json=feedback,
        )
        conflicting_replay = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json={
                **feedback,
                "feedback_id": "api-feedback-conflicting-replay",
                "rationale": "Different content cannot reuse this key.",
            },
        )
        correction = {
            **feedback,
            "feedback_id": "api-feedback-correction",
            "idempotency_key": "api-feedback-correction-key",
            "action": "modify",
            "rationale": "Correction after further review.",
            "selected_action": "request_additional_evidence",
            "supersedes_feedback_id": "api-feedback-1",
            "revision": 1,
            "finding_assessments": [{
                **assessment,
                "disposition": "overturned",
            }],
        }
        self.manager_client.post(
            f"/reviews/{decision_id}/assign",
            json={"analyst_id": "analyst-1", "idempotency_key": "api-assign-correction"},
        )
        self.client.post(
            f"/reviews/{decision_id}/start",
            json={"idempotency_key": "api-start-correction"},
        )
        corrected = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json=correction,
        )
        self.manager_client.post(
            f"/reviews/{decision_id}/assign",
            json={"analyst_id": "analyst-1", "idempotency_key": "api-assign-evidence"},
        )
        self.client.post(
            f"/reviews/{decision_id}/start",
            json={"idempotency_key": "api-start-evidence"},
        )
        request_more_evidence = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json={
                "feedback_id": "api-feedback-request-evidence",
                "idempotency_key": "api-feedback-request-evidence-key",
                "analyst_id": "analyst-1",
                "action": "request_more_evidence",
                "rationale": "Endpoint process evidence is still needed.",
                "requested_evidence": ["endpoint process events"],
            },
        )
        awaiting_decision = self.client.get(f"/decisions/{decision_id}")
        self.manager_client.post(
            f"/reviews/{decision_id}/assign",
            json={"analyst_id": "analyst-1", "idempotency_key": "api-assign-reject"},
        )
        self.client.post(
            f"/reviews/{decision_id}/start",
            json={"idempotency_key": "api-start-reject"},
        )
        rejected_feedback = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json={
                "feedback_id": "api-feedback-reject",
                "idempotency_key": "api-feedback-reject-key",
                "analyst_id": "analyst-1",
                "action": "reject",
                "rationale": "The assessment should not be accepted.",
            },
        )
        reviewed_decision = self.client.get(f"/decisions/{decision_id}")
        listing = self.client.get("/decisions")

        self.assertEqual(rejected.status_code, 422)
        self.assertEqual(created.status_code, 201)
        self.assertFalse(created.json()["duplicate"])
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.json()["duplicate"])
        self.assertEqual(conflicting_replay.status_code, 409)
        self.assertEqual(corrected.status_code, 201)
        self.assertEqual(request_more_evidence.status_code, 201)
        self.assertEqual(
            awaiting_decision.json()["review_status"]["status"],
            "MORE_EVIDENCE_REQUESTED",
        )
        self.assertEqual(rejected_feedback.status_code, 201)
        self.assertEqual(
            reviewed_decision.json()["review_status"]["status"],
            "RESOLVED",
        )
        self.assertEqual(
            listing.json()["decisions"][0]["review_status"],
            "RESOLVED",
        )
        self.assertEqual(
            len(reviewed_decision.json()["feedback_events"]),
            4,
        )
        self.assertEqual(
            self.client.get("/reliability").json()["agents"]
            ["threat_intelligence"]["sample_count"],
            1,
        )

    def test_invalid_alert_and_unknown_decision_return_client_errors(self):
        invalid_alert = self.client.post(
            "/alerts",
            json={"alert": {"alert_id": " "}, "top_k": 0},
        )
        missing_decision = self.client.get("/decisions/does-not-exist")
        missing_feedback_decision = self.client.post(
            "/decisions/does-not-exist/feedback",
            json={
                "idempotency_key": "unknown-decision-feedback",
                "analyst_id": "analyst-1",
                "action": "reject",
                "rationale": "This decision does not exist.",
            },
        )

        self.assertEqual(invalid_alert.status_code, 422)
        self.assertEqual(missing_decision.status_code, 404)
        self.assertEqual(missing_feedback_decision.status_code, 404)

    def _seed_required_unchallenged_decision(self, decision_id: str) -> str:
        now = datetime.now(timezone.utc)
        ev_a = EvidenceItem(
            evidence_id=f"{decision_id}-ev-a",
            kind=EvidenceKind.OBSERVED,
            value={"command_line": "custom_beacon.exe --c2"},
            source_id="siem-a",
            source_name="SIEM",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "process.command_line",
                "source": {"status": "observed", "value": "siem-a"},
            },
            relevance="Observed command line.",
        )
        ev_b = EvidenceItem(
            evidence_id=f"{decision_id}-ev-b",
            kind=EvidenceKind.OBSERVED,
            value={"auth": "token_replay"},
            source_id="idp-b",
            source_name="IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "observed", "value": "idp-b"},
            },
            relevance="Observed IdP anomaly.",
        )
        ev_net = EvidenceItem(
            evidence_id=f"{decision_id}-ev-net",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="fw-c",
            source_name="Firewall",
            provenance={
                "category": "network_flow",
                "field_path": "flow.destination_port",
                "source": {"status": "observed", "value": "fw-c"},
            },
            relevance="Observed port.",
        )
        risk_evs = (
            EvidenceItem(
                evidence_id=f"{decision_id}-risk-sev",
                kind=EvidenceKind.OBSERVED,
                value="high",
                source_id="risk-s",
                source_name="Risk",
                provenance={"category": "security_event_context", "field_path": "alert.severity", "source": {"status": "observed", "value": "risk-s"}},
                relevance="High severity.",
            ),
            EvidenceItem(
                evidence_id=f"{decision_id}-risk-like",
                kind=EvidenceKind.OBSERVED,
                value=True,
                source_id="risk-l",
                source_name="Risk",
                provenance={"category": "security_event_context", "field_path": "security_event_context.exploitation_confirmed", "source": {"status": "observed", "value": "risk-l"}},
                relevance="Confirmed exploitation.",
            ),
            EvidenceItem(
                evidence_id=f"{decision_id}-risk-imp",
                kind=EvidenceKind.OBSERVED,
                value="critical",
                source_id="risk-i",
                source_name="Risk",
                provenance={"category": "asset_and_vulnerability_context", "field_path": "asset.criticality", "source": {"status": "observed", "value": "risk-i"}},
                relevance="Critical asset.",
            ),
        )
        inv_id = f"INV-{decision_id}"
        threat = AgentReport(
            investigation_id=inv_id,
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=now,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id=f"{decision_id}-claim-a",
                statement="Corroborated command execution claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(ev_a.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": f"{decision_id}-c1"},
            ),),
            evidence=(ev_a,),
        )
        ctx_report = AgentReport(
            investigation_id=inv_id,
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=now,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id=f"{decision_id}-claim-b",
                statement="Corroborated command execution claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(ev_b.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": f"{decision_id}-c1"},
            ),),
            evidence=(ev_b, ev_net),
        )
        risk = AgentReport(
            investigation_id=inv_id,
            agent_id="risk_assessment",
            agent_version="1.0.0",
            timestamp=now,
            status=ReportStatus.COMPLETED,
            findings=tuple(
                AgentFinding(
                    finding_id=f"{decision_id}-risk-{dim}",
                    statement=f"High {dim}.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(item.evidence_id,),
                )
                for dim, item in zip(("severity", "likelihood", "impact"), risk_evs)
            ),
            evidence=risk_evs,
            metadata={"risk_assessment": {
                "dimensions": {
                    dim: {"status": "assessed", "rating": 4, "evidence_ids": [item.evidence_id]}
                    for dim, item in zip(("severity", "likelihood", "impact"), risk_evs)
                },
                "risk_index": 64,
                "risk_index_method": "severity * likelihood * impact",
                "priority": "high",
                "risk_index_interpretation": "uncalibrated_ordinal_index",
            }},
        )
        ctx = InvestigationContext(
            investigation_id=inv_id,
            alert_id=inv_id,
            evidence=(ev_a, ev_b, ev_net, *risk_evs),
        )
        decision = DecisionIntelligenceAgent().decide(
            ctx, (threat, ctx_report, risk), timestamp=now,
        )
        record = DecisionAuditRecord(
            decision_id=decision_id,
            created_at=now,
            context=ctx,
            source_reports=(threat, ctx_report, risk),
            decision_report=decision,
        )
        store = FeedbackStore(self.database_path)
        try:
            FeedbackService(store).record_decision(record)
            ReviewService(store).ensure_review(record, now=now)
        finally:
            store.close()
        return decision_id

    def test_review_authorization_queue_notifications_and_persisted_history(self):
        decision_id = self._seed_required_unchallenged_decision("API-AUTH-REVIEW-1")
        unauthenticated = TestClient(self.app)
        self.assertEqual(unauthenticated.get("/reviews").status_code, 401)
        unauthenticated.close()

        forbidden_assignment = self.client.post(
            f"/reviews/{decision_id}/assign",
            json={"analyst_id": "analyst-1", "idempotency_key": "wrong-role"},
        )
        assigned = self.manager_client.post(
            f"/reviews/{decision_id}/assign",
            json={"analyst_id": "analyst-2", "idempotency_key": "review-api-assignment"},
        )
        queue = self.manager_client.get("/reviews")
        self.assertEqual(forbidden_assignment.status_code, 403)
        self.assertEqual(assigned.status_code, 200)
        self.assertEqual(queue.status_code, 200)
        self.assertTrue(any(item["decision_id"] == decision_id for item in queue.json()["reviews"]))

        unauthorized_start = self.client.post(
            f"/reviews/{decision_id}/start",
            json={"idempotency_key": "wrong-analyst-start"},
        )
        started = self.other_client.post(
            f"/reviews/{decision_id}/start",
            json={"idempotency_key": "review-api-start"},
        )
        assignment_notices = self.other_client.get("/notifications").json()["notifications"]
        assignment_notice = next(
            item for item in assignment_notices
            if item["event"] == "review_assigned" and item["decision_id"] == decision_id
        )
        self.assertEqual(unauthorized_start.status_code, 403)
        self.assertEqual(started.status_code, 200)
        self.assertEqual(assignment_notice["delivery_status"], "delivered")

        feedback = self.other_client.post(
            f"/reviews/{decision_id}/decision",
            json={
                "idempotency_key": "review-api-feedback",
                "analyst_id": "analyst-2",
                "action": "approve",
                "rationale": "Reviewed the persisted evidence.",
                "selected_action": "retain_for_monitoring",
            },
        )
        self.assertEqual(feedback.status_code, 201, feedback.text)
        self.assertEqual(feedback.json()["review"]["status"], "RESOLVED")

        detail = self.manager_client.get(f"/reviews/{decision_id}")
        history = self.manager_client.get(f"/reviews/{decision_id}/history")
        manager_notices = self.manager_client.get("/notifications").json()["notifications"]
        resolved_notice = next(
            item for item in manager_notices
            if item["event"] == "review_resolved" and item["decision_id"] == decision_id
        )
        marked = self.manager_client.post(
            f"/notifications/{resolved_notice['notification_id']}/read",
        )
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["history"][-1]["to_state"], "RESOLVED")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.json()["history"]), 5)
        self.assertEqual(marked.status_code, 200)
        self.assertEqual(
            next(item for item in self.manager_client.get("/notifications").json()["notifications"]
                 if item["notification_id"] == resolved_notice["notification_id"])["read_at"] is not None,
            True,
        )

    def test_explicit_source_format_is_normalized_before_four_agent_workflow(self):
        response = self.client.post(
            "/alerts",
            json={
                "source_type": "generic_siem_json",
                "payload": {
                    "alert_id": "SIEM-ALERT-1",
                    "timestamp": "2024-01-02T03:04:05Z",
                    "severity": "High",
                    "src_ip": "192.0.2.20",
                    "dst_port": 443,
                    "Label": "OFFLINE_ONLY",
                },
                "top_k": 2,
            },
        )

        self.assertEqual(response.status_code, 201, response.text)
        result = response.json()
        self.assertEqual(result["normalized_event"]["event_id"], "SIEM-ALERT-1")
        self.assertEqual(
            result["normalized_event"]["source_type"],
            "generic_siem_json",
        )
        self.assertEqual(
            set(result["specialist_reports"]),
            {
                "threat_intelligence",
                "context_analysis",
                "risk_assessment",
            },
        )
        self.assertNotIn("OFFLINE_ONLY", json.dumps(result))
        self.assertNotIn("OFFLINE_ONLY", json.dumps(self.received_alerts[-1]))

        unsupported = self.client.post(
            "/alerts",
            json={
                "source_type": "commercial_vendor",
                "payload": {"alert_id": "not-a-supported-format"},
            },
        )
        self.assertEqual(unsupported.status_code, 422)
        self.assertEqual(
            unsupported.json()["detail"]["code"],
            "unsupported_source_type",
        )

    def test_cicids_ground_truth_stays_out_of_persisted_runtime_decision(self):
        response = self.client.post(
            "/alerts",
            json={
                "source_type": "cicids2017",
                "payload": {
                    "record_id": "cicids-record-7",
                    "duplicate_group_id": "dup-7",
                    "source_file": "Tuesday.csv",
                    "source_row_number": 8,
                    "Destination Port": 443,
                    "Flow Duration": -4,
                    "Total Fwd Packets": 2,
                    "Label": "OFFLINE_GROUND_TRUTH",
                },
            },
        )

        self.assertEqual(response.status_code, 201, response.text)
        serialized = json.dumps(response.json())
        self.assertNotIn("OFFLINE_GROUND_TRUTH", serialized)
        self.assertNotIn('"Label"', serialized)
        self.assertEqual(
            response.json()["normalized_event"]["event_id"],
            "cicids-record-7",
        )
        self.assertEqual(
            response.json()["normalized_event"]["source_type"],
            "cicids2017",
        )
        self.assertNotIn(
            "OFFLINE_GROUND_TRUTH",
            json.dumps(self.received_alerts[-1]),
        )

    def test_get_decisions_and_review_detail_process_expired_reviews_before_response(self):
        decision = self.submit_alert("API-EXPIRY-1").json()
        decision_id = decision["decision_id"]
        past = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat().replace("+00:00", "Z")
        past_due = (datetime.now(timezone.utc) - timedelta(hours=80)).isoformat().replace("+00:00", "Z")
        store = FeedbackStore(self.database_path)
        try:
            review = store.get_review(decision_id)
            review["due_at"] = past_due
            review["expires_at"] = past
            with store.transaction():
                store.update_review(decision_id, review)
        finally:
            store.close()

        listing = self.client.get("/decisions")
        self.assertEqual(listing.status_code, 200)
        summary = next(
            item for item in listing.json()["decisions"]
            if item["decision_id"] == decision_id
        )
        self.assertEqual(summary["review_status"], "EXPIRED")

        decision_two = self.submit_alert("API-EXPIRY-2").json()
        decision_two_id = decision_two["decision_id"]
        store = FeedbackStore(self.database_path)
        try:
            review_two = store.get_review(decision_two_id)
            review_two["due_at"] = past_due
            review_two["expires_at"] = past
            with store.transaction():
                store.update_review(decision_two_id, review_two)
        finally:
            store.close()

        detail = self.manager_client.get(f"/reviews/{decision_two_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["review"]["status"], "EXPIRED")
        self.assertEqual(detail.json()["decision"]["review_status"]["status"], "EXPIRED")
        self.assertEqual(detail.json()["history"][-1]["to_state"], "EXPIRED")

    def test_not_required_decision_allows_authenticated_feedback_endpoint_not_review_decision(self):
        now = datetime.now(timezone.utc)
        ev_a = EvidenceItem(
            evidence_id="nr-ev-a",
            kind=EvidenceKind.OBSERVED,
            value={"event": "corroborated"},
            source_id="siem-a",
            source_name="SIEM",
            provenance={"category": "security_event_context", "field_path": "event_type",
                        "source": {"status": "observed", "value": "siem-a"}},
            relevance="Observed event.",
        )
        ev_b = EvidenceItem(
            evidence_id="nr-ev-b",
            kind=EvidenceKind.OBSERVED,
            value={"process": "custom_process.exe"},
            source_id="edr-b",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.name",
                        "source": {"status": "observed", "value": "edr-b"}},
            relevance="Observed process.",
        )
        risk_evs = tuple(
            EvidenceItem(
                evidence_id=f"nr-risk-{dim}",
                kind=EvidenceKind.OBSERVED,
                value=1,
                source_id=f"risk-{dim}",
                source_name="Risk",
                provenance={"category": "security_event_context", "field_path": f"risk.{dim}",
                            "source": {"status": "observed", "value": f"risk-{dim}"}},
                relevance="Low risk.",
            )
            for dim in ("severity", "likelihood", "impact")
        )
        threat = AgentReport(
            investigation_id="NR-1",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=now,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="nr-claim-a",
                statement="Corroborated synthetic claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(ev_a.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": "nr-c1"},
            ),),
            evidence=(ev_a,),
        )
        context_report = AgentReport(
            investigation_id="NR-1",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=now,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="nr-claim-b",
                statement="Corroborated synthetic claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(ev_b.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": "nr-c1"},
            ),),
            evidence=(ev_b,),
        )
        risk = AgentReport(
            investigation_id="NR-1",
            agent_id="risk_assessment",
            agent_version="1.0.0",
            timestamp=now,
            status=ReportStatus.COMPLETED,
            findings=tuple(
                AgentFinding(
                    finding_id=f"risk-{dim}",
                    statement=f"Low {dim}.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(item.evidence_id,),
                )
                for dim, item in zip(("severity", "likelihood", "impact"), risk_evs)
            ),
            evidence=risk_evs,
            metadata={"risk_assessment": {
                "dimensions": {
                    dim: {"status": "assessed", "rating": 1, "evidence_ids": [item.evidence_id]}
                    for dim, item in zip(("severity", "likelihood", "impact"), risk_evs)
                },
                "risk_index": 1,
                "risk_index_method": "severity * likelihood * impact",
                "priority": "low",
                "risk_index_interpretation": "uncalibrated_ordinal_index",
            }},
        )
        context = InvestigationContext(investigation_id="NR-1", alert_id="NR-1")
        decision = DecisionIntelligenceAgent().decide(
            context, (threat, context_report, risk), timestamp=now,
        )
        record = DecisionAuditRecord(
            decision_id="not-required-api",
            created_at=now,
            context=context,
            source_reports=(threat, context_report, risk),
            decision_report=decision,
        )
        store = FeedbackStore(self.database_path)
        try:
            FeedbackService(store).record_decision(record)
            ReviewService(store).ensure_review(record, now=now)
        finally:
            store.close()

        payload = {
            "feedback_id": "nr-feedback-1",
            "idempotency_key": "nr-feedback-key-1",
            "analyst_id": "analyst-1",
            "action": "approve",
            "rationale": "Voluntary post-decision audit.",
            "selected_action": "analyst_review_assessment",
            "finding_assessments": [{
                "agent_id": "threat_intelligence",
                "report_fingerprint": report_fingerprint(threat),
                "finding_id": "nr-claim-a",
                "disposition": "upheld",
                "evaluation_basis": "factual_accuracy",
                "rationale": "Verified.",
                "evidence_ids": [ev_a.evidence_id],
            }],
        }
        review_endpoint = self.client.post("/reviews/not-required-api/decision", json=payload)
        self.assertEqual(review_endpoint.status_code, 409)

        feedback_endpoint = self.client.post("/decisions/not-required-api/feedback", json=payload)
        self.assertEqual(feedback_endpoint.status_code, 201, feedback_endpoint.text)
        self.assertEqual(feedback_endpoint.json()["review_status"], "NOT_REQUIRED")
        self.assertEqual(feedback_endpoint.json()["feedback_id"], "nr-feedback-1")
        self.assertEqual(feedback_endpoint.json()["duplicate"], False)
        self.assertEqual(feedback_endpoint.json()["updated_agents"], ["threat_intelligence"])

        replay_endpoint = self.client.post("/decisions/not-required-api/feedback", json=payload)
        self.assertEqual(replay_endpoint.status_code, 200, replay_endpoint.text)
        self.assertEqual(replay_endpoint.json()["review_status"], "NOT_REQUIRED")
        self.assertEqual(replay_endpoint.json()["feedback_id"], "nr-feedback-1")
        self.assertEqual(replay_endpoint.json()["duplicate"], True)
        self.assertEqual(replay_endpoint.json()["updated_agents"], [])

        correction_payload = {
            **payload,
            "feedback_id": "nr-feedback-2",
            "idempotency_key": "nr-feedback-key-2",
            "action": "modify",
            "rationale": "Corrected voluntary audit.",
            "selected_action": "monitor_endpoint",
            "supersedes_feedback_id": "nr-feedback-1",
            "revision": 1,
            "finding_assessments": [{
                **payload["finding_assessments"][0],
                "disposition": "overturned",
                "rationale": "Updated after context review.",
            }],
        }
        correction_review_endpoint = self.client.post(
            "/reviews/not-required-api/decision", json=correction_payload,
        )
        self.assertEqual(correction_review_endpoint.status_code, 409)

        correction_endpoint = self.client.post(
            "/decisions/not-required-api/feedback", json=correction_payload,
        )
        self.assertEqual(correction_endpoint.status_code, 201, correction_endpoint.text)
        self.assertEqual(correction_endpoint.json()["review_status"], "NOT_REQUIRED")
        self.assertEqual(correction_endpoint.json()["feedback_id"], "nr-feedback-2")
        self.assertEqual(correction_endpoint.json()["duplicate"], False)

        fetched = self.client.get("/decisions/not-required-api").json()
        self.assertEqual(fetched["review_status"]["status"], "NOT_REQUIRED")
        self.assertEqual(fetched["review_status"]["latest_feedback_id"], "nr-feedback-2")

    def test_expired_reviews_are_enforced_on_mutations_without_intervening_get(self):
        assigned_decision_id = self.submit_alert("API-MUTATE-EXPIRED-1").json()["decision_id"]
        in_review_decision_id = self.submit_alert("API-MUTATE-EXPIRED-2").json()["decision_id"]
        claim_decision_id = self.submit_alert("API-MUTATE-EXPIRED-3").json()["decision_id"]

        for idx, decision_id in enumerate(
            (assigned_decision_id, in_review_decision_id, claim_decision_id), start=1
        ):
            assigned = self.manager_client.post(
                f"/reviews/{decision_id}/assign",
                json={"analyst_id": "analyst-1", "idempotency_key": f"exp-assign-{idx}"},
            )
            self.assertEqual(assigned.status_code, 200)
        started = self.client.post(
            f"/reviews/{in_review_decision_id}/start",
            json={"idempotency_key": "exp-start-2"},
        )
        self.assertEqual(started.status_code, 200)

        past = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat().replace("+00:00", "Z")
        past_due = (datetime.now(timezone.utc) - timedelta(hours=80)).isoformat().replace("+00:00", "Z")
        store = FeedbackStore(self.database_path)
        try:
            for decision_id in (assigned_decision_id, in_review_decision_id, claim_decision_id):
                review = store.get_review(decision_id)
                review["due_at"] = past_due
                review["expires_at"] = past
                with store.transaction():
                    store.update_review(decision_id, review)
        finally:
            store.close()

        start_after_expiry = self.client.post(
            f"/reviews/{assigned_decision_id}/start",
            json={"idempotency_key": "exp-start-late"},
        )
        self.assertEqual(start_after_expiry.status_code, 409)

        store = FeedbackStore(self.database_path)
        try:
            record = store.get_decision(in_review_decision_id)
        finally:
            store.close()
        ti_report = next(
            item for item in record.source_reports if item.agent_id == "threat_intelligence"
        )
        finding = ti_report.findings[0]
        decision_after_expiry = self.client.post(
            f"/reviews/{in_review_decision_id}/decision",
            json={
                "feedback_id": "exp-decision-feedback",
                "idempotency_key": "exp-decision-key",
                "analyst_id": "analyst-1",
                "action": "approve",
                "rationale": "Attempt after expiry.",
                "selected_action": "retain_for_monitoring",
                "finding_assessments": [{
                    "agent_id": "threat_intelligence",
                    "report_fingerprint": report_fingerprint(ti_report),
                    "finding_id": finding.finding_id,
                    "disposition": "upheld",
                    "evaluation_basis": "factual_accuracy",
                    "rationale": "Checked.",
                    "evidence_ids": list(finding.evidence_ids),
                }],
            },
        )
        self.assertEqual(decision_after_expiry.status_code, 409)

        claim_after_expiry = self.client.post(
            f"/reviews/{claim_decision_id}/claim",
            json={"idempotency_key": "exp-claim-3"},
        )
        self.assertEqual(claim_after_expiry.status_code, 200, claim_after_expiry.text)
        self.assertEqual(claim_after_expiry.json()["review"]["status"], "ASSIGNED")

    def test_sensitive_endpoints_require_authentication_and_least_privilege(self):
        seeded = self.submit_alert("API-AUTH-SEED-1").json()
        decision_id = seeded["decision_id"]

        unauth = TestClient(self.app)
        try:
            self.assertEqual(unauth.get("/health").status_code, 200)
            self.assertEqual(unauth.get("/auth/me").status_code, 401)
            self.assertEqual(
                unauth.post("/alerts", json={"alert": self.alert("UNAUTH-1"), "top_k": 2}).status_code,
                401,
            )
            self.assertEqual(unauth.get("/decisions").status_code, 401)
            self.assertEqual(unauth.get(f"/decisions/{decision_id}").status_code, 401)
            self.assertEqual(unauth.get("/reliability").status_code, 401)
            self.assertEqual(unauth.get("/reviews").status_code, 401)
            self.assertEqual(unauth.get(f"/reviews/{decision_id}").status_code, 401)
            self.assertEqual(unauth.get("/analysts").status_code, 401)
            self.assertEqual(unauth.get("/notifications").status_code, 401)
        finally:
            unauth.close()

        # Least privilege: authenticated user with non-analyst role cannot access analyst endpoints.
        import hashlib
        import secrets
        salt = secrets.token_bytes(16)
        pw_hash = hashlib.scrypt(b"viewer-password", salt=salt, n=2**14, r=8, p=1).hex()
        store = FeedbackStore(self.database_path)
        try:
            store.put_analyst(
                "viewer-1",
                "viewer",
                salt.hex(),
                pw_hash,
                datetime.now(timezone.utc).isoformat(),
            )
        finally:
            store.close()

        viewer_client = TestClient(self.app)
        viewer_client.headers["Authorization"] = "Basic " + base64.b64encode(
            b"viewer-1:viewer-password"
        ).decode("ascii")
        try:
            me = viewer_client.get("/auth/me")
            self.assertEqual(me.status_code, 200)
            self.assertEqual(me.json(), {"analyst_id": "viewer-1", "role": "viewer"})
            self.assertEqual(
                viewer_client.post("/alerts", json={"alert": self.alert("VIEWER-1"), "top_k": 2}).status_code,
                403,
            )
            self.assertEqual(viewer_client.get("/decisions").status_code, 403)
            self.assertEqual(viewer_client.get(f"/decisions/{decision_id}").status_code, 403)
            self.assertEqual(viewer_client.get("/reliability").status_code, 403)
            self.assertEqual(viewer_client.get("/reviews").status_code, 403)
            self.assertEqual(viewer_client.get(f"/reviews/{decision_id}").status_code, 403)
            self.assertEqual(viewer_client.get(f"/reviews/{decision_id}/history").status_code, 403)
            self.assertEqual(viewer_client.get("/notifications").status_code, 403)
            self.assertEqual(viewer_client.get("/analysts").status_code, 403)
            self.assertEqual(
                viewer_client.post(
                    f"/reviews/{decision_id}/claim",
                    json={"idempotency_key": "viewer-claim"},
                ).status_code,
                403,
            )
        finally:
            viewer_client.close()

        # Reviewer remains barred from manager-only endpoints.
        self.assertEqual(self.client.get("/analysts").status_code, 403)
        self.assertEqual(self.manager_client.get("/analysts").status_code, 200)

    def test_retrieval_failures_return_sanitized_503_and_persist_nothing(self):
        cases = (
            (
                RetrievalModelError("Model load failed at /srv/secret/hf-cache/weights.bin"),
                "retrieval_model_unavailable",
                "model_unavailable",
            ),
            (
                RetrievalEmbeddingError("Encode failed for token buffer /tmp/private"),
                "retrieval_embedding_failed",
                "embedding_failed",
            ),
            (
                RetrievalIndexError("FAISS search crashed on C:\\internal\\mitre.faiss"),
                "retrieval_index_failed",
                "index_failed",
            ),
            (
                RetrievalArtifactError("FAISS manifest corrupt at /var/lib/trustsoc/mitre_attack.current.json"),
                "retrieval_artifact_invalid",
                "artifact_error",
            ),
        )
        for index, (exc, expected_code, expected_category) in enumerate(cases):
            with self.subTest(expected_code=expected_code):
                def failing_runner(*, alert, top_k, feedback_database_path, _err=exc):
                    raise _err

                app = create_app(
                    Path(self.temporary_directory.name) / f"fail_{index}.sqlite",
                    workflow_runner=failing_runner,
                    analyst_config={
                        "analyst-1": {"password": "analyst-password", "role": "reviewer"},
                    },
                )
                client = TestClient(app)
                client.headers["Authorization"] = self.client.headers["Authorization"]
                try:
                    response = client.post(
                        "/alerts",
                        json={"alert": self.alert(f"FAIL-ALERT-{index}"), "top_k": 3},
                    )
                    self.assertEqual(response.status_code, 503)
                    detail = response.json()["detail"]
                    self.assertEqual(detail["code"], expected_code)
                    self.assertEqual(detail["category"], expected_category)
                    self.assertEqual(detail["retrieval_status"], "unavailable")
                    serialized = json.dumps(response.json())
                    self.assertNotIn("/srv/secret", serialized)
                    self.assertNotIn("/tmp/private", serialized)
                    self.assertNotIn("mitre.faiss", serialized)
                    self.assertNotIn("mitre_attack.current.json", serialized)

                    # No misleading persisted decision or review record created on failure.
                    listing = client.get("/decisions")
                    self.assertEqual(listing.status_code, 200)
                    self.assertEqual(listing.json()["total"], 0)
                    reviews = client.get("/reviews")
                    self.assertEqual(reviews.status_code, 200)
                    self.assertEqual(reviews.json()["total"], 0)
                finally:
                    client.close()

    @staticmethod
    def _supporting_analyst_evidence(prefix: str = "api-ev") -> list[dict[str, Any]]:
        return [
            {
                "evidence_id": f"{prefix}-ep",
                "kind": "analyst_supplied",
                "value": "custom_beacon.exe --c2",
                "source_id": "analyst:analyst-1",
                "source_name": "SOC Analyst",
                "provenance": {
                    "category": "endpoint_telemetry",
                    "field_path": "process.command_line",
                    "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
                },
                "relevance": "Analyst verified process command line.",
            },
            {
                "evidence_id": f"{prefix}-id",
                "kind": "analyst_supplied",
                "value": "anomalous_token_replay",
                "source_id": "analyst:analyst-1",
                "source_name": "SOC Analyst",
                "provenance": {
                    "category": "identity_telemetry",
                    "field_path": "authentication_events.status",
                    "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
                },
                "relevance": "Analyst verified IdP token anomaly.",
            },
            {
                "evidence_id": f"{prefix}-asset",
                "kind": "analyst_supplied",
                "value": "critical",
                "source_id": "analyst:analyst-1",
                "source_name": "SOC Analyst",
                "provenance": {
                    "category": "asset_and_vulnerability_context",
                    "field_path": "asset.criticality",
                    "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
                },
                "relevance": "Analyst verified CMDB asset criticality.",
            },
            {
                "evidence_id": f"{prefix}-sec",
                "kind": "analyst_supplied",
                "value": "high",
                "source_id": "analyst:analyst-1",
                "source_name": "SOC Analyst",
                "provenance": {
                    "category": "security_event_context",
                    "field_path": "alert.severity",
                    "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
                },
                "relevance": "Analyst verified SIEM severity.",
            },
        ]

    def test_phase3c1_challenge_projections_resolutions_and_validation_http_codes(self):
        created_resp = self.submit_alert("API-CHAL-1")
        self.assertEqual(created_resp.status_code, 201, created_resp.text)
        created = created_resp.json()
        decision_id = created["decision_id"]

        for key in (
            "evidence_sufficiency",
            "independent_challenges",
            "challenge_resolutions",
            "blocking_challenge_ids",
            "reopened_challenge_ids",
            "unresolved_material_challenge_ids",
            "has_unresolved_material_challenges",
        ):
            self.assertIn(key, created)
        self.assertTrue(created["has_unresolved_material_challenges"])
        self.assertTrue(created["blocking_challenge_ids"])
        self.assertEqual(
            created["review_status"]["blocking_challenge_ids"],
            created["blocking_challenge_ids"],
        )
        blocking_id = created["blocking_challenge_ids"][0]

        # Active queue & decision list/detail expose live projections
        queue = self.manager_client.get("/reviews").json()
        queue_item = next(
            item for item in queue["reviews"] if item["decision_id"] == decision_id
        )
        self.assertEqual(queue_item["blocking_challenge_ids"], [blocking_id])
        self.assertTrue(queue_item["has_unresolved_material_challenges"])
        self.assertIn("evidence_sufficiency", queue_item)
        self.assertIn("independent_challenges", queue_item)

        listing = self.client.get("/decisions").json()
        summary = next(
            item for item in listing["decisions"] if item["decision_id"] == decision_id
        )
        self.assertEqual(summary["blocking_challenge_ids"], [blocking_id])
        self.assertTrue(summary["has_unresolved_material_challenges"])

        detail = self.client.get(f"/reviews/{decision_id}").json()
        self.assertEqual(detail["review"]["blocking_challenge_ids"], [blocking_id])
        self.assertEqual(detail["decision"]["blocking_challenge_ids"], [blocking_id])

        # Assign and start review
        self.assertEqual(
            self.manager_client.post(
                f"/reviews/{decision_id}/assign",
                json={"analyst_id": "analyst-1", "idempotency_key": "c1-assign"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                f"/reviews/{decision_id}/start",
                json={"idempotency_key": "c1-start"},
            ).status_code,
            200,
        )

        # APPROVE and MODIFY remain blocked with 409 while material challenge is unresolved
        for action in ("approve", "modify"):
            blocked_resp = self.client.post(
                f"/reviews/{decision_id}/decision",
                json={
                    "idempotency_key": f"c1-blocked-{action}",
                    "analyst_id": "analyst-1",
                    "action": action,
                    "rationale": "Attempting approval before challenge resolution.",
                    "selected_action": "retain_for_monitoring",
                },
            )
            self.assertEqual(blocked_resp.status_code, 409)

        # Invalid/malformed analyst_evidence or challenge_resolutions return 422 on both endpoints
        bad_evidence_payload = {
            "idempotency_key": "c1-bad-ev",
            "analyst_id": "analyst-1",
            "action": "request_more_evidence",
            "rationale": "Invalid inferred resolution proof.",
            "analyst_evidence": [{
                "evidence_id": "bad-inferred",
                "kind": "inferred",
                "value": "guessed",
                "source_id": "analyst:analyst-1",
                "source_name": "SOC Analyst",
                "provenance": {
                    "category": "identity_telemetry",
                    "field_path": "user.username",
                    "source": {"status": "inferred", "value": "analyst:analyst-1"},
                },
                "relevance": "Inferred guess.",
            }],
            "challenge_resolutions": [{
                "challenge_id": blocking_id,
                "status": "resolved_with_evidence",
                "rationale": "Attempting resolution with inferred evidence.",
                "supporting_evidence_ids": ["bad-inferred"],
            }],
        }
        for endpoint in (
            f"/decisions/{decision_id}/feedback",
            f"/reviews/{decision_id}/decision",
        ):
            self.assertEqual(
                self.client.post(endpoint, json=bad_evidence_payload).status_code,
                422,
            )
            self.assertEqual(
                self.client.post(
                    endpoint,
                    json={
                        "idempotency_key": "c1-bad-res-shape",
                        "analyst_id": "analyst-1",
                        "action": "request_more_evidence",
                        "rationale": "Unknown challenge ID.",
                        "challenge_resolutions": [{
                            "challenge_id": "ch-nonexistent",
                            "status": "acknowledged_by_analyst",
                            "rationale": "Does not exist.",
                        }],
                    },
                ).status_code,
                422,
            )
            # Malformed challenge_resolutions missing required fields -> 422
            self.assertEqual(
                self.client.post(
                    endpoint,
                    json={
                        "idempotency_key": "c1-missing-ch-fields",
                        "analyst_id": "analyst-1",
                        "action": "request_more_evidence",
                        "rationale": "Missing status and rationale inside challenge_resolutions.",
                        "challenge_resolutions": [{"challenge_id": blocking_id}],
                    },
                ).status_code,
                422,
            )
            # Malformed analyst_evidence missing required fields -> 422
            self.assertEqual(
                self.client.post(
                    endpoint,
                    json={
                        "idempotency_key": "c1-missing-ev-fields",
                        "analyst_id": "analyst-1",
                        "action": "request_more_evidence",
                        "rationale": "Missing required EvidenceItem fields.",
                        "analyst_evidence": [{"evidence_id": "incomplete-ev", "kind": "analyst_supplied"}],
                    },
                ).status_code,
                422,
            )

        # Submit valid analyst_evidence + challenge_resolutions and approve cleanly
        analyst_evs = self._supporting_analyst_evidence("c1-ok")
        approve_payload = {
            "feedback_id": "fb-c1-approve",
            "idempotency_key": "c1-approve-ok",
            "analyst_id": "analyst-1",
            "action": "approve",
            "rationale": "Resolved missing context gaps with verified analyst telemetry.",
            "selected_action": "retain_for_monitoring",
            "analyst_evidence": analyst_evs,
            "challenge_resolutions": [{
                "challenge_id": blocking_id,
                "status": "resolved_with_evidence",
                "rationale": "All missing context categories supplied.",
                "supporting_evidence_ids": [item["evidence_id"] for item in analyst_evs],
            }],
        }
        approved_resp = self.client.post(
            f"/decisions/{decision_id}/feedback",
            json=approve_payload,
        )
        self.assertEqual(approved_resp.status_code, 201, approved_resp.text)
        approved = approved_resp.json()
        self.assertEqual(approved["review_status"], "RESOLVED")
        self.assertFalse(approved["has_unresolved_material_challenges"])
        self.assertEqual(approved["blocking_challenge_ids"], [])

        fetched = self.client.get(f"/decisions/{decision_id}").json()
        self.assertFalse(fetched["has_unresolved_material_challenges"])
        self.assertEqual(fetched["blocking_challenge_ids"], [])
        self.assertEqual(fetched["review_status"]["status"], "RESOLVED")

    def test_phase3c1_correction_reopens_resolved_review_in_queue_and_processes_time_events(self):
        created = self.submit_alert("API-REOPEN-1").json()
        decision_id = created["decision_id"]
        blocking_id = created["blocking_challenge_ids"][0]

        self.assertEqual(
            self.manager_client.post(
                f"/reviews/{decision_id}/assign",
                json={"analyst_id": "analyst-1", "idempotency_key": "reopen-assign-1"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                f"/reviews/{decision_id}/start",
                json={"idempotency_key": "reopen-start-1"},
            ).status_code,
            200,
        )
        analyst_evs = self._supporting_analyst_evidence("reopen-ok")
        self.assertEqual(
            self.client.post(
                f"/reviews/{decision_id}/decision",
                json={
                    "feedback_id": "fb-reopen-initial",
                    "idempotency_key": "reopen-approve-1",
                    "analyst_id": "analyst-1",
                    "action": "approve",
                    "rationale": "Initial complete resolution.",
                    "selected_action": "retain_for_monitoring",
                    "analyst_evidence": analyst_evs,
                    "challenge_resolutions": [{
                        "challenge_id": blocking_id,
                        "status": "resolved_with_evidence",
                        "rationale": "Resolved all missing categories.",
                        "supporting_evidence_ids": [item["evidence_id"] for item in analyst_evs],
                    }],
                },
            ).status_code,
            201,
        )

        # Resolved review leaves active queue until reopened
        initial_queue = self.manager_client.get("/reviews").json()["reviews"]
        self.assertFalse(any(item["decision_id"] == decision_id for item in initial_queue))

        # Direct superseding correction reopens the material challenge on the resolved decision
        store = FeedbackStore(self.database_path)
        try:
            FeedbackService(store).record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-reopen-correction",
                    idempotency_key="reopen-corr-key",
                    decision_id=decision_id,
                    analyst_id="analyst-1",
                    recorded_at=datetime.now(timezone.utc),
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Retracted prior resolution for audit.",
                    supersedes_feedback_id="fb-reopen-initial",
                    revision=1,
                    challenge_resolutions=(
                        ChallengeResolution(
                            challenge_id=blocking_id,
                            status=ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                            rationale="Prior asset tag invalid.",
                        ),
                    ),
                )
            )
        finally:
            store.close()

        # GET /reviews reconciles reopened state, exposes it in active queue, and records history
        reopened_queue = self.manager_client.get("/reviews").json()["reviews"]
        reopened_item = next(
            item for item in reopened_queue if item["decision_id"] == decision_id
        )
        self.assertEqual(reopened_item["status"], "ASSIGNED")
        self.assertTrue(reopened_item["has_unresolved_material_challenges"])
        self.assertEqual(reopened_item["reopened_challenge_ids"], [blocking_id])
        self.assertEqual(reopened_item["blocking_challenge_ids"], [blocking_id])

        history = self.manager_client.get(f"/reviews/{decision_id}/history").json()["history"]
        self.assertEqual(history[-1]["event"], "review_reopened")
        self.assertEqual(history[-1]["from_state"], "RESOLVED")
        self.assertEqual(history[-1]["to_state"], "ASSIGNED")

        # Start and attempt MODIFY while reopened -> still blocked with 409
        self.assertEqual(
            self.client.post(
                f"/reviews/{decision_id}/start",
                json={"idempotency_key": "reopen-start-2"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                f"/reviews/{decision_id}/decision",
                json={
                    "idempotency_key": "reopen-mod-blocked",
                    "analyst_id": "analyst-1",
                    "action": "modify",
                    "rationale": "Cannot modify while reopened challenge is unresolved.",
                    "selected_action": "retain_for_monitoring",
                },
            ).status_code,
            409,
        )

        # Time-based expiry still processes the reopened review
        past = (datetime.now(timezone.utc) - timedelta(hours=100)).isoformat().replace("+00:00", "Z")
        past_due = (datetime.now(timezone.utc) - timedelta(hours=80)).isoformat().replace("+00:00", "Z")
        store = FeedbackStore(self.database_path)
        try:
            review = store.get_review(decision_id)
            review["due_at"] = past_due
            review["expires_at"] = past
            with store.transaction():
                store.update_review(decision_id, review)
        finally:
            store.close()

        expired_detail = self.manager_client.get(f"/reviews/{decision_id}").json()
        self.assertEqual(expired_detail["review"]["status"], "EXPIRED")
        self.assertEqual(expired_detail["history"][-1]["to_state"], "EXPIRED")
        self.assertEqual(
            self.client.post(
                f"/reviews/{decision_id}/decision",
                json={
                    "idempotency_key": "reopen-after-expiry",
                    "analyst_id": "analyst-1",
                    "action": "reject",
                    "rationale": "Too late.",
                },
            ).status_code,
            409,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
