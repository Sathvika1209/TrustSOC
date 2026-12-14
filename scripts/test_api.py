"""Focused tests for the TrustSOC local FastAPI workflow."""

import json
import base64
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from api.main import create_app  # noqa: E402
from decision.provenance import build_sample_provenance  # noqa: E402
from feedback.models import report_fingerprint  # noqa: E402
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
        decision_response = self.submit_alert()
        decision_id = decision_response.json()["decision_id"]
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

    def test_review_authorization_queue_notifications_and_persisted_history(self):
        decision = self.submit_alert().json()
        decision_id = decision["decision_id"]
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
