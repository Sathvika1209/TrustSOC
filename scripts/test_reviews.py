"""Tests for persistent analyst review lifecycle and notifications."""

import hashlib
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)
from feedback.models import (  # noqa: E402
    Action,
    AnalystFeedbackEvent,
    DecisionAuditRecord,
    EvaluationBasis,
    FindingAssessment,
    FindingDisposition,
    report_fingerprint,
)
from feedback.reviews import (  # noqa: E402
    ReviewAuthorizationError,
    ReviewError,
    ReviewService,
    ReviewState,
)
from feedback.service import FeedbackService  # noqa: E402
from feedback.store import FeedbackStore  # noqa: E402


NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)


def make_record(decision_id):
    investigation_id = f"investigation-{decision_id}"
    evidence = EvidenceItem(
        evidence_id=f"evidence-{decision_id}",
        kind=EvidenceKind.OBSERVED,
        value={"event": "synthetic-test"},
        source_id="source:test",
        source_name="Synthetic test telemetry",
        provenance={"source": {"status": "observed", "value": "source:test"}},
        relevance="Test evidence for review validation.",
    )
    finding = AgentFinding(
        finding_id=f"finding-{decision_id}",
        statement="A source-backed test finding.",
        status=FindingStatus.SUPPORTED,
        evidence_ids=(evidence.evidence_id,),
        attributes={"decision_target": "threat_activity"},
    )
    threat = AgentReport(
        investigation_id=investigation_id,
        agent_id="threat_intelligence",
        agent_version="test",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
        findings=(finding,),
        evidence=(evidence,),
    )
    context_report = AgentReport(
        investigation_id=investigation_id,
        agent_id="context_analysis",
        agent_version="test",
        timestamp=NOW,
        status=ReportStatus.INSUFFICIENT_INFORMATION,
    )
    risk_report = AgentReport(
        investigation_id=investigation_id,
        agent_id="risk_assessment",
        agent_version="test",
        timestamp=NOW,
        status=ReportStatus.INSUFFICIENT_INFORMATION,
        metadata={"risk_assessment": {"priority": "unassessed", "risk_index": None}},
    )
    context = InvestigationContext(
        investigation_id=investigation_id,
        alert_id=f"alert-{decision_id}",
    )
    source_reports = (threat, context_report, risk_report)
    decision = DecisionIntelligenceAgent().decide(
        context, source_reports, timestamp=NOW,
    )
    return DecisionAuditRecord(
        decision_id=decision_id,
        created_at=NOW,
        context=context,
        source_reports=source_reports,
        decision_report=decision,
    )


def feedback_for(record, analyst_id, action, feedback_id, *, assessment=None):
    return AnalystFeedbackEvent(
        feedback_id=feedback_id,
        idempotency_key=f"key:{feedback_id}",
        decision_id=record.decision_id,
        analyst_id=analyst_id,
        recorded_at=NOW,
        action=action,
        rationale="Reviewed the persisted evidence and recorded a decision.",
        selected_action=("retain_for_monitoring" if action in {Action.APPROVE, Action.MODIFY} else None),
        finding_assessments=(() if assessment is None else (assessment,)),
    )


class ReviewLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "reviews.sqlite3"
        self.store = FeedbackStore(self.database_path)
        for analyst_id, role in (
            ("manager", "review_manager"),
            ("reviewer-a", "reviewer"),
            ("reviewer-b", "reviewer"),
        ):
            salt = analyst_id.encode().hex()
            self.store.put_analyst(
                analyst_id, role, salt,
                hashlib.scrypt(b"test-password", salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex(),
                NOW.isoformat(),
            )
        self.service = ReviewService(self.store)
        self.feedback_service = FeedbackService(self.store)
        self.manager = {"analyst_id": "manager", "role": "review_manager"}
        self.reviewer = {"analyst_id": "reviewer-a", "role": "reviewer"}
        self.other_reviewer = {"analyst_id": "reviewer-b", "role": "reviewer"}

    def tearDown(self):
        self.store.close()
        self.temporary_directory.cleanup()

    def persist(self, decision_id):
        record = make_record(decision_id)
        self.feedback_service.record_decision(record)
        review = self.service.ensure_review(record, now=NOW)
        self.assertTrue(review["required"])
        self.assertEqual(review["status"], ReviewState.PENDING.value)
        return record, review

    def assigned_in_review(self, record, suffix="one"):
        review = self.service.assign(
            record.decision_id, self.manager, "reviewer-a", f"assign:{suffix}", now=NOW,
        )
        self.assertEqual(review["status"], ReviewState.ASSIGNED.value)
        return self.service.start(
            record.decision_id, self.reviewer, f"start:{suffix}", now=NOW,
        )

    def test_assignment_claim_reassignment_and_authorization(self):
        record, _ = self.persist("assignment")
        with self.assertRaises(ReviewAuthorizationError):
            self.service.assign(record.decision_id, self.reviewer, "reviewer-a", "forbidden")
        claimed = self.service.claim(record.decision_id, self.reviewer, "claim:one", now=NOW)
        self.assertEqual(claimed["assigned_analyst_id"], "reviewer-a")
        repeated = self.service.claim(record.decision_id, self.reviewer, "claim:one", now=NOW)
        self.assertEqual(repeated["status"], ReviewState.ASSIGNED.value)
        with self.assertRaises(ReviewError):
            self.service.start(record.decision_id, self.reviewer, "claim:one")
        reassigned = self.service.assign(
            record.decision_id, self.manager, "reviewer-b", "reassign:one", now=NOW,
        )
        self.assertEqual(reassigned["assigned_analyst_id"], "reviewer-b")
        with self.assertRaises(ReviewAuthorizationError):
            self.service.start(record.decision_id, self.reviewer, "wrong-reviewer-start")
        history = self.service.history(record.decision_id)
        self.assertEqual([item["event"] for item in history][-2:], [
            "review_claimed", "review_reassigned",
        ])
        notices = self.service.notifications("reviewer-b")
        self.assertEqual(notices[0]["event"], "review_reassigned")
        self.assertEqual(notices[0]["delivery_status"], "delivered")

    def test_all_analyst_actions_update_review_and_feedback(self):
        action_expectations = (
            (Action.APPROVE, ReviewState.RESOLVED),
            (Action.REJECT, ReviewState.RESOLVED),
            (Action.MODIFY, ReviewState.RESOLVED),
            (Action.REQUEST_MORE_EVIDENCE, ReviewState.MORE_EVIDENCE_REQUESTED),
        )
        for index, (action, expected) in enumerate(action_expectations):
            with self.subTest(action=action.value):
                record, _ = self.persist(f"action-{index}")
                self.assigned_in_review(record, str(index))
                event = feedback_for(record, "reviewer-a", action, f"feedback-{index}")
                review, receipt = self.service.submit_feedback(
                    record.decision_id, self.reviewer, event, now=NOW,
                )
                self.assertEqual(review["status"], expected.value)
                self.assertEqual(receipt.feedback_id, event.feedback_id)
                stored_feedback = self.store.list_feedback_events(record.decision_id)
                self.assertEqual(len(stored_feedback), 1)
                if action is not Action.REQUEST_MORE_EVIDENCE:
                    self.assertIsNotNone(review["resolved_at"])
                    self.assertTrue(any(
                        notification["event"] == "review_resolved"
                        for notification in self.service.notifications("manager")
                    ))

    def test_validated_finding_feedback_updates_reliability_once(self):
        record, _ = self.persist("eligible-feedback")
        self.assigned_in_review(record)
        report = record.source_reports[0]
        finding = report.findings[0]
        assessment = FindingAssessment(
            agent_id=report.agent_id,
            report_fingerprint=report_fingerprint(report),
            finding_id=finding.finding_id,
            disposition=FindingDisposition.UPHELD,
            evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
            rationale="The observed source evidence supports the finding.",
            evidence_ids=finding.evidence_ids,
        )
        event = feedback_for(
            record, "reviewer-a", Action.APPROVE, "eligible-feedback-event",
            assessment=assessment,
        )
        review, receipt = self.service.submit_feedback(
            record.decision_id, self.reviewer, event, now=NOW,
        )
        self.assertEqual(review["status"], ReviewState.RESOLVED.value)
        self.assertEqual(receipt.updated_agents, ("threat_intelligence",))
        profile = self.feedback_service.get_reliability_state("threat_intelligence")
        self.assertEqual(profile.eligible_event_count, 1)

    def test_invalid_feedback_rolls_back_review_resolution_and_history(self):
        record, _ = self.persist("atomicity")
        self.assigned_in_review(record)
        report = record.source_reports[0]
        invalid_assessment = FindingAssessment(
            agent_id=report.agent_id,
            report_fingerprint="incorrect-report-fingerprint",
            finding_id=report.findings[0].finding_id,
            disposition=FindingDisposition.UPHELD,
            evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
            rationale="This attribution is intentionally invalid.",
            evidence_ids=report.findings[0].evidence_ids,
        )
        event = feedback_for(
            record, "reviewer-a", Action.APPROVE, "invalid-feedback",
            assessment=invalid_assessment,
        )
        before_history = self.service.history(record.decision_id)
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.service.submit_feedback(record.decision_id, self.reviewer, event, now=NOW)
        self.assertEqual(
            self.store.get_review(record.decision_id)["status"],
            ReviewState.IN_REVIEW.value,
        )
        self.assertEqual(self.service.history(record.decision_id), before_history)
        self.assertEqual(self.store.list_feedback_events(record.decision_id), ())

    def test_notifications_are_deduplicated_and_overdue_reviews_expire(self):
        record = make_record("overdue")
        self.feedback_service.record_decision(record)
        service = ReviewService(self.store, due_hours=1, expiry_hours=2)
        service.ensure_review(record, now=NOW)
        service.assign(
            record.decision_id, self.manager, "reviewer-a", "assign:overdue", now=NOW,
        )
        service.process_time_events(now=NOW + timedelta(hours=1))
        service.process_time_events(now=NOW + timedelta(hours=1, minutes=1))
        notices = service.notifications("reviewer-a")
        self.assertEqual(sum(item["event"] == "review_overdue" for item in notices), 1)
        self.assertTrue(all(item["decision_id"] == record.decision_id for item in notices))
        service.process_time_events(now=NOW + timedelta(hours=2))
        expired = self.store.get_review(record.decision_id)
        self.assertEqual(expired["status"], ReviewState.EXPIRED.value)
        self.assertEqual(len(service.history(record.decision_id)), 3)

    def test_notification_persistence_failure_rolls_back_assignment(self):
        record, _ = self.persist("notification-failure")
        add_notification = self.store.add_notification

        def fail_delivery(_notification):
            raise sqlite3.OperationalError("local notification store unavailable")

        self.store.add_notification = fail_delivery
        try:
            with self.assertRaisesRegex(sqlite3.OperationalError, "unavailable"):
                self.service.assign(
                    record.decision_id, self.manager, "reviewer-a",
                    "assign:notification-failure", now=NOW,
                )
        finally:
            self.store.add_notification = add_notification
        self.assertEqual(
            self.store.get_review(record.decision_id)["status"],
            ReviewState.PENDING.value,
        )
        self.assertEqual(len(self.service.history(record.decision_id)), 1)
        self.assertEqual(self.service.notifications("reviewer-a"), ())

    def test_review_can_be_reopened_after_expiry_but_cannot_be_approved_by_assignment(self):
        record, _ = self.persist("reopen")
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "assign:reopen", now=NOW)
        self.service.process_time_events(now=NOW + timedelta(hours=72))
        expired = self.store.get_review(record.decision_id)
        self.assertEqual(expired["status"], ReviewState.EXPIRED.value)
        reopened = self.service.assign(
            record.decision_id, self.manager, "reviewer-b", "reopen:assign",
            now=NOW + timedelta(hours=73),
        )
        self.assertEqual(reopened["status"], ReviewState.ASSIGNED.value)
        self.assertNotEqual(reopened["status"], ReviewState.RESOLVED.value)
        still_assigned = self.service.get_review(
            record.decision_id, now=NOW + timedelta(hours=74),
        )
        self.assertEqual(still_assigned["status"], ReviewState.ASSIGNED.value)

    def test_optional_feedback_allowed_for_not_required_without_changing_review_state(self):
        evidence = EvidenceItem(
            evidence_id="ev-optional",
            kind=EvidenceKind.OBSERVED,
            value={"event": "corroborated"},
            source_id="source:siem",
            source_name="SIEM",
            provenance={"category": "security_event_context", "field_path": "event_type",
                        "source": {"status": "observed", "value": "source:siem"}},
            relevance="Observed event.",
        )
        other_evidence = EvidenceItem(
            evidence_id="ev-optional-2",
            kind=EvidenceKind.OBSERVED,
            value={"process": "cmd.exe"},
            source_id="source:edr",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.name",
                        "source": {"status": "observed", "value": "source:edr"}},
            relevance="Observed process.",
        )
        risk_evidence = tuple(
            EvidenceItem(
                evidence_id=f"risk-{dim}",
                kind=EvidenceKind.OBSERVED,
                value=1,
                source_id=f"source:risk-{dim}",
                source_name="Risk input",
                provenance={"category": "security_event_context", "field_path": f"risk.{dim}",
                            "source": {"status": "observed", "value": f"source:risk-{dim}"}},
                relevance="Low risk rating.",
            )
            for dim in ("severity", "likelihood", "impact")
        )
        threat = AgentReport(
            investigation_id="inv-optional",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="claim-a",
                statement="Corroborated test claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(evidence.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": "c-1"},
            ),),
            evidence=(evidence,),
        )
        context_report = AgentReport(
            investigation_id="inv-optional",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="claim-b",
                statement="Corroborated test claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(other_evidence.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": "c-1"},
            ),),
            evidence=(other_evidence,),
        )
        risk = AgentReport(
            investigation_id="inv-optional",
            agent_id="risk_assessment",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=tuple(
                AgentFinding(
                    finding_id=f"risk-{dim}",
                    statement=f"Low {dim}.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(item.evidence_id,),
                )
                for dim, item in zip(("severity", "likelihood", "impact"), risk_evidence)
            ),
            evidence=risk_evidence,
            metadata={"risk_assessment": {
                "dimensions": {
                    dim: {"status": "assessed", "rating": 1, "evidence_ids": [item.evidence_id]}
                    for dim, item in zip(("severity", "likelihood", "impact"), risk_evidence)
                },
                "risk_index": 1,
                "risk_index_method": "severity * likelihood * impact",
                "priority": "low",
                "risk_index_interpretation": "uncalibrated_ordinal_index",
            }},
        )
        context = InvestigationContext(investigation_id="inv-optional", alert_id="inv-optional")
        decision = DecisionIntelligenceAgent().decide(
            context, (threat, context_report, risk), timestamp=NOW,
        )
        record = DecisionAuditRecord(
            decision_id="not-required-decision",
            created_at=NOW,
            context=context,
            source_reports=(threat, context_report, risk),
            decision_report=decision,
        )
        self.feedback_service.record_decision(record)
        review = self.service.ensure_review(record, now=NOW)
        self.assertFalse(review["required"])
        self.assertEqual(review["status"], ReviewState.NOT_REQUIRED.value)

        assessment = FindingAssessment(
            agent_id="threat_intelligence",
            report_fingerprint=report_fingerprint(threat),
            finding_id="claim-a",
            disposition=FindingDisposition.UPHELD,
            evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
            rationale="Corroborated.",
            evidence_ids=(evidence.evidence_id,),
        )
        event = feedback_for(
            record, "reviewer-a", Action.APPROVE, "optional-feedback-1", assessment=assessment,
        )
        with self.assertRaisesRegex(ReviewError, "does not require human review"):
            self.service.submit_feedback(record.decision_id, self.reviewer, event, now=NOW)

        updated_review, receipt = self.service.submit_optional_feedback(
            record.decision_id, self.reviewer, event,
        )
        self.assertEqual(updated_review["status"], ReviewState.NOT_REQUIRED.value)
        self.assertEqual(receipt.feedback_id, "optional-feedback-1")
        self.assertFalse(receipt.duplicate)
        self.assertEqual(receipt.updated_agents, ("threat_intelligence",))
        self.assertEqual(
            self.feedback_service.get_reliability_state("threat_intelligence").eligible_event_count,
            1,
        )

        replay_review, replay_receipt = self.service.submit_optional_feedback(
            record.decision_id, self.reviewer, event,
        )
        self.assertEqual(replay_review["status"], ReviewState.NOT_REQUIRED.value)
        self.assertTrue(replay_receipt.duplicate)
        self.assertEqual(replay_receipt.feedback_id, "optional-feedback-1")
        self.assertEqual(replay_receipt.updated_agents, ())
        self.assertEqual(
            self.feedback_service.get_reliability_state("threat_intelligence").eligible_event_count,
            1,
        )

        correction_event = AnalystFeedbackEvent(
            feedback_id="optional-feedback-correction",
            idempotency_key="key:optional-feedback-correction",
            decision_id=record.decision_id,
            analyst_id="reviewer-a",
            recorded_at=NOW,
            action=Action.MODIFY,
            rationale="Corrected voluntary assessment.",
            selected_action="retain_for_monitoring",
            finding_assessments=(FindingAssessment(
                agent_id="threat_intelligence",
                report_fingerprint=report_fingerprint(threat),
                finding_id="claim-a",
                disposition=FindingDisposition.OVERTURNED,
                evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
                rationale="Superseded voluntary assessment.",
                evidence_ids=(evidence.evidence_id,),
            ),),
            supersedes_feedback_id="optional-feedback-1",
            revision=1,
        )
        corrected_review, corrected_receipt = self.service.submit_optional_feedback(
            record.decision_id, self.reviewer, correction_event,
        )
        self.assertEqual(corrected_review["status"], ReviewState.NOT_REQUIRED.value)
        self.assertFalse(corrected_receipt.duplicate)
        self.assertEqual(corrected_receipt.feedback_id, correction_event.feedback_id)
        stored_events = self.store.list_feedback_events(record.decision_id)
        self.assertEqual(len(stored_events), 2)
        self.assertEqual(
            stored_events[0]["superseded_by_feedback_id"],
            correction_event.feedback_id,
        )

        required_record, _ = self.persist("must-follow-lifecycle")
        required_event = feedback_for(required_record, "reviewer-a", Action.REJECT, "bypass-attempt")
        with self.assertRaisesRegex(ReviewError, "assigned review lifecycle"):
            self.service.submit_optional_feedback(
                required_record.decision_id, self.reviewer, required_event,
            )

    def test_expiry_is_processed_before_mutating_operations_without_intervening_get(self):
        assigned_rec, _ = self.persist("expire-before-start")
        self.service.assign(
            assigned_rec.decision_id, self.manager, "reviewer-a", "assign:exp-start", now=NOW,
        )
        with self.assertRaisesRegex(ReviewError, "not in a startable state"):
            self.service.start(
                assigned_rec.decision_id, self.reviewer, "start:after-expiry",
                now=NOW + timedelta(hours=72),
            )
        self.assertEqual(
            self.store.get_review(assigned_rec.decision_id)["status"],
            ReviewState.EXPIRED.value,
        )

        in_review_rec, _ = self.persist("expire-before-submit")
        self.service.assign(
            in_review_rec.decision_id, self.manager, "reviewer-b", "assign:exp-submit", now=NOW,
        )
        self.service.start(
            in_review_rec.decision_id, self.other_reviewer, "start:exp-submit", now=NOW,
        )
        late_event = feedback_for(in_review_rec, "reviewer-b", Action.APPROVE, "submit:after-expiry")
        with self.assertRaisesRegex(ReviewError, "must be in progress"):
            self.service.submit_feedback(
                in_review_rec.decision_id, self.other_reviewer, late_event,
                now=NOW + timedelta(hours=72),
            )
        self.assertEqual(
            self.store.get_review(in_review_rec.decision_id)["status"],
            ReviewState.EXPIRED.value,
        )

        claim_rec, _ = self.persist("expire-before-claim")
        self.service.assign(
            claim_rec.decision_id, self.manager, "reviewer-a", "assign:exp-claim", now=NOW,
        )
        claimed = self.service.claim(
            claim_rec.decision_id, self.other_reviewer, "claim:after-expiry",
            now=NOW + timedelta(hours=72),
        )
        self.assertEqual(claimed["status"], ReviewState.ASSIGNED.value)
        self.assertEqual(claimed["assigned_analyst_id"], "reviewer-b")
        events = self.service.history(claim_rec.decision_id)
        self.assertEqual([item["event"] for item in events[-2:]], ["review_expired", "review_claimed"])

        self.service.process_time_events(now=NOW + timedelta(hours=145))
        re_expired = self.store.get_review(claim_rec.decision_id)
        self.assertEqual(re_expired["status"], ReviewState.EXPIRED.value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
