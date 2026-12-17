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
    ChallengeResolution,
    ChallengeResolutionStatus,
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
        value="custom_beacon.exe --c2",
        source_id="source:test",
        source_name="Synthetic test telemetry",
        provenance={
            "category": "endpoint_telemetry",
            "field_path": "process.command_line",
            "source": {"status": "observed", "value": "source:test"},
        },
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
        status=ReportStatus.COMPLETED,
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
        evidence=(evidence,),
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


def make_challenged_record(decision_id, *, advisory_only=False):
    investigation_id = f"investigation-{decision_id}"
    ev_cmd = EvidenceItem(
        evidence_id=f"cmd-{decision_id}",
        kind=EvidenceKind.OBSERVED,
        value="custom_dropper.exe --run",
        source_id="source:edr",
        source_name="EDR",
        provenance={
            "category": "endpoint_telemetry",
            "field_path": "process.command_line",
            "source": {"status": "observed", "value": "source:edr"},
        },
        relevance="Observed execution telemetry.",
    )
    if advisory_only:
        ev_net = EvidenceItem(
            evidence_id=f"net-{decision_id}",
            kind=EvidenceKind.OBSERVED,
            value="c2.example.invalid",
            source_id="source:zeek",
            source_name="Zeek",
            provenance={
                "category": "network_flow",
                "field_path": "connection.dns_query",
                "source": {"status": "observed", "value": "source:zeek"},
            },
            relevance="Independent network observation.",
        )
        cand_ref = EvidenceItem(
            evidence_id=f"mitre:{decision_id}",
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value={"technique_id": "T1105", "technique_name": "Ingress Tool Transfer"},
            source_id="T1105",
            source_name="MITRE ATT&CK",
            provenance={
                "category": "threat_intelligence_reference",
                "field_path": "technique_id",
                "source": {"status": "retrieved_reference", "value": "T1105"},
            },
            relevance="Advisory ATT&CK candidate reference.",
        )
        risk_evs = tuple(
            EvidenceItem(
                evidence_id=f"risk-{decision_id}-{dim}",
                kind=EvidenceKind.OBSERVED,
                value=1,
                source_id=f"source:risk-{dim}",
                source_name="Risk",
                provenance={
                    "category": "security_event_context",
                    "field_path": f"risk.{dim}",
                    "source": {"status": "observed", "value": f"source:risk-{dim}"},
                },
                relevance="Low risk.",
            )
            for dim in ("severity", "likelihood", "impact")
        )
        threat = AgentReport(
            investigation_id=investigation_id,
            agent_id="threat_intelligence",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id=f"ti-claim-{decision_id}",
                    statement="Supported execution claim.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(ev_cmd.evidence_id,),
                    attributes={"decision_target": "threat_activity", "claim_id": f"c-{decision_id}"},
                ),
                AgentFinding(
                    finding_id=f"ti-cand-{decision_id}",
                    statement="Candidate T1105.",
                    status=FindingStatus.CANDIDATE,
                    evidence_ids=(cand_ref.evidence_id,),
                ),
            ),
            evidence=(ev_cmd, cand_ref),
        )
        ctx_report = AgentReport(
            investigation_id=investigation_id,
            agent_id="context_analysis",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id=f"ctx-claim-{decision_id}",
                statement="Supported network claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(ev_net.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": f"c-{decision_id}"},
            ),),
            evidence=(ev_net,),
        )
        risk_report = AgentReport(
            investigation_id=investigation_id,
            agent_id="risk_assessment",
            agent_version="test",
            timestamp=NOW,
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
        context = InvestigationContext(
            investigation_id=investigation_id,
            alert_id=f"alert-{decision_id}",
            evidence=(ev_cmd, ev_net),
        )
    else:
        threat = AgentReport(
            investigation_id=investigation_id,
            agent_id="threat_intelligence",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id=f"finding-{decision_id}",
                statement="Supported command execution claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(ev_cmd.evidence_id,),
                attributes={"decision_target": "threat_activity", "claim_id": f"c-{decision_id}"},
            ),),
            evidence=(ev_cmd,),
            missing_information=("missing_category:identity_telemetry",),
        )
        ctx_report = AgentReport(
            investigation_id=investigation_id,
            agent_id="context_analysis",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            missing_information=("missing_category:identity_telemetry",),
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
            evidence=(ev_cmd,),
        )
    source_reports = (threat, ctx_report, risk_report)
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


def feedback_for(
    record,
    analyst_id,
    action,
    feedback_id,
    *,
    assessment=None,
    challenge_resolutions=(),
    analyst_evidence=(),
    supersedes_feedback_id=None,
    revision=0,
):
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
        analyst_evidence=tuple(analyst_evidence),
        challenge_resolutions=tuple(challenge_resolutions),
        supersedes_feedback_id=supersedes_feedback_id,
        revision=revision,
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
            value={"process": "custom_process.exe"},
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

    def test_phase3b_acknowledged_and_unresolved_material_challenges_block_approve_and_modify(self):
        record = make_challenged_record("mat-block")
        self.feedback_service.record_decision(record)
        review = self.service.ensure_review(record, now=NOW)
        self.assertTrue(review["required"])
        self.assertTrue(review["has_unresolved_material_challenges"])
        blocking_id = review["blocking_challenge_ids"][0]
        self.assigned_in_review(record, "mat-block")

        # 1. Unresolved material challenge blocks APPROVE and MODIFY cleanly with rollback
        for action in (Action.APPROVE, Action.MODIFY):
            before_history = self.service.history(record.decision_id)
            ev = feedback_for(record, "reviewer-a", action, f"fb-unres-{action.value}")
            with self.assertRaisesRegex(ReviewError, "material challenges remain unresolved"):
                self.service.submit_feedback(record.decision_id, self.reviewer, ev, now=NOW)
            self.assertEqual(self.store.get_review(record.decision_id)["status"], ReviewState.IN_REVIEW.value)
            self.assertEqual(self.service.history(record.decision_id), before_history)
            self.assertEqual(self.store.list_feedback_events(record.decision_id), ())

        # 2. ACKNOWLEDGED_BY_ANALYST does NOT clear blocking state for APPROVE or MODIFY
        ack_res = ChallengeResolution(
            challenge_id=blocking_id,
            status=ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
            rationale="Acknowledged missing identity gap without supplying proof.",
        )
        for action in (Action.APPROVE, Action.MODIFY):
            ev = feedback_for(
                record, "reviewer-a", action, f"fb-ack-{action.value}",
                challenge_resolutions=(ack_res,),
            )
            with self.assertRaisesRegex(ReviewError, "material challenges remain unresolved"):
                self.service.submit_feedback(record.decision_id, self.reviewer, ev, now=NOW)
            self.assertEqual(self.store.list_feedback_events(record.decision_id), ())

        # 3. REQUEST_MORE_EVIDENCE and ACKNOWLEDGED_BY_ANALYST preserve challenge state cleanly
        req_ev = feedback_for(
            record, "reviewer-a", Action.REQUEST_MORE_EVIDENCE, "fb-req-ack",
            challenge_resolutions=(ack_res,),
        )
        req_review, _ = self.service.submit_feedback(record.decision_id, self.reviewer, req_ev, now=NOW)
        self.assertEqual(req_review["status"], ReviewState.MORE_EVIDENCE_REQUESTED.value)
        self.assertEqual(req_review["blocking_challenge_ids"], [blocking_id])
        self.assertEqual(req_review["challenge_resolutions"][0]["status"], ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST.value)

        # 4. Valid RESOLVED_WITH_EVIDENCE clears blocking challenge and permits APPROVE
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "assign:recheck", now=NOW)
        self.service.start(record.decision_id, self.reviewer, "start:recheck", now=NOW)
        id_ev = EvidenceItem(
            evidence_id="analyst:idp-verified",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="compromised_svc_token",
            source_id="corp-idp-siem",
            source_name="Corporate IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "corp-idp-siem"},
            },
            relevance="Verified identity anomaly for execution window.",
        )
        valid_res = ChallengeResolution(
            challenge_id=blocking_id,
            status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
            rationale="Supplied corporate IdP telemetry closing identity gap.",
            supporting_evidence_ids=(id_ev.evidence_id,),
            target_scope="investigation",
            target_id=record.context.investigation_id,
        )
        approve_ev = feedback_for(
            record, "reviewer-a", Action.APPROVE, "fb-approve-resolved",
            analyst_evidence=(id_ev,),
            challenge_resolutions=(valid_res,),
        )
        approved_review, receipt = self.service.submit_feedback(record.decision_id, self.reviewer, approve_ev, now=NOW)
        self.assertEqual(approved_review["status"], ReviewState.RESOLVED.value)
        self.assertFalse(approved_review["has_unresolved_material_challenges"])
        self.assertEqual(approved_review["blocking_challenge_ids"], [])
        self.assertEqual(approved_review["challenge_resolutions"][0]["status"], ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE.value)
        self.assertEqual(receipt.feedback_id, "fb-approve-resolved")

    def test_phase3b_reject_preserves_challenges_and_advisory_does_not_block(self):
        # REJECT preserves unresolved material challenges accurately
        rej_rec = make_challenged_record("mat-reject")
        self.feedback_service.record_decision(rej_rec)
        rej_review = self.service.ensure_review(rej_rec, now=NOW)
        blocking_id = rej_review["blocking_challenge_ids"][0]
        self.assigned_in_review(rej_rec, "mat-reject")
        rej_ev = feedback_for(rej_rec, "reviewer-a", Action.REJECT, "fb-reject-preserves")
        rejected_review, _ = self.service.submit_feedback(rej_rec.decision_id, self.reviewer, rej_ev, now=NOW)
        self.assertEqual(rejected_review["status"], ReviewState.RESOLVED.value)
        self.assertTrue(rejected_review["has_unresolved_material_challenges"])
        self.assertEqual(rejected_review["blocking_challenge_ids"], [blocking_id])
        self.assertEqual(rejected_review["challenge_resolutions"][0]["status"], ChallengeResolutionStatus.UNRESOLVED.value)

        # Advisory challenges alone do not force review or block completion
        adv_rec = make_challenged_record("adv-only", advisory_only=True)
        self.feedback_service.record_decision(adv_rec)
        adv_review = self.service.ensure_review(adv_rec, now=NOW)
        self.assertFalse(adv_review["required"])
        self.assertEqual(adv_review["status"], ReviewState.NOT_REQUIRED.value)
        self.assertFalse(adv_review["has_unresolved_material_challenges"])
        self.assertEqual(adv_review["blocking_challenge_ids"], [])
        self.assertEqual(len(adv_review["challenge_resolutions"]), 1)
        self.assertEqual(adv_review["challenge_resolutions"][0]["materiality"], "advisory")

    def test_phase3b_correction_reopens_challenge_and_blocks_reapproval(self):
        record = make_challenged_record("reopen-flow")
        self.feedback_service.record_decision(record)
        initial_review = self.service.ensure_review(record, now=NOW)
        ch_id = initial_review["blocking_challenge_ids"][0]
        self.assigned_in_review(record, "reopen-1")

        id_ev = EvidenceItem(
            evidence_id="analyst:idp-initial",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="verified_sso_compromise",
            source_id="corp-idp",
            source_name="Corporate IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "corp-idp"},
            },
            relevance="Initial SSO proof.",
        )
        res_valid = ChallengeResolution(
            challenge_id=ch_id,
            status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
            rationale="Verified SSO anomaly.",
            supporting_evidence_ids=(id_ev.evidence_id,),
        )
        fb1 = feedback_for(
            record, "reviewer-a", Action.MODIFY, "fb-clear-1",
            analyst_evidence=(id_ev,),
            challenge_resolutions=(res_valid,),
        )
        cleared, _ = self.service.submit_feedback(record.decision_id, self.reviewer, fb1, now=NOW)
        self.assertEqual(cleared["status"], ReviewState.RESOLVED.value)
        self.assertFalse(cleared["has_unresolved_material_challenges"])

        # Reassign and supersede fb-clear-1 with REQUEST_MORE_EVIDENCE omitting resolution -> challenge reopens!
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "assign:reopen-2", now=NOW)
        self.service.start(record.decision_id, self.reviewer, "start:reopen-2", now=NOW)
        fb2 = feedback_for(
            record, "reviewer-a", Action.REQUEST_MORE_EVIDENCE, "fb-supersede-reopen",
            challenge_resolutions=(
                ChallengeResolution(
                    challenge_id=ch_id,
                    status=ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                    rationale="Prior SSO correlation retracted after log audit; awaiting verified identity log.",
                ),
            ),
            supersedes_feedback_id="fb-clear-1",
            revision=1,
        )
        reopened_rev, _ = self.service.submit_feedback(record.decision_id, self.reviewer, fb2, now=NOW)
        self.assertEqual(reopened_rev["status"], ReviewState.MORE_EVIDENCE_REQUESTED.value)
        self.assertTrue(reopened_rev["has_unresolved_material_challenges"])
        self.assertEqual(reopened_rev["reopened_challenge_ids"], [ch_id])
        self.assertTrue(reopened_rev["challenge_resolutions"][0]["reopened"])
        self.assertEqual(len(reopened_rev["challenge_resolutions"][0]["history"]), 2)

        # Subsequent approval attempt without re-resolving reopened challenge is blocked
        self.service.assign(record.decision_id, self.manager, "reviewer-b", "assign:reopen-3", now=NOW)
        self.service.start(record.decision_id, self.other_reviewer, "start:reopen-3", now=NOW)
        fb3_blocked = feedback_for(record, "reviewer-b", Action.APPROVE, "fb-reapprove-fail")
        with self.assertRaisesRegex(ReviewError, ch_id):
            self.service.submit_feedback(record.decision_id, self.other_reviewer, fb3_blocked, now=NOW)

        # Also verify omitting challenge_resolutions altogether in a correction reopens the challenge
        id_ev2 = EvidenceItem(
            evidence_id="analyst:idp-second",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="confirmed_idp_mfa_bypass",
            source_id="corp-idp-2",
            source_name="Corporate IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "corp-idp-2"},
            },
            relevance="Second verified SSO proof.",
        )
        fb3_ok = feedback_for(
            record, "reviewer-b", Action.APPROVE, "fb-reapprove-ok",
            analyst_evidence=(id_ev2,),
            challenge_resolutions=(
                ChallengeResolution(
                    challenge_id=ch_id,
                    status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                    rationale="Re-resolved with verified MFA bypass telemetry.",
                    supporting_evidence_ids=(id_ev2.evidence_id,),
                ),
            ),
        )
        resolved_again, _ = self.service.submit_feedback(record.decision_id, self.other_reviewer, fb3_ok, now=NOW)
        self.assertEqual(resolved_again["status"], ReviewState.RESOLVED.value)
        self.assertEqual(resolved_again["reopened_challenge_ids"], [])

        # Direct superseding correction via FeedbackService omitting resolution reopens projection
        self.feedback_service.record_feedback(
            feedback_for(
                record, "reviewer-b", Action.REJECT, "fb-omit-reopen",
                supersedes_feedback_id="fb-reapprove-ok",
                revision=1,
            )
        )
        live = self.service.get_review(record.decision_id, now=NOW)
        self.assertTrue(live["has_unresolved_material_challenges"])
        self.assertEqual(live["reopened_challenge_ids"], [ch_id])

    def test_phase3b_historical_records_and_authorization_idempotency_remain_intact(self):
        # Historical decision without Phase 3A metadata loads cleanly in ReviewService & FeedbackStore
        record = make_record("hist-compat")
        legacy_dict = record.to_dict()
        legacy_dict["decision_report"]["metadata"]["decision"].pop("independent_challenges", None)
        legacy_dict["decision_report"]["metadata"]["decision"].pop("evidence_sufficiency", None)
        legacy_record = DecisionAuditRecord.from_dict(legacy_dict)
        self.feedback_service.record_decision(legacy_record)
        legacy_review = self.service.ensure_review(legacy_record, now=NOW)
        self.assertFalse(legacy_review["has_unresolved_material_challenges"])
        self.assertEqual(legacy_review["challenge_resolutions"], [])
        self.assigned_in_review(legacy_record, "hist-compat")

        # Authorization still rejects wrong analyst even with valid resolution
        challenged = make_challenged_record("auth-idem")
        self.feedback_service.record_decision(challenged)
        self.service.ensure_review(challenged, now=NOW)
        self.assigned_in_review(challenged, "auth-idem")
        wrong_actor_ev = feedback_for(challenged, "reviewer-b", Action.REJECT, "fb-wrong-actor")
        with self.assertRaises(ReviewAuthorizationError):
            self.service.submit_feedback(challenged.decision_id, self.other_reviewer, wrong_actor_ev, now=NOW)

        # Idempotent replay works and changed resolutions on same key fail
        ch_id = self.service.get_review(challenged.decision_id, now=NOW)["blocking_challenge_ids"][0]
        req1 = feedback_for(
            challenged, "reviewer-a", Action.REQUEST_MORE_EVIDENCE, "fb-idem-1",
            challenge_resolutions=(
                ChallengeResolution(ch_id, ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST, "Initial ack."),
            ),
        )
        first_rev, first_rcpt = self.service.submit_feedback(challenged.decision_id, self.reviewer, req1, now=NOW)
        replay_rev, replay_rcpt = self.service.submit_feedback(challenged.decision_id, self.reviewer, req1, now=NOW)
        self.assertIsNotNone(first_rcpt)
        self.assertIsNone(replay_rcpt)
        self.assertEqual(replay_rev["status"], first_rev["status"])
        altered = feedback_for(
            challenged, "reviewer-a", Action.REQUEST_MORE_EVIDENCE, "fb-idem-1",
            challenge_resolutions=(),
        )
        with self.assertRaisesRegex(ReviewError, "Idempotency key was reused"):
            self.service.submit_feedback(challenged.decision_id, self.reviewer, altered, now=NOW)

    def test_multiple_material_challenges_require_all_resolved_for_approve_and_modify(self) -> None:
        from datetime import timedelta
        from decision.contracts import (
            AgentFinding,
            AgentReport,
            ChallengeCategory,
            ChallengeMateriality,
            ChallengeRecord,
            EvidenceItem,
            EvidenceKind,
            InvestigationContext,
            ReportStatus,
        )
        from feedback.models import (
            AnalystFeedbackEvent,
            ChallengeResolution,
            ChallengeResolutionStatus,
            DecisionAuditRecord,
        )

        ev_1 = EvidenceItem(
            evidence_id="ev-multi-1",
            kind=EvidenceKind.OBSERVED,
            value={"command_line": "powershell.exe -enc SQBFAFgA"},
            source_id="source:edr",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "observed", "value": "source:edr"}},
            relevance="EDR command line telemetry",
        )
        ev_2 = EvidenceItem(
            evidence_id="ev-multi-2",
            kind=EvidenceKind.OBSERVED,
            value={"hostname": "host-9"},
            source_id="source:siem",
            source_name="SIEM",
            provenance={"category": "security_event_context", "field_path": "host.hostname", "source": {"status": "observed", "value": "source:siem"}},
            relevance="Host identifier",
        )
        ch_1 = ChallengeRecord(
            category=ChallengeCategory.SHARED_SOURCE_DEPENDENCE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="T1059",
            affected_conclusion="TI T1059",
            challenged_assumption="Single source EDR.",
            materiality_rationale="Material single-source claim.",
            challenged_finding_refs=("threat_intelligence:f1",),
            supporting_evidence_ids=("ev-multi-1",),
        )
        ch_2 = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="impact",
            affected_conclusion="risk_assessment.impact",
            challenged_assumption="Missing asset criticality.",
            materiality_rationale="Impact cannot be assessed without asset criticality.",
            missing_context_categories=("asset_and_vulnerability_context",),
        )
        record = DecisionAuditRecord(
            decision_id="dec-multi-mat",
            created_at=NOW,
            context=InvestigationContext(
                investigation_id="inv-multi-mat",
                alert_id="a-multi",
                evidence=(ev_1, ev_2),
            ),
            source_reports=(
                AgentReport(
                    investigation_id="inv-multi-mat",
                    agent_id="threat_intelligence",
                    agent_version="test",
                    timestamp=NOW,
                    status=ReportStatus.COMPLETED,
                    findings=(
                        AgentFinding(
                            finding_id="f1",
                            statement="PowerShell execution observed.",
                            status="supported",
                            evidence_ids=("ev-multi-1",),
                            attributes={"target_id": "T1059"},
                        ),
                    ),
                    evidence=(ev_1,),
                ),
            ),
            decision_report=AgentReport(
                investigation_id="inv-multi-mat",
                agent_id="decision_intelligence",
                agent_version="test",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
                findings=(),
                metadata={
                    "decision": {
                        "independent_challenges": [ch_1.to_dict(), ch_2.to_dict()],
                    }
                },
            ),
        )
        self.feedback_service.record_decision(record)
        self.service.ensure_review(record, now=NOW)
        self.assigned_in_review(record, suffix="multi")

        ind_ev = EvidenceItem(
            evidence_id="ev-multi-ind",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"command_line": "powershell.exe -enc SQBFAFgA"},
            source_id="source:sysmon",
            source_name="Sysmon",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "analyst_supplied", "value": "source:sysmon"}},
            relevance="Sysmon command line telemetry",
        )
        # Resolving only 1 of 2 material challenges must still block APPROVE and MODIFY
        for idx, action in enumerate((Action.APPROVE, Action.MODIFY), start=1):
            with self.assertRaisesRegex(ReviewError, "material challenge"):
                self.service.submit_feedback(
                    record.decision_id,
                    self.reviewer,
                    AnalystFeedbackEvent(
                        feedback_id=f"fb-partial-{idx}",
                        idempotency_key=f"k:fb-partial-{idx}",
                        decision_id=record.decision_id,
                        analyst_id="reviewer-a",
                        recorded_at=NOW,
                        action=action,
                        rationale="Only resolved first challenge.",
                        selected_action="retain_for_monitoring",
                        analyst_evidence=(ind_ev,),
                        challenge_resolutions=(
                            ChallengeResolution(
                                ch_1.challenge_id,
                                ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                                "Sysmon corroborates.",
                                supporting_evidence_ids=("ev-multi-ind",),
                            ),
                        ),
                    ),
                    now=NOW,
                )

        # Resolve first challenge cleanly via REQUEST_MORE_EVIDENCE, then prove same-timestamp
        # tie-break (fb-z-first followed by fb-a-second) + multi-step reopening still blocks
        self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            AnalystFeedbackEvent(
                feedback_id="fb-resolve-one",
                idempotency_key="k:fb-resolve-one",
                decision_id=record.decision_id,
                analyst_id="reviewer-a",
                recorded_at=NOW,
                action=Action.REQUEST_MORE_EVIDENCE,
                rationale="Resolved ch_1 first.",
                analyst_evidence=(ind_ev,),
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_1.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Sysmon corroborates.",
                        supporting_evidence_ids=("ev-multi-ind",),
                    ),
                ),
            ),
            now=NOW,
        )
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "reassign:1", now=NOW)
        self.service.start(record.decision_id, self.reviewer, "resume:1", now=NOW)
        impact_ev = EvidenceItem(
            evidence_id="ev-impact-cmdb",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="tier_1_critical",
            source_id="source:cmdb",
            source_name="CMDB",
            provenance={"category": "asset_and_vulnerability_context", "field_path": "asset.criticality", "source": {"status": "analyst_supplied", "value": "source:cmdb"}},
            relevance="CMDB asset criticality",
        )
        # Same timestamp NOW: insert "fb-z-first" resolving ch_2, then supersede with "fb-a-second" acknowledging ch_2
        self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            AnalystFeedbackEvent(
                feedback_id="fb-z-first",
                idempotency_key="k:fb-z-first",
                decision_id=record.decision_id,
                analyst_id="reviewer-a",
                recorded_at=NOW,
                action=Action.REQUEST_MORE_EVIDENCE,
                rationale="Tentatively resolved ch_2.",
                analyst_evidence=(impact_ev,),
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_2.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "CMDB tier 1.",
                        supporting_evidence_ids=("ev-impact-cmdb",),
                    ),
                ),
            ),
            now=NOW,
        )
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "reassign:2", now=NOW)
        self.service.start(record.decision_id, self.reviewer, "resume:2", now=NOW)
        self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            AnalystFeedbackEvent(
                feedback_id="fb-a-second",
                idempotency_key="k:fb-a-second",
                decision_id=record.decision_id,
                analyst_id="reviewer-a",
                recorded_at=NOW,
                action=Action.REQUEST_MORE_EVIDENCE,
                rationale="Reopening ch_2 pending owner verification (same-timestamp correction).",
                supersedes_feedback_id="fb-z-first",
                revision=1,
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_2.challenge_id,
                        ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                        "CMDB tag stale; reopened.",
                    ),
                ),
            ),
            now=NOW,
        )
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "reassign:3", now=NOW)
        self.service.start(record.decision_id, self.reviewer, "resume:3", now=NOW)
        # Even though "fb-a-second" < "fb-z-first" alphabetically at equal NOW, rowid ordering
        # keeps fb-a-second active so ch_2 is reopened and blocks APPROVE
        with self.assertRaisesRegex(ReviewError, "material challenge"):
            self.service.submit_feedback(
                record.decision_id,
                self.reviewer,
                AnalystFeedbackEvent(
                    feedback_id="fb-approve-blocked",
                    idempotency_key="k:fb-approve-blocked",
                    decision_id=record.decision_id,
                    analyst_id="reviewer-a",
                    recorded_at=NOW + timedelta(seconds=1),
                    action=Action.APPROVE,
                    rationale="Attempt approve after reopen.",
                    selected_action="retain_for_monitoring",
                ),
                now=NOW + timedelta(seconds=1),
            )

        # Multi-step re-resolution (rev=2 superseding fb-a-second) clears ch_2 and allows APPROVE
        impact_ev_v2 = EvidenceItem(
            evidence_id="ev-impact-owner",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"asset_criticality": "critical", "owner": "sec-ops"},
            source_id="analyst:reviewer-a",
            source_name="SOC Analyst",
            provenance={"category": "asset_and_vulnerability_context", "field_path": "asset.criticality", "source": {"status": "analyst_supplied", "value": "analyst:reviewer-a"}},
            relevance="Analyst-verified asset owner criticality",
        )
        approved, _ = self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            AnalystFeedbackEvent(
                feedback_id="fb-m-re-resolve",
                idempotency_key="k:fb-m-re-resolve",
                decision_id=record.decision_id,
                analyst_id="reviewer-a",
                recorded_at=NOW + timedelta(seconds=2),
                action=Action.APPROVE,
                rationale="Verified asset criticality with asset owner.",
                selected_action="retain_for_monitoring",
                supersedes_feedback_id="fb-a-second",
                revision=2,
                analyst_evidence=(impact_ev_v2,),
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_2.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Owner confirmed critical tier.",
                        supporting_evidence_ids=("ev-impact-owner",),
                    ),
                ),
            ),
            now=NOW + timedelta(seconds=2),
        )
        self.assertEqual(approved["status"], ReviewState.RESOLVED.value)
        proj = {
            item["challenge_id"]: item
            for item in self.feedback_service.project_challenge_resolutions(record.decision_id)["challenges"]
        }
        self.assertEqual(proj[ch_2.challenge_id]["status"], ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE.value)
        self.assertFalse(proj[ch_2.challenge_id]["blocking"])

    def test_blocked_approve_rolls_back_reliability_and_optional_feedback_validates_challenges(self) -> None:
        from feedback.models import (
            EvaluationBasis,
            FindingAssessment,
            FindingDisposition,
            report_fingerprint,
        )

        challenged = make_challenged_record("dec-rollback-rel")
        ch_id = challenged.decision_report.metadata["decision"]["independent_challenges"][0]["challenge_id"]
        first_report = challenged.source_reports[0]
        first_finding = first_report.findings[0]
        self.feedback_service.record_decision(challenged)
        self.service.ensure_review(challenged, now=NOW)
        self.assigned_in_review(challenged, suffix="rollback")

        initial_state = self.feedback_service.get_reliability_state(first_report.agent_id)
        initial_updates = self.feedback_service.list_reliability_updates(first_report.agent_id)

        # Submitting APPROVE with a valid FindingAssessment while a material challenge is unresolved
        # must roll back completely: neither feedback, reliability projection, nor reliability updates persist.
        with self.assertRaisesRegex(ReviewError, "material challenge"):
            self.service.submit_feedback(
                challenged.decision_id,
                self.reviewer,
                feedback_for(
                    challenged,
                    "reviewer-a",
                    Action.APPROVE,
                    "fb-blocked-rollback",
                    assessment=FindingAssessment(
                        agent_id=first_report.agent_id,
                        report_fingerprint=report_fingerprint(first_report),
                        finding_id=first_finding.finding_id,
                        disposition=FindingDisposition.UPHELD,
                        evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
                        rationale="Supported finding upheld alongside blocked resolution.",
                        evidence_ids=first_finding.evidence_ids,
                    ),
                    challenge_resolutions=(
                        ChallengeResolution(
                            ch_id,
                            ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                            "Acked only, should fail approve and roll back reliability update.",
                        ),
                    ),
                ),
                now=NOW,
            )

        self.assertEqual(self.feedback_service.get_reliability_state(first_report.agent_id), initial_state)
        self.assertEqual(self.feedback_service.list_reliability_updates(first_report.agent_id), initial_updates)
        self.assertEqual(self.store.list_feedback_events(challenged.decision_id), ())

        # Optional feedback on NOT_REQUIRED (advisory-only) decision also validates ChallengeResolution
        advisory = make_challenged_record("dec-opt-ch", advisory_only=True)
        adv_ch_id = advisory.decision_report.metadata["decision"]["independent_challenges"][0]["challenge_id"]
        self.feedback_service.record_decision(advisory)
        self.service.ensure_review(advisory, now=NOW)
        with self.assertRaises(ValueError):
            self.service.submit_optional_feedback(
                advisory.decision_id,
                self.reviewer,
                feedback_for(
                    advisory,
                    "reviewer-a",
                    Action.REQUEST_MORE_EVIDENCE,
                    "fb-opt-bad-ch",
                    challenge_resolutions=(
                        ChallengeResolution(
                            "nonexistent-advisory-ch",
                            ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                            "Should fail validation.",
                        ),
                    ),
                ),
            )
        review_opt, opt_receipt = self.service.submit_optional_feedback(
            advisory.decision_id,
            self.reviewer,
            feedback_for(
                advisory,
                "reviewer-a",
                Action.REQUEST_MORE_EVIDENCE,
                "fb-opt-valid-ack",
                challenge_resolutions=(
                    ChallengeResolution(
                        adv_ch_id,
                        ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                        "Advisory challenge noted.",
                    ),
                ),
            ),
        )
        self.assertEqual(review_opt["status"], "NOT_REQUIRED")
        self.assertEqual(opt_receipt.feedback_id, "fb-opt-valid-ack")
        adv_proj = {
            item["challenge_id"]: item
            for item in self.feedback_service.project_challenge_resolutions(advisory.decision_id)["challenges"]
        }
        self.assertEqual(adv_proj[adv_ch_id]["status"], ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST.value)
        self.assertFalse(adv_proj[adv_ch_id]["blocking"])

    def test_phase3c1_direct_correction_reopens_resolved_review_resets_sla_and_expires(self) -> None:
        record = make_challenged_record("phase3c1-reopen")
        self.feedback_service.record_decision(record)
        review = self.service.ensure_review(record, now=NOW)
        ch_id = review["blocking_challenge_ids"][0]
        self.assigned_in_review(record, "phase3c1-1")

        valid_id = EvidenceItem(
            evidence_id="analyst:c1-idp",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="verified_token_replay",
            source_id="corp-idp",
            source_name="Corporate IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "corp-idp"},
            },
            relevance="Verified IdP telemetry.",
        )
        resolved_review, _ = self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            feedback_for(
                record,
                "reviewer-a",
                Action.APPROVE,
                "fb-c1-approve",
                analyst_evidence=(valid_id,),
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "IdP confirms anomaly.",
                        supporting_evidence_ids=("analyst:c1-idp",),
                    ),
                ),
            ),
            now=NOW,
        )
        self.assertEqual(resolved_review["status"], ReviewState.RESOLVED.value)

        # Direct FeedbackService correction at T+10h reopens the material challenge
        reopen_time = NOW + timedelta(hours=10)
        self.feedback_service.record_feedback(
            feedback_for(
                record,
                "reviewer-a",
                Action.REQUEST_MORE_EVIDENCE,
                "fb-c1-reopen",
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_id,
                        ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                        "Retracting initial IdP correlation.",
                    ),
                ),
                supersedes_feedback_id="fb-c1-approve",
                revision=1,
            )
        )
        reopened = next(
            item
            for item in self.service.list_reviews(now=reopen_time)
            if item["decision_id"] == record.decision_id
        )
        self.assertEqual(reopened["status"], ReviewState.ASSIGNED.value)
        self.assertTrue(reopened["has_unresolved_material_challenges"])
        self.assertEqual(reopened["reopened_challenge_ids"], [ch_id])
        self.assertIn("reopened_material_challenges", reopened["reasons"])
        self.assertIsNone(reopened["resolved_at"])
        self.assertEqual(
            reopened["due_at"],
            (reopen_time + timedelta(hours=self.service.due_hours)).isoformat().replace("+00:00", "Z"),
        )
        self.assertEqual(
            reopened["expires_at"],
            (reopen_time + timedelta(hours=self.service.expiry_hours)).isoformat().replace("+00:00", "Z"),
        )
        history = self.service.history(record.decision_id)
        self.assertEqual(history[-1]["event"], "review_reopened")
        self.assertEqual(history[-1]["from_state"], ReviewState.RESOLVED.value)
        self.assertEqual(history[-1]["to_state"], ReviewState.ASSIGNED.value)

        # Calling start then APPROVE without resolving remains blocked
        self.service.start(record.decision_id, self.reviewer, "start:c1-reopened", now=reopen_time)
        with self.assertRaisesRegex(ReviewError, "material challenges remain unresolved"):
            self.service.submit_feedback(
                record.decision_id,
                self.reviewer,
                feedback_for(record, "reviewer-a", Action.APPROVE, "fb-c1-blocked"),
                now=reopen_time,
            )

        # Time-based processing later expires the reopened review cleanly (does not skip it)
        expiry_time = reopen_time + timedelta(hours=self.service.expiry_hours)
        self.service.process_time_events(now=expiry_time)
        expired = self.store.get_review(record.decision_id)
        self.assertEqual(expired["status"], ReviewState.EXPIRED.value)

    def test_phase3c1_multi_event_reopen_fb_res_fb_approve_fb_corr_res(self) -> None:
        record = make_challenged_record("phase3c1-multi-reopen")
        self.feedback_service.record_decision(record)
        review = self.service.ensure_review(record, now=NOW)
        ch_id = review["blocking_challenge_ids"][0]
        self.assigned_in_review(record, "multi-ev-1")

        valid_id = EvidenceItem(
            evidence_id="analyst:mev-idp",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="verified_mfa_replay",
            source_id="corp-idp",
            source_name="Corporate IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "corp-idp"},
            },
            relevance="Verified IdP telemetry.",
        )
        # 1. fb-res resolves the challenge during REQUEST_MORE_EVIDENCE
        self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            feedback_for(
                record,
                "reviewer-a",
                Action.REQUEST_MORE_EVIDENCE,
                "fb-res",
                analyst_evidence=(valid_id,),
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "IdP confirms anomaly.",
                        supporting_evidence_ids=("analyst:mev-idp",),
                    ),
                ),
            ),
            now=NOW,
        )
        self.service.assign(record.decision_id, self.manager, "reviewer-a", "mev-assign-2", now=NOW)
        self.service.start(record.decision_id, self.reviewer, "mev-start-2", now=NOW)

        # 2. fb-approve subsequently approves without re-sending challenge_resolutions -> RESOLVED
        resolved, _ = self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            feedback_for(record, "reviewer-a", Action.APPROVE, "fb-approve"),
            now=NOW,
        )
        self.assertEqual(resolved["status"], ReviewState.RESOLVED.value)
        self.assertEqual(resolved["feedback_id"], "fb-approve")

        # 3. fb-corr-res supersedes fb-res (not fb-approve) at same timestamp NOW, reopening the challenge
        self.feedback_service.record_feedback(
            feedback_for(
                record,
                "reviewer-a",
                Action.REQUEST_MORE_EVIDENCE,
                "fb-corr-res",
                challenge_resolutions=(
                    ChallengeResolution(
                        ch_id,
                        ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                        "IdP log retracted after key rotation audit.",
                    ),
                ),
                supersedes_feedback_id="fb-res",
                revision=1,
            )
        )

        # Review transitions out of RESOLVED at T+6h, resets SLA, and records review_reopened
        reopen_time = NOW + timedelta(hours=6)
        reopened = self.service.get_review(record.decision_id, now=reopen_time)
        self.assertEqual(reopened["status"], ReviewState.ASSIGNED.value)
        self.assertTrue(reopened["has_unresolved_material_challenges"])
        self.assertEqual(reopened["reopened_challenge_ids"], [ch_id])
        self.assertEqual(reopened["blocking_challenge_ids"], [ch_id])
        expected_due = (reopen_time + timedelta(hours=self.service.due_hours)).isoformat().replace("+00:00", "Z")
        expected_exp = (reopen_time + timedelta(hours=self.service.expiry_hours)).isoformat().replace("+00:00", "Z")
        self.assertEqual(reopened["due_at"], expected_due)
        self.assertEqual(reopened["expires_at"], expected_exp)
        history = self.service.history(record.decision_id)
        self.assertEqual(history[-1]["event"], "review_reopened")
        self.assertEqual(history[-1]["to_state"], ReviewState.ASSIGNED.value)

        # Repeated reconciliation later does not re-reopen or reset SLA again
        later = reopen_time + timedelta(hours=4)
        repeated = self.service.get_review(record.decision_id, now=later)
        self.assertEqual(repeated["status"], ReviewState.ASSIGNED.value)
        self.assertEqual(repeated["due_at"], expected_due)
        self.assertEqual(repeated["expires_at"], expected_exp)
        self.assertEqual(len(self.service.history(record.decision_id)), len(history))

        # Start and submit an intentional REJECT -> stays RESOLVED even across later time events
        self.service.start(record.decision_id, self.reviewer, "mev-start-reject", now=later)
        rejected, _ = self.service.submit_feedback(
            record.decision_id,
            self.reviewer,
            feedback_for(record, "reviewer-a", Action.REJECT, "fb-later-reject"),
            now=later,
        )
        self.assertEqual(rejected["status"], ReviewState.RESOLVED.value)
        still_resolved = self.service.get_review(
            record.decision_id,
            now=later + timedelta(hours=1),
        )
        self.assertEqual(still_resolved["status"], ReviewState.RESOLVED.value)

        # Verify time processing expires a reopened multi-event review if not rejected/completed
        rec_exp = make_challenged_record("phase3c1-multi-reopen-exp")
        self.feedback_service.record_decision(rec_exp)
        rev_exp = self.service.ensure_review(rec_exp, now=NOW)
        ch_exp = rev_exp["blocking_challenge_ids"][0]
        self.assigned_in_review(rec_exp, "multi-ev-exp")
        ev_exp = EvidenceItem(
            evidence_id="analyst:mev-exp-idp",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="verified_mfa_replay",
            source_id="corp-idp",
            source_name="Corporate IdP",
            provenance={"category": "identity_telemetry", "field_path": "authentication_events.status", "source": {"status": "analyst_supplied", "value": "corp-idp"}},
            relevance="Verified IdP telemetry.",
        )
        self.service.submit_feedback(
            rec_exp.decision_id,
            self.reviewer,
            feedback_for(
                rec_exp,
                "reviewer-a",
                Action.REQUEST_MORE_EVIDENCE,
                "fb-res-exp",
                analyst_evidence=(ev_exp,),
                challenge_resolutions=(ChallengeResolution(ch_exp, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Ok.", ("analyst:mev-exp-idp",)),),
            ),
            now=NOW,
        )
        self.service.assign(rec_exp.decision_id, self.manager, "reviewer-a", "mev-exp-assign-2", now=NOW)
        self.service.start(rec_exp.decision_id, self.reviewer, "mev-exp-start-2", now=NOW)
        self.service.submit_feedback(rec_exp.decision_id, self.reviewer, feedback_for(rec_exp, "reviewer-a", Action.APPROVE, "fb-app-exp"), now=NOW)
        self.feedback_service.record_feedback(
            feedback_for(
                rec_exp,
                "reviewer-a",
                Action.REQUEST_MORE_EVIDENCE,
                "fb-corr-exp",
                challenge_resolutions=(ChallengeResolution(ch_exp, ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST, "Reopened."),),
                supersedes_feedback_id="fb-res-exp",
                revision=1,
            )
        )
        reopen_t2 = NOW + timedelta(hours=2)
        self.service.get_review(rec_exp.decision_id, now=reopen_t2)
        self.service.process_time_events(now=reopen_t2 + timedelta(hours=self.service.expiry_hours))
        self.assertEqual(self.store.get_review(rec_exp.decision_id)["status"], ReviewState.EXPIRED.value)


if __name__ == "__main__":
    unittest.main(verbosity=2)
