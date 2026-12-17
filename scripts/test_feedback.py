"""Focused tests for auditable analyst feedback and adaptive reliability."""

import os
import stat
import sys
import sqlite3
import hashlib
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.decision_intelligence import (  # noqa: E402
    DecisionIntelligenceAgent,
    ReliabilityTier,
)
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
    canonical_json,
    report_fingerprint,
)
from feedback.service import FeedbackService, IdempotencyConflictError  # noqa: E402
from feedback.store import (  # noqa: E402
    CURRENT_SCHEMA_VERSION,
    FeedbackStore,
)


NOW = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)


def evidence(evidence_id, value, *, source_id=None, kind=EvidenceKind.OBSERVED):
    source_id = source_id or f"source:{evidence_id}"
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,
        value=value,
        source_id=source_id,
        source_name="synthetic telemetry",
        provenance={
            "category": "security_event_context",
            "field_path": f"event.{evidence_id}",
            "source": {"status": kind.value, "value": source_id},
        },
        relevance="Synthetic test evidence.",
    )


def make_report(agent_id, findings=(), evidence_items=()):
    return AgentReport(
        investigation_id="INV-1",
        agent_id=agent_id,
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
        findings=tuple(findings),
        evidence=tuple(evidence_items),
    )


def make_record(
    decision_id,
    *,
    threat_findings=None,
    threat_evidence=None,
    threat_status=ReportStatus.COMPLETED,
    context_findings=(),
    context_evidence=(),
):
    investigation_id = f"INV-{decision_id}"
    if threat_evidence is None:
        threat_evidence = (evidence(f"telemetry-{decision_id}", 443),)
    threat_evidence = tuple(threat_evidence)
    if threat_findings is None:
        threat_findings = (
            AgentFinding(
                finding_id=f"finding-{decision_id}",
                statement="Synthetic source-backed threat finding.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(threat_evidence[0].evidence_id,),
                attributes={"decision_target": "threat_activity"},
            ),
        )
    threat_findings = tuple(threat_findings)
    threat_report = AgentReport(
        investigation_id=investigation_id,
        agent_id="threat_intelligence",
        agent_version="1.0.0",
        timestamp=NOW,
        status=threat_status,
        findings=threat_findings,
        evidence=threat_evidence,
    )
    risk_report = AgentReport(
        investigation_id=investigation_id,
        agent_id="risk_assessment",
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
    )
    context_report = AgentReport(
        investigation_id=investigation_id,
        agent_id="context_analysis",
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
        findings=tuple(context_findings),
        evidence=tuple(context_evidence),
    )
    context = InvestigationContext(investigation_id=investigation_id)
    reports = (threat_report, risk_report, context_report)
    decision_report = DecisionIntelligenceAgent().decide(
        context, reports, timestamp=NOW
    )
    return DecisionAuditRecord(
        decision_id=decision_id,
        created_at=NOW,
        context=context,
        source_reports=reports,
        decision_report=decision_report,
    )


def assessment(
    record,
    agent_id,
    finding_id,
    disposition,
    *,
    rationale="Analyst reviewed the cited source evidence.",
    evidence_ids=None,
    basis=EvaluationBasis.FACTUAL_ACCURACY,
    report=None,
):
    if report is None:
        report = next(
            item for item in record.source_reports
            if item.agent_id == agent_id
        )
    finding = next(
        item for item in report.findings
        if item.finding_id == finding_id
    )
    return FindingAssessment(
        agent_id=agent_id,
        report_fingerprint=report_fingerprint(report),
        finding_id=finding_id,
        disposition=disposition,
        evaluation_basis=basis,
        rationale=rationale,
        evidence_ids=tuple(evidence_ids or finding.evidence_ids),
    )


def feedback_event(
    record,
    feedback_id,
    assessments=(),
    *,
    action=Action.APPROVE,
    rationale="Analyst decision recorded for review.",
    idempotency_key=None,
    supersedes_feedback_id=None,
    revision=0,
    analyst_evidence=(),
):
    return AnalystFeedbackEvent(
        feedback_id=feedback_id,
        idempotency_key=idempotency_key or f"idempotency:{feedback_id}",
        decision_id=record.decision_id,
        analyst_id="analyst-pseudonym-1",
        recorded_at=NOW,
        action=action,
        selected_action=(
            "review_evidence"
            if action is Action.APPROVE
            else ("modified_review_action" if action is Action.MODIFY else None)
        ),
        rationale=rationale,
        finding_assessments=tuple(assessments),
        analyst_evidence=tuple(analyst_evidence),
        supersedes_feedback_id=supersedes_feedback_id,
        revision=revision,
    )


class FeedbackSubsystemTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "feedback.sqlite3"
        self.store = FeedbackStore(self.database_path)
        self.service = FeedbackService(self.store)

    def tearDown(self):
        self.store.close()
        self.temporary_directory.cleanup()

    def test_feedback_models_validate_actions_rationale_and_timestamp(self):
        record = make_record("decision-model")
        self.service.record_decision(record)

        for action in Action:
            event = feedback_event(
                record,
                f"model-{action.value}",
                action=action,
                rationale="The analyst recorded this explicit choice.",
            )
            self.assertEqual(event.action, action)
        with self.assertRaises(ValueError):
            feedback_event(
                record,
                "missing-rationale",
                rationale=" ",
            )
        with self.assertRaises(ValueError):
            AnalystFeedbackEvent(
                feedback_id="naive-time",
                idempotency_key="naive-time-key",
                decision_id=record.decision_id,
                analyst_id="analyst",
                recorded_at=datetime(2026, 12, 7),
                action=Action.REJECT,
                rationale="A timezone is required.",
            )

    def test_finding_attribution_requires_exact_report_finding_and_evidence(self):
        record = make_record("decision-attribution")
        self.service.record_decision(record)
        valid = assessment(
            record,
            "threat_intelligence",
            "finding-decision-attribution",
            FindingDisposition.UPHELD,
        )
        self.service.record_feedback(
            feedback_event(record, "valid-attribution", (valid,))
        )
        analyst_item = evidence(
            "analyst-evidence-attribution",
            "analyst-confirmed context",
            kind=EvidenceKind.ANALYST_SUPPLIED,
        )
        analyst_assessment = assessment(
            record,
            "threat_intelligence",
            "finding-decision-attribution",
            FindingDisposition.UPHELD,
            evidence_ids=(analyst_item.evidence_id,),
        )
        self.service.record_feedback(feedback_event(
            record,
            "analyst-evidence-attribution-event",
            (analyst_assessment,),
            analyst_evidence=(analyst_item,),
        ))

        unknown_finding = FindingAssessment(
            agent_id="threat_intelligence",
            report_fingerprint=valid.report_fingerprint,
            finding_id="not-in-report",
            disposition=FindingDisposition.UPHELD,
            evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
            rationale="This identifier is not present in the report.",
            evidence_ids=valid.evidence_ids,
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(feedback_event(
                record, "unknown-finding", (unknown_finding,)
            ))

        unknown_evidence = FindingAssessment(
            agent_id="threat_intelligence",
            report_fingerprint=valid.report_fingerprint,
            finding_id=valid.finding_id,
            disposition=FindingDisposition.UPHELD,
            evaluation_basis=EvaluationBasis.FACTUAL_ACCURACY,
            rationale="This evidence reference is unknown.",
            evidence_ids=("missing-evidence",),
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(feedback_event(
                record, "unknown-evidence", (unknown_evidence,)
            ))

    def test_action_only_and_partial_only_feedback_do_not_count(self):
        record = make_record("decision-no-outcome")
        self.service.record_decision(record)

        self.service.record_feedback(feedback_event(
            record,
            "action-only",
            action=Action.REQUEST_MORE_EVIDENCE,
            rationale="More endpoint telemetry is requested.",
        ))
        partial = assessment(
            record,
            "threat_intelligence",
            "finding-decision-no-outcome",
            FindingDisposition.PARTIALLY_UPHELD,
        )
        not_assessed = assessment(
            record,
            "threat_intelligence",
            "finding-decision-no-outcome",
            FindingDisposition.NOT_ASSESSED,
            rationale="The available evidence cannot resolve this finding.",
        )
        self.service.record_feedback(
            feedback_event(record, "partial-only", (partial,))
        )
        self.service.record_feedback(
            feedback_event(record, "not-assessed", (not_assessed,))
        )

        state = self.service.get_reliability_state("threat_intelligence")
        self.assertEqual(state.eligible_event_count, 0)
        self.assertIsNone(state.reliability_index)
        self.assertEqual(state.tier, ReliabilityTier.UNRATED)

    def test_failed_report_feedback_cannot_change_reliability(self):
        baseline = make_record("failed-report-baseline")
        self.service.record_decision(baseline)
        baseline_assessment = assessment(
            baseline,
            "threat_intelligence",
            "finding-failed-report-baseline",
            FindingDisposition.UPHELD,
        )
        self.service.record_feedback(feedback_event(
            baseline,
            "failed-report-baseline-feedback",
            (baseline_assessment,),
        ))
        baseline_state = self.service.get_reliability_state(
            "threat_intelligence"
        )

        for index, disposition in enumerate((
            FindingDisposition.UPHELD,
            FindingDisposition.OVERTURNED,
        )):
            failed_record = make_record(
                f"failed-report-{index}",
                threat_status=ReportStatus.FAILED,
            )
            failed_report = next(
                report for report in failed_record.source_reports
                if report.agent_id == "threat_intelligence"
            )
            self.assertTrue(failed_report.findings)
            self.assertTrue(failed_report.evidence)
            self.service.record_decision(failed_record)
            failed_assessment = assessment(
                failed_record,
                "threat_intelligence",
                f"finding-{failed_record.decision_id}",
                disposition,
            )

            with self.subTest(disposition=disposition), self.assertRaisesRegex(
                ValueError, "failed report"
            ):
                self.service.record_feedback(feedback_event(
                    failed_record,
                    f"failed-report-feedback-{index}",
                    (failed_assessment,),
                ))

            self.assertEqual(
                self.service.get_reliability_state("threat_intelligence"),
                baseline_state,
            )
            self.assertEqual(
                self.service.list_feedback_events(failed_record.decision_id),
                (),
            )

    def test_partial_report_with_supported_finding_remains_assessable(self):
        record = make_record(
            "partial-report-feedback",
            threat_status=ReportStatus.PARTIAL,
        )
        self.service.record_decision(record)
        supported_assessment = assessment(
            record,
            "threat_intelligence",
            "finding-partial-report-feedback",
            FindingDisposition.UPHELD,
        )

        receipt = self.service.record_feedback(feedback_event(
            record,
            "partial-report-feedback-event",
            (supported_assessment,),
        ))

        self.assertEqual(receipt.updated_agents, ("threat_intelligence",))
        self.assertEqual(
            self.service.get_reliability_state(
                "threat_intelligence"
            ).eligible_event_count,
            1,
        )

    def test_agent_event_outcome_is_mean_and_updates_once_per_agent(self):
        first = evidence("mean-first", 443)
        second = evidence("mean-second", 8443)
        third = evidence("mean-context", "context")
        threat_findings = (
            AgentFinding(
                finding_id="ti-upheld",
                statement="First finding.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(first.evidence_id,),
            ),
            AgentFinding(
                finding_id="ti-overturned",
                statement="Second finding.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(second.evidence_id,),
            ),
        )
        context_findings = (
            AgentFinding(
                finding_id="context-upheld",
                statement="Context finding.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=(third.evidence_id,),
            ),
        )
        record = make_record(
            "decision-mean",
            threat_findings=threat_findings,
            threat_evidence=(first, second),
            context_findings=context_findings,
            context_evidence=(third,),
        )
        self.service.record_decision(record)
        event = feedback_event(
            record,
            "mean-event",
            (
                assessment(
                    record, "threat_intelligence", "ti-upheld",
                    FindingDisposition.UPHELD,
                ),
                assessment(
                    record, "threat_intelligence", "ti-overturned",
                    FindingDisposition.PARTIALLY_UPHELD,
                ),
                assessment(
                    record, "context_analysis", "context-upheld",
                    FindingDisposition.UPHELD,
                ),
            ),
        )

        receipt = self.service.record_feedback(event)

        threat_state = self.service.get_reliability_state("threat_intelligence")
        context_state = self.service.get_reliability_state("context_analysis")
        self.assertEqual(threat_state.eligible_event_count, 1)
        self.assertEqual(threat_state.outcome_sum, 0.5)
        self.assertEqual(context_state.eligible_event_count, 1)
        self.assertEqual(context_state.outcome_sum, 1)
        self.assertEqual(
            set(receipt.updated_agents),
            {"threat_intelligence", "context_analysis"},
        )
        self.assertEqual(
            len(self.service.list_reliability_updates("threat_intelligence")),
            1,
        )

    def test_unrated_profile_stays_neutral_before_minimum_feedback(self):
        record = make_record("decision-unrated")
        self.service.record_decision(record)
        for index in range(4):
            item = assessment(
                record,
                "threat_intelligence",
                "finding-decision-unrated",
                FindingDisposition.UPHELD,
            )
            event = feedback_event(
                record,
                f"unrated-{index}",
                (item,),
                rationale=f"Distinct analyst review {index}.",
            )
            self.service.record_feedback(event)

        profile = self.service.get_reliability_profiles()[
            "threat_intelligence"
        ]
        self.assertEqual(profile.tier, ReliabilityTier.UNRATED)
        self.assertEqual(profile.sample_count, 4)
        self.assertIsNone(profile.reliability_index)

        report = record.source_reports[0]
        baseline = DecisionIntelligenceAgent().decide(
            record.context,
            record.source_reports,
            timestamp=NOW,
        )
        with_profile = DecisionIntelligenceAgent().decide(
            record.context,
            record.source_reports,
            {"threat_intelligence": profile},
            timestamp=NOW,
        )
        self.assertEqual(
            baseline.metadata["decision"]["confidence_assessment"],
            with_profile.metadata["decision"]["confidence_assessment"],
        )
        self.assertNotIn(
            "supporting_agent_reliability_is_limited",
            with_profile.metadata["decision"]["human_review"]["reasons"],
        )
        self.assertEqual(report.agent_id, "threat_intelligence")

    def test_bounded_index_arithmetic_and_saturation(self):
        for agent_id, disposition in (
            ("threat_intelligence", FindingDisposition.UPHELD),
            ("context_analysis", FindingDisposition.OVERTURNED),
        ):
            for index in range(6):
                decision_id = f"decision-bound-{agent_id}-{index}"
                finding_id = f"finding-{decision_id}"
                item = evidence(f"evidence-{decision_id}", index)
                kwargs = {}
                if agent_id == "context_analysis":
                    kwargs = {
                        "context_findings": (AgentFinding(
                            finding_id=finding_id,
                            statement="Context finding.",
                            status=FindingStatus.SUPPORTED,
                            evidence_ids=(item.evidence_id,),
                        ),),
                        "context_evidence": (item,),
                        "threat_findings": (),
                        "threat_evidence": (),
                    }
                else:
                    kwargs = {
                        "threat_findings": (AgentFinding(
                            finding_id=finding_id,
                            statement="Threat finding.",
                            status=FindingStatus.SUPPORTED,
                            evidence_ids=(item.evidence_id,),
                        ),),
                        "threat_evidence": (item,),
                    }
                record = make_record(decision_id, **kwargs)
                self.service.record_decision(record)
                assessed_agent = agent_id
                self.service.record_feedback(feedback_event(
                    record,
                    f"bound-event-{agent_id}-{index}",
                    (assessment(
                        record,
                        assessed_agent,
                        finding_id,
                        disposition,
                    ),),
                    rationale=f"Bounded-index observation {index}.",
                ))

        high = self.service.get_reliability_state("threat_intelligence")
        low = self.service.get_reliability_state("context_analysis")
        self.assertEqual(high.reliability_index, 80)
        self.assertEqual(high.tier, ReliabilityTier.ESTABLISHED)
        self.assertEqual(low.reliability_index, 20)
        self.assertEqual(low.tier, ReliabilityTier.LIMITED)
        self.assertIn("not accuracy", high.basis.lower())
        self.assertIn("calibrated performance", high.basis.lower())

    def test_duplicate_feedback_is_idempotent_and_payload_conflicts_fail(self):
        record = make_record("decision-idempotent")
        self.service.record_decision(record)
        item = assessment(
            record,
            "threat_intelligence",
            "finding-decision-idempotent",
            FindingDisposition.UPHELD,
        )
        event = feedback_event(
            record,
            "feedback-idempotent",
            (item,),
            idempotency_key="stable-idempotency-key",
        )

        first = self.service.record_feedback(event)
        replay = self.service.record_feedback(event)
        self.assertFalse(first.duplicate)
        self.assertTrue(replay.duplicate)
        self.assertEqual(
            self.service.get_reliability_state(
                "threat_intelligence"
            ).eligible_event_count,
            1,
        )
        self.assertEqual(
            len(self.service.list_reliability_updates("threat_intelligence")),
            1,
        )

        altered = feedback_event(
            record,
            "different-id",
            (assessment(
                record,
                "threat_intelligence",
                "finding-decision-idempotent",
                FindingDisposition.OVERTURNED,
            ),),
            idempotency_key="stable-idempotency-key",
        )
        with self.assertRaises(IdempotencyConflictError):
            self.service.record_feedback(altered)

    def test_correction_replaces_effective_outcome_without_erasing_history(self):
        record = make_record("decision-correction")
        self.service.record_decision(record)
        original = None
        for index, disposition in enumerate((
            FindingDisposition.UPHELD,
            FindingDisposition.UPHELD,
            FindingDisposition.UPHELD,
            FindingDisposition.UPHELD,
            FindingDisposition.OVERTURNED,
        )):
            event = feedback_event(
                record,
                f"correction-seed-{index}",
                (assessment(
                    record,
                    "threat_intelligence",
                    "finding-decision-correction",
                    disposition,
                ),),
                rationale=f"Seed outcome {index}.",
            )
            self.service.record_feedback(event)
            if index == 0:
                original = event

        before = self.service.get_reliability_state("threat_intelligence")
        self.assertEqual(before.eligible_event_count, 5)
        self.assertEqual(before.reliability_index, 65)

        unknown_parent = feedback_event(
            record,
            "correction-unknown-parent",
            supersedes_feedback_id="missing-feedback",
            revision=1,
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(unknown_parent)

        other_record = make_record("decision-correction-other")
        self.service.record_decision(other_record)
        other_event = feedback_event(
            other_record,
            "feedback-other-decision",
            action=Action.REQUEST_MORE_EVIDENCE,
            rationale="This event is retained but has no reliability outcome.",
        )
        self.service.record_feedback(other_event)
        cross_decision = feedback_event(
            record,
            "correction-cross-decision",
            supersedes_feedback_id=other_event.feedback_id,
            revision=1,
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(cross_decision)

        corrected_assessment = assessment(
            record,
            "threat_intelligence",
            "finding-decision-correction",
            FindingDisposition.OVERTURNED,
            rationale="Correction after review of additional evidence.",
        )
        wrong_revision = feedback_event(
            record,
            "correction-wrong-revision",
            (corrected_assessment,),
            rationale="A correction must increment its predecessor revision.",
            supersedes_feedback_id=original.feedback_id,
            revision=2,
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(wrong_revision)
        correction = feedback_event(
            record,
            "correction-replacement",
            (corrected_assessment,),
            rationale="Replace the original assessment with the corrected one.",
            supersedes_feedback_id=original.feedback_id,
            revision=1,
        )
        receipt = self.service.record_feedback(correction)
        after = self.service.get_reliability_state("threat_intelligence")
        self.assertEqual(after.eligible_event_count, 5)
        self.assertEqual(after.outcome_sum, 1)
        self.assertEqual(after.reliability_index, 55)

        competing = feedback_event(
            record,
            "correction-competing",
            (corrected_assessment,),
            rationale="A competing correction must not branch from the original.",
            supersedes_feedback_id=original.feedback_id,
            revision=1,
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(competing)

        latest_correction = feedback_event(
            record,
            "correction-latest",
            (corrected_assessment,),
            rationale="A later correction replaces the prior correction.",
            supersedes_feedback_id=correction.feedback_id,
            revision=2,
        )
        latest_receipt = self.service.record_feedback(latest_correction)
        after = self.service.get_reliability_state("threat_intelligence")
        history = self.service.list_feedback_events(record.decision_id)
        updates = self.service.list_reliability_updates("threat_intelligence")

        self.assertEqual(len(history), 7)
        original_history = next(
            row for row in history
            if row["feedback_id"] == original.feedback_id
        )
        self.assertEqual(
            original_history["superseded_by_feedback_id"],
            correction.feedback_id,
        )
        first_correction_history = next(
            row for row in history
            if row["feedback_id"] == correction.feedback_id
        )
        self.assertEqual(
            first_correction_history["superseded_by_feedback_id"],
            latest_correction.feedback_id,
        )
        self.assertEqual(after.eligible_event_count, 5)
        self.assertEqual(after.outcome_sum, 1)
        self.assertEqual(after.reliability_index, 55)
        self.assertEqual(receipt.updated_agents, ("threat_intelligence",))
        self.assertEqual(
            latest_receipt.updated_agents, ("threat_intelligence",)
        )
        original_update = next(
            row for row in updates
            if row["feedback_id"] == original.feedback_id
        )
        correction_update = next(
            row for row in updates
            if row["feedback_id"] == correction.feedback_id
        )
        self.assertEqual(
            original_update["new_state"]["eligible_event_count"], 1
        )
        self.assertIsNone(
            original_update["new_state"]["reliability_index"]
        )
        self.assertEqual(
            correction_update["new_state"]["reliability_index"], 55
        )
        latest_update = next(
            row for row in updates
            if row["feedback_id"] == latest_correction.feedback_id
        )
        self.assertEqual(
            latest_update["new_state"]["reliability_index"], 55
        )

    def test_correction_must_replace_all_parent_assessments(self):
        context_evidence = evidence("replacement-context-evidence", "asset")
        context_finding = AgentFinding(
            finding_id="replacement-context-finding",
            statement="Analyst-visible asset context.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=(context_evidence.evidence_id,),
        )
        record = make_record(
            "decision-complete-correction",
            context_findings=(context_finding,),
            context_evidence=(context_evidence,),
        )
        self.service.record_decision(record)
        parent_assessments = (
            assessment(
                record,
                "threat_intelligence",
                "finding-decision-complete-correction",
                FindingDisposition.UPHELD,
            ),
            assessment(
                record,
                "context_analysis",
                "replacement-context-finding",
                FindingDisposition.OVERTURNED,
            ),
        )
        parent = feedback_event(
            record,
            "complete-replacement-parent",
            parent_assessments,
        )
        self.service.record_feedback(parent)
        before_states = {
            agent_id: self.service.get_reliability_state(agent_id)
            for agent_id in ("threat_intelligence", "context_analysis")
        }
        before_updates = {
            agent_id: self.service.list_reliability_updates(agent_id)
            for agent_id in before_states
        }

        incomplete_correction = feedback_event(
            record,
            "incomplete-replacement-correction",
            (parent_assessments[0],),
            supersedes_feedback_id=parent.feedback_id,
            revision=1,
        )
        with self.assertRaisesRegex(ValueError, "complete set"):
            self.service.record_feedback(incomplete_correction)

        self.assertEqual(
            {
                agent_id: self.service.get_reliability_state(agent_id)
                for agent_id in before_states
            },
            before_states,
        )
        self.assertEqual(
            {
                agent_id: self.service.list_reliability_updates(agent_id)
                for agent_id in before_updates
            },
            before_updates,
        )
        history = self.service.list_feedback_events(record.decision_id)
        self.assertEqual(
            [item["feedback_id"] for item in history],
            [parent.feedback_id],
        )

    @unittest.skipUnless(os.name == "posix", "POSIX file modes are required")
    def test_database_and_sqlite_sidecars_are_owner_only(self):
        for path in (
            self.database_path,
            Path(f"{self.database_path}-wal"),
            Path(f"{self.database_path}-shm"),
        ):
            self.assertTrue(path.exists(), f"expected SQLite file {path}")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "POSIX file modes are required")
    def test_existing_database_permissions_are_restricted_on_reopen(self):
        path = Path(self.temporary_directory.name) / "existing-permissions.sqlite3"
        initial = FeedbackStore(path)
        record = make_record("decision-existing-permissions")
        initial.record_decision(record)
        initial.close()

        path.chmod(0o644)
        reopened = FeedbackStore(path)
        try:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(
                reopened.get_decision(record.decision_id),
                record,
            )
        finally:
            reopened.close()

    def test_new_database_gets_current_schema_version(self):
        path = Path(self.temporary_directory.name) / "new-schema.sqlite3"
        store = FeedbackStore(path)
        try:
            version = store._connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]
            self.assertEqual(version, CURRENT_SCHEMA_VERSION)
        finally:
            store.close()

    def test_current_schema_version_reopens_without_losing_data(self):
        path = Path(self.temporary_directory.name) / "reopen-schema.sqlite3"
        first_store = FeedbackStore(path)
        first_service = FeedbackService(first_store)
        record = make_record("decision-schema-reopen")
        first_service.record_decision(record)
        first_store.close()

        reopened = FeedbackStore(path)
        try:
            self.assertEqual(
                reopened._connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0],
                CURRENT_SCHEMA_VERSION,
            )
            self.assertEqual(
                reopened.get_decision(record.decision_id),
                record,
            )
        finally:
            reopened.close()

    def test_legacy_schema_migration_preserves_and_verifies_existing_records(self):
        path = Path(self.temporary_directory.name) / "legacy-schema.sqlite3"
        record = make_record("decision-schema-migration")
        record_json = canonical_json(record.to_dict())
        record_hash = hashlib.sha256(record_json.encode("utf-8")).hexdigest()

        event_id = "legacy-feedback-event"
        event_payload = {
            "feedback_id": event_id,
            "idempotency_key": "legacy-idempotency-key",
            "decision_id": record.decision_id,
            "analyst_id": "legacy-analyst",
            "recorded_at": NOW.isoformat().replace("+00:00", "Z"),
            "action": "reject",
            "rationale": "Legacy event retained during migration.",
            "selected_action": None,
            "requested_evidence": [],
            "finding_assessments": [],
            "analyst_evidence": [],
            "supersedes_feedback_id": None,
            "revision": 0,
        }
        event_outcomes = {}
        created_at = NOW.isoformat()
        event_hash_payload = canonical_json({
            "feedback_id": event_id,
            "idempotency_key": "legacy-idempotency-key",
            "decision_id": record.decision_id,
            "supersedes_feedback_id": None,
            "created_at": created_at,
            "event": event_payload,
            "event_outcomes": event_outcomes,
        })
        event_hash = hashlib.sha256(
            event_hash_payload.encode("utf-8")
        ).hexdigest()
        event_json = canonical_json(event_payload)
        event_fingerprint = hashlib.sha256(
            canonical_json({
                key: value
                for key, value in event_payload.items()
                if key not in {
                    "feedback_id",
                    "idempotency_key",
                    "recorded_at",
                    "revision",
                }
            }).encode("utf-8")
        ).hexdigest()
        previous_state = None
        new_state = {
            "agent_id": "threat_intelligence",
            "eligible_event_count": 1,
            "outcome_sum": 1.0,
            "reliability_index": None,
            "tier": "unrated",
            "basis": "Legacy projected state.",
            "policy_version": "bounded-index-v1",
            "updated_at": NOW.isoformat(),
        }
        previous_json = None
        new_json = canonical_json(new_state)
        update_explanation = "Legacy reliability update retained."
        update_created_at = NOW.isoformat()

        connection = sqlite3.connect(path)
        connection.executescript("""
            CREATE TABLE decision_audit (
                decision_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE feedback_events (
                feedback_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                decision_id TEXT NOT NULL REFERENCES decision_audit(decision_id),
                event_json TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                semantic_fingerprint TEXT NOT NULL,
                event_outcomes_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE reliability_update_events (
                update_id INTEGER PRIMARY KEY AUTOINCREMENT,
                feedback_id TEXT NOT NULL REFERENCES feedback_events(feedback_id),
                agent_id TEXT NOT NULL,
                previous_state_json TEXT,
                new_state_json TEXT NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
        """)
        connection.execute(
            """
            INSERT INTO decision_audit
                (decision_id, record_json, content_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                record.decision_id,
                record_json,
                record_hash,
                record.created_at.isoformat(),
            ),
        )
        connection.execute(
            """
            INSERT INTO feedback_events (
                feedback_id, idempotency_key, decision_id, event_json,
                event_hash, semantic_fingerprint, event_outcomes_json,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                "legacy-idempotency-key",
                record.decision_id,
                event_json,
                event_hash,
                event_fingerprint,
                canonical_json(event_outcomes),
                created_at,
            ),
        )
        connection.execute(
            """
            INSERT INTO reliability_update_events (
                feedback_id, agent_id, previous_state_json,
                new_state_json, explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                "threat_intelligence",
                previous_json,
                new_json,
                update_explanation,
                update_created_at,
            ),
        )
        connection.execute("PRAGMA user_version = 0")
        connection.commit()
        connection.close()

        migrated = FeedbackStore(path)
        try:
            feedback_columns = {
                row["name"]
                for row in migrated._connection.execute(
                    "PRAGMA table_info(feedback_events)"
                )
            }
            update_columns = {
                row["name"]
                for row in migrated._connection.execute(
                    "PRAGMA table_info(reliability_update_events)"
                )
            }
            self.assertIn("supersedes_feedback_id", feedback_columns)
            self.assertIn("content_hash", update_columns)
            self.assertEqual(
                migrated._connection.execute(
                    "PRAGMA user_version"
                ).fetchone()[0],
                CURRENT_SCHEMA_VERSION,
            )
            self.assertEqual(migrated.get_decision(record.decision_id), record)
            feedback_rows = migrated.feedback_rows(record.decision_id)
            self.assertEqual(len(feedback_rows), 1)
            self.assertEqual(feedback_rows[0]["feedback_id"], event_id)
            self.assertIsNone(feedback_rows[0]["supersedes_feedback_id"])
            updates = migrated.list_reliability_updates("threat_intelligence")
            self.assertEqual(len(updates), 1)
            self.assertEqual(updates[0]["feedback_id"], event_id)
            self.assertEqual(updates[0]["new_state"], new_state)
            expected_update_hash = hashlib.sha256(
                canonical_json({
                    "feedback_id": event_id,
                    "agent_id": "threat_intelligence",
                    "previous_state": previous_state,
                    "new_state": new_state,
                    "explanation": update_explanation,
                    "created_at": update_created_at,
                }).encode("utf-8")
            ).hexdigest()
            stored_hash = migrated._connection.execute(
                "SELECT content_hash FROM reliability_update_events "
                "WHERE feedback_id = ?",
                (event_id,),
            ).fetchone()["content_hash"]
            self.assertEqual(stored_hash, expected_update_hash)
        finally:
            migrated.close()

    def test_unsupported_future_schema_version_is_rejected(self):
        path = Path(self.temporary_directory.name) / "future-schema.sqlite3"
        connection = sqlite3.connect(path)
        connection.execute(
            f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION + 1}"
        )
        connection.close()

        with self.assertRaisesRegex(ValueError, "newer than supported"):
            FeedbackStore(path)

        connection = sqlite3.connect(path)
        try:
            self.assertEqual(
                connection.execute("PRAGMA user_version").fetchone()[0],
                CURRENT_SCHEMA_VERSION + 1,
            )
        finally:
            connection.close()

    def test_feedback_and_reliability_updates_are_atomic(self):
        record = make_record("decision-atomic")
        self.service.record_decision(record)
        item = assessment(
            record,
            "threat_intelligence",
            "finding-decision-atomic",
            FindingDisposition.UPHELD,
        )
        event = feedback_event(record, "feedback-atomic", (item,))
        self.store._connection.execute("""
            CREATE TRIGGER fail_reliability_insert
            BEFORE INSERT ON reliability_update_events
            BEGIN
                SELECT RAISE(ABORT, 'simulated reliability write failure');
            END
        """)

        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "simulated reliability"
        ):
            self.service.record_feedback(event)

        self.assertEqual(
            self.service.list_feedback_events(record.decision_id),
            (),
        )
        self.assertIsNone(
            self.service.get_reliability_state("threat_intelligence")
        )

    def test_persistence_profiles_and_decision_intelligence_separation(self):
        decision_intel_profiles = []
        record = make_record("decision-integration")
        self.service.record_decision(record)
        for index in range(5):
            threat_assessment = assessment(
                record,
                "threat_intelligence",
                "finding-decision-integration",
                FindingDisposition.OVERTURNED,
                rationale=f"Threat finding review {index}.",
            )
            decision_finding = next(
                item for item in record.decision_report.findings
                if item.finding_id == "decision-recommendation"
            )
            decision_assessment = assessment(
                record,
                "decision_intelligence",
                decision_finding.finding_id,
                FindingDisposition.OVERTURNED,
                rationale=f"Decision recommendation review {index}.",
                evidence_ids=decision_finding.evidence_ids,
                basis=EvaluationBasis.RECOMMENDATION_QUALITY,
                report=record.decision_report,
            )
            self.service.record_feedback(feedback_event(
                record,
                f"integration-event-{index}",
                (threat_assessment, decision_assessment),
                rationale=f"Integrated audit outcome {index}.",
            ))
        decision_intel_state = self.service.get_reliability_state(
            "decision_intelligence"
        )
        decision_intel_profiles.append(decision_intel_state)
        self.assertEqual(
            decision_intel_state.tier,
            ReliabilityTier.LIMITED,
        )
        self.assertNotIn(
            "decision_intelligence",
            self.service.get_reliability_profiles(),
        )

        self.store.close()
        self.store = FeedbackStore(self.database_path)
        self.service = FeedbackService(self.store)
        profiles = self.service.get_reliability_profiles()
        self.assertEqual(
            profiles["threat_intelligence"].tier,
            ReliabilityTier.LIMITED,
        )

        baseline = DecisionIntelligenceAgent().decide(
            record.context,
            record.source_reports,
            timestamp=NOW,
        )
        with_profiles = DecisionIntelligenceAgent().decide(
            record.context,
            record.source_reports,
            profiles,
            timestamp=NOW,
        )
        base_decision = baseline.metadata["decision"]
        profiled_decision = with_profiles.metadata["decision"]
        self.assertEqual(
            base_decision["confidence_assessment"],
            profiled_decision["confidence_assessment"],
        )
        self.assertEqual(
            base_decision["investigation_priority"],
            profiled_decision["investigation_priority"],
        )
        self.assertIn(
            "supporting_agent_reliability_is_limited",
            profiled_decision["human_review"]["reasons"],
        )
        self.assertNotIn(
            "supporting_agent_reliability_is_limited",
            base_decision["human_review"]["reasons"],
        )
        self.assertEqual(
            len(self.service.list_feedback_events(record.decision_id)),
            5,
        )

    def test_phase3b_challenge_resolution_contract_and_historical_deserialization(self):
        res = ChallengeResolution(
            challenge_id="ch-missing_critical_context-investigation-abc123",
            status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
            rationale="Supplied verified IdP login evidence.",
            supporting_evidence_ids=("analyst-id-1",),
            target_scope="investigation",
            target_id="INV-1",
            provenance_notes="Exported from corporate SSO audit log.",
        )
        self.assertEqual(ChallengeResolution.from_dict(res.to_dict()), res)
        with self.assertRaisesRegex(ValueError, "supporting_evidence_ids"):
            ChallengeResolution(
                challenge_id="ch-1",
                status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                rationale="No evidence supplied.",
            )

        # Historical AnalystFeedbackEvent without challenge_resolutions deserializes cleanly
        legacy_event_dict = {
            "feedback_id": "legacy-fb-1",
            "idempotency_key": "legacy-key-1",
            "decision_id": "DEC-1",
            "analyst_id": "analyst-1",
            "recorded_at": NOW.isoformat().replace("+00:00", "Z"),
            "action": "approve",
            "rationale": "Legacy event.",
            "selected_action": "monitor",
            "requested_evidence": [],
            "finding_assessments": [],
            "analyst_evidence": [],
            "supersedes_feedback_id": None,
            "revision": 0,
        }
        reloaded = AnalystFeedbackEvent.from_dict(legacy_event_dict)
        self.assertEqual(reloaded.challenge_resolutions, ())

    def test_phase3b_resolution_validation_rejects_ineligible_and_irrelevant_evidence(self):
        # Build a record with MATERIAL missing_critical_context(identity_telemetry) + shared_source_dependence
        proc = EvidenceItem(
            evidence_id="edr:cmd",
            kind=EvidenceKind.OBSERVED,
            value="ipconfig /all",
            source_id="edr-sensor-1",
            source_name="EDR",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "process.command_line",
                "source": {"status": "observed", "value": "edr-sensor-1"},
            },
            relevance="Dual-use execution observed by EDR.",
        )
        net = EvidenceItem(
            evidence_id="edr:net",
            kind=EvidenceKind.OBSERVED,
            value="10.0.0.5",
            source_id="edr-sensor-1",
            source_name="EDR",
            provenance={
                "category": "network_flow",
                "field_path": "connection.destination_ip",
                "source": {"status": "observed", "value": "edr-sensor-1"},
            },
            relevance="Flow from same EDR sensor.",
        )
        inferred_id = EvidenceItem(
            evidence_id="ctx:inferred-id",
            kind=EvidenceKind.INFERRED,
            value="bob",
            source_id="heuristic-1",
            source_name="Heuristic",
            provenance={
                "category": "identity_telemetry",
                "field_path": "user.username",
                "source": {"status": "inferred", "value": "heuristic-1"},
            },
            relevance="Inferred identity.",
        )
        ref_attack = EvidenceItem(
            evidence_id="mitre:T1016",
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value={"technique_id": "T1016"},
            source_id="T1016",
            source_name="MITRE ATT&CK",
            provenance={
                "category": "threat_intelligence_reference",
                "field_path": "technique_id",
                "source": {"status": "retrieved_reference", "value": "T1016"},
            },
            relevance="Reference only.",
        )
        mismatched_id = EvidenceItem(
            evidence_id="bad:prov-id",
            kind=EvidenceKind.OBSERVED,
            value="alice",
            source_id="idp-1",
            source_name="IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.user",
                "source": {"status": "inferred", "value": "idp-1"},
            },
            relevance="Mismatched provenance.",
        )
        unrelated_port = EvidenceItem(
            evidence_id="ctx:unrelated-port",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="fw-99",
            source_name="Firewall",
            provenance={
                "category": "network_flow",
                "field_path": "flow.destination_port",
                "source": {"status": "observed", "value": "fw-99"},
            },
            relevance="Shallow destination port.",
        )
        valid_same_source = EvidenceItem(
            evidence_id="analyst:same-src",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="verified_mfa_anomaly",
            source_id="edr-sensor-1",
            source_name="Same Sensor",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "edr-sensor-1"},
            },
            relevance="Same original source ID.",
        )
        valid_independent = EvidenceItem(
            evidence_id="analyst:idp-proof",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="anomalous_token_replay",
            source_id="idp-audit-log",
            source_name="Corporate IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "authentication_events.status",
                "source": {"status": "analyst_supplied", "value": "idp-audit-log"},
            },
            relevance="Independent SSO log.",
        )

        inv_id = "INV-VAL-3B"
        ti = AgentReport(
            investigation_id=inv_id,
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding("ti-c", "Synthetic threat claim.", FindingStatus.SUPPORTED, ("edr:cmd",), attributes={"decision_target": "threat_activity", "claim_id": "c1"}),
                AgentFinding("ti-ref", "ATT&CK ref.", FindingStatus.CANDIDATE, ("mitre:T1016",)),
            ),
            evidence=(proc, ref_attack),
        )
        ctx_rep = AgentReport(
            investigation_id=inv_id,
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(
                AgentFinding("ctx-c", "Synthetic threat claim.", FindingStatus.SUPPORTED, ("edr:net",), attributes={"decision_target": "threat_activity", "claim_id": "c1"}),
            ),
            evidence=(net, inferred_id, mismatched_id, unrelated_port),
            missing_information=("missing_category:identity_telemetry",),
        )
        risk_rep = AgentReport(
            investigation_id=inv_id,
            agent_id="risk_assessment",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
        )
        ctx = InvestigationContext(investigation_id=inv_id, evidence=(proc, net))
        dec_rep = DecisionIntelligenceAgent().decide(ctx, (ti, risk_rep, ctx_rep), timestamp=NOW)
        rec = DecisionAuditRecord(inv_id, NOW, ctx, (ti, risk_rep, ctx_rep), dec_rep)
        self.service.record_decision(rec)

        challenges = dec_rep.metadata["decision"]["independent_challenges"]
        shared_ch = next(c["challenge_id"] for c in challenges if c["category"] == "shared_source_dependence")
        missing_ch = next(c["challenge_id"] for c in challenges if c["category"] == "missing_critical_context")
        dual_ch = next(c["challenge_id"] for c in challenges if c["category"] == "plausible_benign_alternative")
        unverified_ch = next(
            c["challenge_id"] for c in challenges
            if c["category"] == "unverified_reference_or_inference" and c["materiality"] == "material"
        )

        def try_resolve(fb_id, ch_id, ev_ids, *, extra_analyst_ev=()):
            ev = AnalystFeedbackEvent(
                feedback_id=fb_id,
                idempotency_key=f"k:{fb_id}",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.REQUEST_MORE_EVIDENCE,
                rationale="Resolution validation test.",
                analyst_evidence=extra_analyst_ev,
                challenge_resolutions=(
                    ChallengeResolution(
                        challenge_id=ch_id,
                        status=ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        rationale="Attempting resolution.",
                        supporting_evidence_ids=ev_ids,
                    ),
                ),
            )
            return self.service.record_feedback(ev)

        # Inferred evidence rejected
        with self.assertRaisesRegex(ValueError, "inferred"):
            try_resolve("fb-inf", missing_ch, ("ctx:inferred-id",))
        # Retrieved reference rejected
        with self.assertRaisesRegex(ValueError, "retrieved_reference"):
            try_resolve("fb-ref", missing_ch, ("mitre:T1016",))
        # Missing/fabricated ID rejected
        with self.assertRaisesRegex(ValueError, "missing or fabricated"):
            try_resolve("fb-fab", missing_ch, ("does-not-exist:99",))
        # Provenance mismatch rejected
        with self.assertRaisesRegex(ValueError, "provenance"):
            try_resolve("fb-badprov", missing_ch, ("bad:prov-id",))
        # Irrelevant category rejected for missing identity_telemetry
        with self.assertRaisesRegex(ValueError, "missing categories"):
            try_resolve("fb-irrel", missing_ch, ("ctx:unrelated-port",))
        # Re-citing original shared source rejected for shared_source_dependence
        with self.assertRaisesRegex(ValueError, "original telemetry source"):
            try_resolve("fb-samesrc", shared_ch, ("analyst:same-src",), extra_analyst_ev=(valid_same_source,))
        # Circular re-citation of challenged items rejected
        with self.assertRaisesRegex(ValueError, "original challenged"):
            try_resolve("fb-circ", dual_ch, ("edr:cmd",))

        # Valid independent analyst-supplied identity telemetry succeeds and clears both
        receipt = self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-valid-all",
                idempotency_key="k:fb-valid-all",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.REQUEST_MORE_EVIDENCE,
                rationale="Resolved with verified independent IdP log.",
                analyst_evidence=(valid_independent,),
                challenge_resolutions=(
                    ChallengeResolution(shared_ch, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Independent IdP source.", ("analyst:idp-proof",)),
                    ChallengeResolution(missing_ch, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Identity gap closed.", ("analyst:idp-proof",)),
                    ChallengeResolution(dual_ch, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Anomalous IdP token replay rules out benign use.", ("analyst:idp-proof",)),
                    ChallengeResolution(unverified_ch, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Verified corporate IdP telemetry replaces inconsistent provenance item.", ("analyst:idp-proof",)),
                ),
            )
        )
        self.assertEqual(receipt.feedback_id, "fb-valid-all")
        proj = self.service.project_challenge_resolutions(rec.decision_id)
        self.assertFalse(proj["has_unresolved_material_challenges"])
        self.assertEqual(set(proj["resolved_challenge_ids"]), {shared_ch, missing_ch, dual_ch, unverified_ch})

        # Idempotency conflict when reusing key with different challenge_resolutions
        with self.assertRaises(IdempotencyConflictError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-conflict",
                    idempotency_key="k:fb-valid-all",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Resolved with verified independent IdP log.",
                    analyst_evidence=(valid_independent,),
                    challenge_resolutions=(
                        ChallengeResolution(shared_ch, ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST, "Only acked."),
                    ),
                )
            )

    def _record_with_custom_challenges(
        self,
        decision_id: str,
        *,
        challenges: tuple,
        context_evidence: tuple = (),
        source_reports: tuple | None = None,
    ) -> DecisionAuditRecord:
        from decision.contracts import (
            AgentFinding,
            AgentReport,
            InvestigationContext,
            ReportStatus,
        )

        inv_id = f"inv-{decision_id}"
        ctx = InvestigationContext(
            investigation_id=inv_id,
            alert_id=f"alert-{decision_id}",
            evidence=context_evidence,
        )
        if source_reports is None:
            source_reports = (
                AgentReport(
                    investigation_id=inv_id,
                    agent_id="threat_intelligence",
                    agent_version="test",
                    timestamp=NOW,
                    status=ReportStatus.COMPLETED,
                    findings=(
                        AgentFinding(
                            finding_id="f-ti-1",
                            statement="Suspicious network activity observed.",
                            status="supported",
                            evidence_ids=tuple(item.evidence_id for item in context_evidence[:1]),
                            attributes={"target_id": "T1071"},
                        ),
                    ),
                    evidence=context_evidence[:1],
                ),
            )
        dec_report = AgentReport(
            investigation_id=inv_id,
            agent_id="decision_intelligence",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(),
            metadata={
                "decision": {
                    "independent_challenges": [ch.to_dict() for ch in challenges],
                }
            },
        )
        rec = DecisionAuditRecord(
            decision_id=decision_id,
            created_at=NOW,
            context=ctx,
            source_reports=source_reports,
            decision_report=dec_report,
        )
        self.service.record_decision(rec)
        return rec

    def test_missing_specialist_report_rejects_unrelated_observed_and_accepts_analyst_adjudication(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        ev_cmd = EvidenceItem(
            evidence_id="edr:cmd",
            kind=EvidenceKind.OBSERVED,
            value={"process": "powershell.exe"},
            source_id="source:edr",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.name", "source": {"status": "observed", "value": "source:edr"}},
            relevance="EDR process name telemetry",
        )
        missing_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="specialist_report",
            target_id="missing_specialist_report:risk_assessment",
            affected_conclusion="decision_recommendation",
            challenged_assumption="Risk assessment specialist report did not run.",
            materiality_rationale="Risk assessment coverage is required.",
            missing_context_categories=("missing_specialist_report:risk_assessment",),
        )
        rec = self._record_with_custom_challenges(
            "dec-missing-spec",
            challenges=(missing_ch,),
            context_evidence=(ev_cmd,),
        )

        # Fix 1: Pre-existing unrelated OBSERVED telemetry must not clear missing_specialist_report:*
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-ms-obs",
                    idempotency_key="k:fb-ms-obs",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Attempting to clear missing risk report with EDR telemetry.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            missing_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Pre-existing process telemetry proves risk.",
                            supporting_evidence_ids=("edr:cmd",),
                        ),
                    ),
                )
            )

        # Unrelated ANALYST_SUPPLIED domain (e.g. context_analysis / identity) must also be rejected
        unrelated_analyst = EvidenceItem(
            evidence_id="analyst:identity-note",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"username": "alice", "department": "finance"},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "identity_telemetry", "field_path": "user.department", "specialist_agent": "context_analysis", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Analyst-supplied identity context",
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-ms-wrong-domain",
                    idempotency_key="k:fb-ms-wrong-domain",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Supplying identity note instead of risk assessment adjudication.",
                    analyst_evidence=(unrelated_analyst,),
                    challenge_resolutions=(
                        ChallengeResolution(
                            missing_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Identity note supplied.",
                            supporting_evidence_ids=("analyst:identity-note",),
                        ),
                    ),
                )
            )

        # Domain-relevant ANALYST_SUPPLIED risk assessment adjudication must clear cleanly
        risk_adjudication = EvidenceItem(
            evidence_id="analyst:risk-adj",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"severity": "high", "likelihood": 4, "impact": 4, "asset_criticality": "critical"},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={
                "category": "security_event_context",
                "field_path": "risk_assessment.adjudication",
                "specialist_agent": "risk_assessment",
                "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
            },
            relevance="Analyst manual risk assessment adjudication",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-ms-valid",
                idempotency_key="k:fb-ms-valid",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Analyst completed manual risk assessment adjudication.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(risk_adjudication,),
                challenge_resolutions=(
                    ChallengeResolution(
                        missing_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Manual risk assessment adjudication covers missing risk_assessment report.",
                        supporting_evidence_ids=("analyst:risk-adj",),
                    ),
                ),
            )
        )
        proj = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        self.assertEqual(proj[missing_ch.challenge_id]["status"], ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE.value)
        self.assertFalse(proj[missing_ch.challenge_id]["blocking"])

    def test_contradictory_evidence_enforces_conflicted_field_alignment(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        ev_port_a = EvidenceItem(
            evidence_id="fw:dstport",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:firewall",
            source_name="Firewall",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:firewall"}},
            relevance="Firewall destination port",
        )
        ev_port_b = EvidenceItem(
            evidence_id="ids:dstport",
            kind=EvidenceKind.OBSERVED,
            value=8080,
            source_id="source:ids",
            source_name="IDS",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:ids"}},
            relevance="IDS destination port",
        )
        unrelated_duration = EvidenceItem(
            evidence_id="zeek:duration",
            kind=EvidenceKind.OBSERVED,
            value=12.4,
            source_id="source:zeek",
            source_name="Zeek",
            provenance={"category": "network_flow", "field_path": "flow.duration", "source": {"status": "observed", "value": "source:zeek"}},
            relevance="Zeek flow duration",
        )
        zeek_port = EvidenceItem(
            evidence_id="zeek:dstport",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:zeek-pcap",
            source_name="Full Packet Capture",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:zeek-pcap"}},
            relevance="Independent PCAP destination port",
        )
        conflict_ch = ChallengeRecord(
            category=ChallengeCategory.CONTRADICTORY_EVIDENCE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="T1071",
            affected_conclusion="Network C2 port conclusion",
            challenged_assumption="Destination port reported inconsistently across sensors.",
            materiality_rationale="Conflicting destination_port observations cannot resolve without verification.",
            supporting_evidence_ids=("fw:dstport", "ids:dstport"),
        )
        rec = self._record_with_custom_challenges(
            "dec-conflict-field",
            challenges=(conflict_ch,),
            context_evidence=(ev_port_a, ev_port_b, unrelated_duration, zeek_port),
        )

        # Fix 2: Unrelated field in same category (network_flow.flow.duration) from independent sensor must fail
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-conf-unrelated",
                    idempotency_key="k:fb-conf-unrelated",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Trying to clear port conflict with flow duration.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            conflict_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Zeek duration is present.",
                            supporting_evidence_ids=("zeek:duration",),
                        ),
                    ),
                )
            )

        # Re-citing one of the original conflicting sources must also fail
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-conf-same-src",
                    idempotency_key="k:fb-conf-same-src",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Re-citing firewall observation.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            conflict_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Firewall says 443.",
                            supporting_evidence_ids=("fw:dstport",),
                        ),
                    ),
                )
            )

        # Independent OBSERVED evidence on exact conflicted field flow.destination_port succeeds
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-conf-pcap",
                idempotency_key="k:fb-conf-pcap",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.REQUEST_MORE_EVIDENCE,
                rationale="PCAP confirms destination_port 443.",
                challenge_resolutions=(
                    ChallengeResolution(
                        conflict_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Independent PCAP confirms destination_port=443.",
                        supporting_evidence_ids=("zeek:dstport",),
                    ),
                ),
            )
        )
        proj_rec = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        self.assertFalse(proj_rec[conflict_ch.challenge_id]["blocking"])

        # Also accept explicit ANALYST_SUPPLIED adjudication on the conflict
        rec2 = self._record_with_custom_challenges(
            "dec-conflict-adjudication",
            challenges=(conflict_ch,),
            context_evidence=(ev_port_a, ev_port_b),
        )
        adj_item = EvidenceItem(
            evidence_id="analyst:port-adj",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"adjudication": "NAT translation rewrote 8080 to 443 at egress", "verdict": "resolved"},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={
                "category": "network_flow",
                "field_path": "network_flow.adjudication",
                "challenge_id": conflict_ch.challenge_id,
                "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
            },
            relevance="Analyst NAT reconciliation",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-conf-adj",
                idempotency_key="k:fb-conf-adj",
                decision_id=rec2.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Explained port discrepancy via NAT logs.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(adj_item,),
                challenge_resolutions=(
                    ChallengeResolution(
                        conflict_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "NAT translation log reconciles 443 vs 8080.",
                        supporting_evidence_ids=("analyst:port-adj",),
                    ),
                ),
            )
        )
        proj_rec2 = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec2.decision_id)["challenges"]}
        self.assertFalse(proj_rec2[conflict_ch.challenge_id]["blocking"])

    def test_risk_dimension_field_level_relevance_and_target_validation(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        shallow_port = EvidenceItem(
            evidence_id="net:dstport",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:netflow",
            source_name="NetFlow",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:netflow"}},
            relevance="NetFlow destination port",
        )
        shallow_user = EvidenceItem(
            evidence_id="id:username",
            kind=EvidenceKind.OBSERVED,
            value="jdoe",
            source_id="source:ad",
            source_name="ActiveDirectory",
            provenance={"category": "identity_telemetry", "field_path": "user.username", "source": {"status": "observed", "value": "source:ad"}},
            relevance="Username identifier",
        )
        shallow_pid = EvidenceItem(
            evidence_id="edr:pid",
            kind=EvidenceKind.OBSERVED,
            value=4120,
            source_id="source:edr",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.pid", "source": {"status": "observed", "value": "source:edr"}},
            relevance="Process ID",
        )
        like_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="likelihood",
            affected_conclusion="risk_assessment.likelihood",
            challenged_assumption="Likelihood lacked exploitation or behavioral evidence.",
            materiality_rationale="Material likelihood gap.",
            missing_context_categories=("security_event_context",),
        )
        impact_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="impact",
            affected_conclusion="risk_assessment.impact",
            challenged_assumption="Impact lacked asset criticality or damage evidence.",
            materiality_rationale="Material impact gap.",
            missing_context_categories=("asset_and_vulnerability_context",),
        )
        sev_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="severity",
            affected_conclusion="risk_assessment.severity",
            challenged_assumption="Severity lacked normalized severity evidence.",
            materiality_rationale="Material severity gap.",
            missing_context_categories=("security_event_context",),
        )
        exceeds_ch = ChallengeRecord(
            category=ChallengeCategory.CONCLUSION_EXCEEDS_EVIDENCE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="T1071",
            affected_conclusion="Threat intelligence claim T1071",
            challenged_assumption="Claim backed only by shallow port metadata.",
            materiality_rationale="Insufficient substantive telemetry.",
            supporting_evidence_ids=("net:dstport",),
        )
        rec = self._record_with_custom_challenges(
            "dec-risk-relevance",
            challenges=(like_ch, impact_ch, sev_ch, exceeds_ch),
            context_evidence=(shallow_port, shallow_user, shallow_pid),
        )

        # Fix 3: Shallow metadata rejected for likelihood, impact, severity, and conclusion_exceeds_evidence
        for bad_ev_id, ch in (
            ("net:dstport", like_ch),
            ("id:username", like_ch),
            ("net:dstport", impact_ch),
            ("id:username", sev_ch),
            ("id:username", exceeds_ch),
            ("edr:pid", exceeds_ch),
        ):
            with self.assertRaises(ValueError):
                self.service.record_feedback(
                    AnalystFeedbackEvent(
                        feedback_id=f"fb-shallow-{ch.target_id}-{bad_ev_id}",
                        idempotency_key=f"k:fb-shallow-{ch.target_id}-{bad_ev_id}",
                        decision_id=rec.decision_id,
                        analyst_id="analyst-1",
                        recorded_at=NOW,
                        action=Action.REQUEST_MORE_EVIDENCE,
                        rationale=f"Trying shallow evidence {bad_ev_id}.",
                        challenge_resolutions=(
                            ChallengeResolution(
                                ch.challenge_id,
                                ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                                "Shallow field cited.",
                                supporting_evidence_ids=(bad_ev_id,),
                            ),
                        ),
                    )
                )

        # Mismatched target_scope / target_id / unknown challenge_id must be rejected
        exploit_ev = EvidenceItem(
            evidence_id="edr:exploit",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value=True,
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "security_event_context", "field_path": "security_event_context.exploitation_confirmed", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Confirmed exploitation flag",
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-wrong-target-id",
                    idempotency_key="k:fb-wrong-target-id",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Wrong risk dimension target_id.",
                    analyst_evidence=(exploit_ev,),
                    challenge_resolutions=(
                        ChallengeResolution(
                            like_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Exploit confirmed, wrong target.",
                            supporting_evidence_ids=("edr:exploit",),
                            target_scope="risk_dimension",
                            target_id="impact",
                        ),
                    ),
                )
            )
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-unknown-ch",
                    idempotency_key="k:fb-unknown-ch",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Unknown challenge ID.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            "ch-does-not-exist",
                            ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                            "Acking nonexistent challenge.",
                        ),
                    ),
                )
            )

        # Genuine substantive evidence for likelihood, impact, severity, and claim succeeds
        impact_ev = EvidenceItem(
            evidence_id="cmdb:tier",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="tier_1_critical",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "asset_and_vulnerability_context", "field_path": "asset.criticality", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="CMDB asset criticality",
        )
        sev_ev = EvidenceItem(
            evidence_id="siem:sev",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="high",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "security_event_context", "field_path": "alert.severity", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Normalized SIEM severity",
        )
        behav_ev = EvidenceItem(
            evidence_id="edr:cmdline",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="powershell.exe -EncodedCommand SQBFAFgA",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Process command line execution",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-substantive-all",
                idempotency_key="k:fb-substantive-all",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Supplied substantive evidence for every dimension.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(exploit_ev, impact_ev, sev_ev, behav_ev),
                challenge_resolutions=(
                    ChallengeResolution(
                        like_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Confirmed exploitation telemetry.",
                        supporting_evidence_ids=("edr:exploit",),
                        target_scope="risk_dimension",
                        target_id="likelihood",
                    ),
                    ChallengeResolution(
                        impact_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "CMDB confirms tier-1 asset criticality.",
                        supporting_evidence_ids=("cmdb:tier",),
                        target_scope="risk_dimension",
                        target_id="impact",
                    ),
                    ChallengeResolution(
                        sev_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Normalized SIEM severity is high.",
                        supporting_evidence_ids=("siem:sev",),
                        target_scope="risk_dimension",
                        target_id="severity",
                    ),
                    ChallengeResolution(
                        exceeds_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Encoded PowerShell command line corroborates execution.",
                        supporting_evidence_ids=("edr:cmdline",),
                    ),
                ),
            )
        )
        proj = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        for ch in (like_ch, impact_ch, sev_ch, exceeds_ch):
            self.assertFalse(proj[ch.challenge_id]["blocking"])

    def test_failed_report_evidence_collision_and_duplicate_challenge_rejected(self) -> None:
        from decision.contracts import (
            AgentFinding,
            AgentReport,
            ChallengeCategory,
            ChallengeMateriality,
            ChallengeRecord,
            ReportStatus,
        )

        failed_only_ev = EvidenceItem(
            evidence_id="ev-failed-only",
            kind=EvidenceKind.OBSERVED,
            value={"process": "powershell.exe -nop"},
            source_id="source:edr",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "observed", "value": "source:edr"}},
            relevance="Process telemetry on failed report",
        )
        ctx_ev = EvidenceItem(
            evidence_id="ev-ctx-1",
            kind=EvidenceKind.OBSERVED,
            value={"command_line": "whoami /all"},
            source_id="source:edr",
            source_name="EDR",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "observed", "value": "source:edr"}},
            relevance="Process command line execution",
        )
        exceeds_ch = ChallengeRecord(
            category=ChallengeCategory.CONCLUSION_EXCEEDS_EVIDENCE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="T1059",
            affected_conclusion="Execution claim",
            challenged_assumption="Limited evidence.",
            materiality_rationale="Needs corroborating command line.",
            supporting_evidence_ids=("ev-ctx-1",),
        )
        failed_report = AgentReport(
            investigation_id="inv-dec-failed-ev-guard",
            agent_id="risk_assessment",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.FAILED,
            evidence=(failed_only_ev,),
            limitations=("timeout",),
        )
        valid_report = AgentReport(
            investigation_id="inv-dec-failed-ev-guard",
            agent_id="threat_intelligence",
            agent_version="test",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(
                AgentFinding(
                    finding_id="f-ti-exec",
                    statement="Execution indicator observed.",
                    status="supported",
                    evidence_ids=("ev-ctx-1",),
                    attributes={"target_id": "T1059"},
                ),
            ),
            evidence=(ctx_ev,),
        )
        rec = self._record_with_custom_challenges(
            "dec-failed-ev-guard",
            challenges=(exceeds_ch,),
            context_evidence=(ctx_ev,),
            source_reports=(valid_report, failed_report),
        )

        # Evidence present only on a FAILED specialist report must be rejected
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-failed-ev",
                    idempotency_key="k:fb-failed-ev",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Citing failed report evidence.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            exceeds_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "From failed report.",
                            supporting_evidence_ids=("ev-failed-only",),
                        ),
                    ),
                )
            )

        # analyst_evidence reusing an existing investigation evidence_id must be rejected
        colliding_analyst = EvidenceItem(
            evidence_id="ev-ctx-1",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"command_line": "forged"},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Colliding analyst evidence",
        )
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-id-collision",
                    idempotency_key="k:fb-id-collision",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Colliding evidence ID.",
                    analyst_evidence=(colliding_analyst,),
                    challenge_resolutions=(
                        ChallengeResolution(
                            exceeds_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Collision check.",
                            supporting_evidence_ids=("ev-ctx-1",),
                        ),
                    ),
                )
            )

        # Duplicate challenge_id within the same feedback event must be rejected
        with self.assertRaises(ValueError):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-dup-ch",
                    idempotency_key="k:fb-dup-ch",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Duplicate challenge resolution entries.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            exceeds_ch.challenge_id,
                            ChallengeResolutionStatus.ACKNOWLEDGED_BY_ANALYST,
                            "First entry.",
                        ),
                        ChallengeResolution(
                            exceeds_ch.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Second conflicting entry.",
                            supporting_evidence_ids=("ev-ctx-1",),
                        ),
                    ),
                )
            )

    def test_missing_specialist_report_rejects_spoofed_provenance_tags(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        ev_port = EvidenceItem(
            evidence_id="fw:port-base",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:fw",
            source_name="Firewall",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:fw"}},
            relevance="Observed port",
        )
        missing_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="investigation",
            target_id="inv-dec-spoof-spec",
            affected_conclusion="Incomplete investigation.",
            challenged_assumption="All specialists ran.",
            materiality_rationale="Risk assessment report missing.",
            missing_context_categories=("missing_specialist_report:risk_assessment",),
        )
        rec = self._record_with_custom_challenges(
            "dec-spoof-spec",
            challenges=(missing_ch,),
            context_evidence=(ev_port,),
        )

        for idx, tag_key in enumerate(("specialist_agent", "domain"), start=1):
            spoofed = EvidenceItem(
                evidence_id=f"analyst:spoof-{idx}",
                kind=EvidenceKind.ANALYST_SUPPLIED,
                value=443,
                source_id="analyst:analyst-1",
                source_name="SOC Analyst",
                provenance={
                    "category": "network_flow",
                    "field_path": "flow.destination_port",
                    tag_key: "risk_assessment",
                    "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
                },
                relevance="Shallow port tagged with specialist metadata.",
            )
            with self.assertRaisesRegex(ValueError, "risk_assessment specialist domain"):
                self.service.record_feedback(
                    AnalystFeedbackEvent(
                        feedback_id=f"fb-spoof-tag-{idx}",
                        idempotency_key=f"k:fb-spoof-tag-{idx}",
                        decision_id=rec.decision_id,
                        analyst_id="analyst-1",
                        recorded_at=NOW,
                        action=Action.REQUEST_MORE_EVIDENCE,
                        rationale="Attempting domain bypass via provenance tag.",
                        analyst_evidence=(spoofed,),
                        challenge_resolutions=(
                            ChallengeResolution(
                                missing_ch.challenge_id,
                                ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                                "Tagged as risk_assessment.",
                                supporting_evidence_ids=(spoofed.evidence_id,),
                            ),
                        ),
                    )
                )

        valid_adj = EvidenceItem(
            evidence_id="analyst:valid-risk-adj",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"severity": "high", "likelihood": 4, "impact": 4},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={
                "category": "security_event_context",
                "field_path": "risk_assessment.adjudication",
                "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
            },
            relevance="Manual risk assessment adjudication.",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-spoof-valid",
                idempotency_key="k:fb-spoof-valid",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Substantive risk assessment adjudication provided.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(valid_adj,),
                challenge_resolutions=(
                    ChallengeResolution(
                        missing_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Manual risk assessment adjudication.",
                        supporting_evidence_ids=("analyst:valid-risk-adj",),
                    ),
                ),
            )
        )
        proj = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        self.assertFalse(proj[missing_ch.challenge_id]["blocking"])

    def test_multi_field_contradictory_evidence_rejects_unrelated_observed_field(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        fw_port = EvidenceItem(
            evidence_id="fw:port",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:fw",
            source_name="Firewall",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:fw"}},
            relevance="Firewall destination port",
        )
        ids_proto = EvidenceItem(
            evidence_id="ids:proto",
            kind=EvidenceKind.OBSERVED,
            value="udp",
            source_id="source:ids",
            source_name="IDS",
            provenance={"category": "network_flow", "field_path": "flow.protocol", "source": {"status": "observed", "value": "source:ids"}},
            relevance="IDS protocol",
        )
        zeek_syn = EvidenceItem(
            evidence_id="zeek:syn",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="source:zeek",
            source_name="Zeek",
            provenance={"category": "network_flow", "field_path": "flow.tcp_flags.syn", "source": {"status": "observed", "value": "source:zeek"}},
            relevance="Unrelated TCP SYN flag",
        )
        pcap_port = EvidenceItem(
            evidence_id="pcap:port",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:pcap",
            source_name="PCAP",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:pcap"}},
            relevance="Independent destination_port corroboration",
        )
        multi_conflict = ChallengeRecord(
            category=ChallengeCategory.CONTRADICTORY_EVIDENCE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="T1071",
            affected_conclusion="Network protocol/port conflict",
            challenged_assumption="Consistent network flow fields.",
            materiality_rationale="Conflicting destination_port and protocol records.",
            supporting_evidence_ids=("fw:port", "ids:proto"),
        )
        rec = self._record_with_custom_challenges(
            "dec-multi-conflict",
            challenges=(multi_conflict,),
            context_evidence=(fw_port, ids_proto, zeek_syn, pcap_port),
        )

        # Unrelated network_flow.flow.tcp_flags.syn must be rejected even though two conflicted paths exist
        with self.assertRaisesRegex(ValueError, "conflicted field path"):
            self.service.record_feedback(
                AnalystFeedbackEvent(
                    feedback_id="fb-multi-unrel-syn",
                    idempotency_key="k:fb-multi-unrel-syn",
                    decision_id=rec.decision_id,
                    analyst_id="analyst-1",
                    recorded_at=NOW,
                    action=Action.REQUEST_MORE_EVIDENCE,
                    rationale="Trying SYN flag to clear port/protocol conflict.",
                    challenge_resolutions=(
                        ChallengeResolution(
                            multi_conflict.challenge_id,
                            ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                            "Zeek SYN observed.",
                            supporting_evidence_ids=("zeek:syn",),
                        ),
                    ),
                )
            )

        # Matching conflicted field flow.destination_port from independent source succeeds
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-multi-match-port",
                idempotency_key="k:fb-multi-match-port",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="PCAP resolves destination_port.",
                selected_action="retain_for_monitoring",
                challenge_resolutions=(
                    ChallengeResolution(
                        multi_conflict.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Independent PCAP confirms destination_port=443.",
                        supporting_evidence_ids=("pcap:port",),
                    ),
                ),
            )
        )
        proj = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        self.assertFalse(proj[multi_conflict.challenge_id]["blocking"])

    def test_claim_scoped_contradictory_evidence_rejects_unrelated_analyst_telemetry(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        fw_port = EvidenceItem(
            evidence_id="fw:dst",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="source:fw",
            source_name="Firewall",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:fw"}},
            relevance="Firewall destination port",
        )
        ids_port = EvidenceItem(
            evidence_id="ids:dst",
            kind=EvidenceKind.OBSERVED,
            value=8080,
            source_id="source:ids",
            source_name="IDS",
            provenance={"category": "network_flow", "field_path": "flow.destination_port", "source": {"status": "observed", "value": "source:ids"}},
            relevance="IDS destination port",
        )
        conflict_ch = ChallengeRecord(
            category=ChallengeCategory.CONTRADICTORY_EVIDENCE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="T1071",
            affected_conclusion="Conflicting destination port",
            challenged_assumption="Consistent destination_port.",
            materiality_rationale="Port conflict requires verification.",
            supporting_evidence_ids=("fw:dst", "ids:dst"),
        )
        rec = self._record_with_custom_challenges(
            "dec-claim-analyst-conflict",
            challenges=(conflict_ch,),
            context_evidence=(fw_port, ids_port),
        )

        # Unrelated endpoint command_line cannot resolve a network_flow.flow.destination_port conflict
        unrelated_cmd = EvidenceItem(
            evidence_id="analyst:unrel-cmd",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="whoami /all",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Unrelated endpoint command line.",
        )
        wrong_cat_adj = EvidenceItem(
            evidence_id="analyst:wrong-cat-adj",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"adjudication": "endpoint verified"},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "endpoint.adjudication",
                "challenge_id": conflict_ch.challenge_id,
                "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
            },
            relevance="Wrong-category adjudication.",
        )
        for fb_id, bad_item in (("fb-cl-cmd", unrelated_cmd), ("fb-cl-wcat", wrong_cat_adj)):
            with self.assertRaisesRegex(ValueError, "conflicted field path"):
                self.service.record_feedback(
                    AnalystFeedbackEvent(
                        feedback_id=fb_id,
                        idempotency_key=f"k:{fb_id}",
                        decision_id=rec.decision_id,
                        analyst_id="analyst-1",
                        recorded_at=NOW,
                        action=Action.REQUEST_MORE_EVIDENCE,
                        rationale="Attempting unrelated claim-scoped analyst resolution.",
                        analyst_evidence=(bad_item,),
                        challenge_resolutions=(
                            ChallengeResolution(
                                conflict_ch.challenge_id,
                                ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                                "Unrelated evidence supplied.",
                                supporting_evidence_ids=(bad_item.evidence_id,),
                            ),
                        ),
                    )
                )

        # Properly scoped network_flow analyst adjudication clears the conflict
        scoped_adj = EvidenceItem(
            evidence_id="analyst:net-adj",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value={"adjudication": "Proxy rewrote port 8080 to 443"},
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={
                "category": "network_flow",
                "field_path": "network_flow.adjudication",
                "challenge_id": conflict_ch.challenge_id,
                "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"},
            },
            relevance="Scoped network_flow conflict adjudication.",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-cl-valid-adj",
                idempotency_key="k:fb-cl-valid-adj",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Network proxy log explains port divergence.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(scoped_adj,),
                challenge_resolutions=(
                    ChallengeResolution(
                        conflict_ch.challenge_id,
                        ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                        "Proxy NAT log adjudicates destination_port.",
                        supporting_evidence_ids=("analyst:net-adj",),
                    ),
                ),
            )
        )
        proj = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        self.assertFalse(proj[conflict_ch.challenge_id]["blocking"])

    def test_risk_dimension_category_aware_and_no_default_allow(self) -> None:
        from decision.contracts import ChallengeCategory, ChallengeMateriality, ChallengeRecord

        base_obs = EvidenceItem(
            evidence_id="obs:base",
            kind=EvidenceKind.OBSERVED,
            value="host-1",
            source_id="source:siem",
            source_name="SIEM",
            provenance={"category": "endpoint_telemetry", "field_path": "host.hostname", "source": {"status": "observed", "value": "source:siem"}},
            relevance="Baseline host observation",
        )
        sev_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="severity",
            affected_conclusion="risk_assessment.severity",
            challenged_assumption="Severity missing.",
            materiality_rationale="Material severity gap.",
            missing_context_categories=("alert_severity",),
        )
        imp_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="impact",
            affected_conclusion="risk_assessment.impact",
            challenged_assumption="Impact missing.",
            materiality_rationale="Material impact gap.",
            missing_context_categories=("impact_assessment",),
        )
        like_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="likelihood",
            affected_conclusion="risk_assessment.likelihood",
            challenged_assumption="Likelihood missing.",
            materiality_rationale="Material likelihood gap.",
            missing_context_categories=("exploitation_or_behavioral_evidence",),
        )
        rec = self._record_with_custom_challenges(
            "dec-risk-strict",
            challenges=(sev_ch, imp_ch, like_ch),
            context_evidence=(base_obs,),
        )

        # Negative cases: cross-category severity, generic network role for impact,
        # identity department and unknown leaf for likelihood
        bad_cases = (
            (
                sev_ch,
                EvidenceItem(
                    evidence_id="analyst:sev-net",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                    value="high",
                    source_id="analyst:analyst-1",
                    source_name="SOC Analyst",
                    provenance={"category": "network_flow", "field_path": "custom.severity", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
                    relevance="Wrong-category severity leaf",
                ),
            ),
            (
                imp_ch,
                EvidenceItem(
                    evidence_id="analyst:imp-role",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                    value="core",
                    source_id="analyst:analyst-1",
                    source_name="SOC Analyst",
                    provenance={"category": "network_flow", "field_path": "switch.role", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
                    relevance="Generic network switch role",
                ),
            ),
            (
                like_ch,
                EvidenceItem(
                    evidence_id="analyst:like-dept",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                    value="finance",
                    source_id="analyst:analyst-1",
                    source_name="SOC Analyst",
                    provenance={"category": "identity_telemetry", "field_path": "user.department", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
                    relevance="Unrelated identity department",
                ),
            ),
            (
                like_ch,
                EvidenceItem(
                    evidence_id="analyst:like-unknown",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                    value="UTC",
                    source_id="analyst:analyst-1",
                    source_name="SOC Analyst",
                    provenance={"category": "endpoint_telemetry", "field_path": "host.timezone", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
                    relevance="Unknown unrecognized leaf",
                ),
            ),
        )
        for idx, (ch, bad_ev) in enumerate(bad_cases, start=1):
            with self.assertRaises(ValueError):
                self.service.record_feedback(
                    AnalystFeedbackEvent(
                        feedback_id=f"fb-rstrict-bad-{idx}",
                        idempotency_key=f"k:fb-rstrict-bad-{idx}",
                        decision_id=rec.decision_id,
                        analyst_id="analyst-1",
                        recorded_at=NOW,
                        action=Action.REQUEST_MORE_EVIDENCE,
                        rationale="Attempting cross-category or default-allow bypass.",
                        analyst_evidence=(bad_ev,),
                        challenge_resolutions=(
                            ChallengeResolution(
                                ch.challenge_id,
                                ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE,
                                "Invalid evidence for dimension.",
                                supporting_evidence_ids=(bad_ev.evidence_id,),
                            ),
                        ),
                    )
                )

        # Positive controls: valid severity, valid impact, valid endpoint behavioral likelihood,
        # and valid exposure likelihood
        good_sev = EvidenceItem(
            evidence_id="analyst:good-sev",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="high",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "security_event_context", "field_path": "alert.severity", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Normalized SIEM severity",
        )
        good_imp = EvidenceItem(
            evidence_id="analyst:good-imp",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="critical",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "asset_and_vulnerability_context", "field_path": "asset.criticality", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Verified CMDB asset criticality",
        )
        good_like_behav = EvidenceItem(
            evidence_id="analyst:good-like-behav",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="powershell.exe -EncodedCommand SQBFAFgA",
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "endpoint_telemetry", "field_path": "process.command_line", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Verified malicious command line execution",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-rstrict-good",
                idempotency_key="k:fb-rstrict-good",
                decision_id=rec.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Category-aligned substantive evidence across all three dimensions.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(good_sev, good_imp, good_like_behav),
                challenge_resolutions=(
                    ChallengeResolution(sev_ch.challenge_id, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "SIEM severity.", ("analyst:good-sev",)),
                    ChallengeResolution(imp_ch.challenge_id, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "CMDB criticality.", ("analyst:good-imp",)),
                    ChallengeResolution(like_ch.challenge_id, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Endpoint command line.", ("analyst:good-like-behav",)),
                ),
            )
        )
        proj = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec.decision_id)["challenges"]}
        for ch in (sev_ch, imp_ch, like_ch):
            self.assertFalse(proj[ch.challenge_id]["blocking"])

        # Also verify asset exposure resolves likelihood cleanly on a separate decision
        like_exp_ch = ChallengeRecord(
            category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="risk_dimension",
            target_id="likelihood",
            affected_conclusion="risk_assessment.likelihood",
            challenged_assumption="Exposure unknown.",
            materiality_rationale="Material likelihood gap.",
            missing_context_categories=("asset_and_vulnerability_context",),
        )
        rec_exp = self._record_with_custom_challenges(
            "dec-risk-exp",
            challenges=(like_exp_ch,),
            context_evidence=(base_obs,),
        )
        good_like_exp = EvidenceItem(
            evidence_id="analyst:good-like-exp",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value=True,
            source_id="analyst:analyst-1",
            source_name="SOC Analyst",
            provenance={"category": "asset_and_vulnerability_context", "field_path": "asset.internet_facing", "source": {"status": "analyst_supplied", "value": "analyst:analyst-1"}},
            relevance="Verified internet-facing exposure.",
        )
        self.service.record_feedback(
            AnalystFeedbackEvent(
                feedback_id="fb-rstrict-exp",
                idempotency_key="k:fb-rstrict-exp",
                decision_id=rec_exp.decision_id,
                analyst_id="analyst-1",
                recorded_at=NOW,
                action=Action.APPROVE,
                rationale="Exposure confirmed.",
                selected_action="retain_for_monitoring",
                analyst_evidence=(good_like_exp,),
                challenge_resolutions=(
                    ChallengeResolution(like_exp_ch.challenge_id, ChallengeResolutionStatus.RESOLVED_WITH_EVIDENCE, "Internet-facing confirmed.", ("analyst:good-like-exp",)),
                ),
            )
        )
        proj_exp = {item["challenge_id"]: item for item in self.service.project_challenge_resolutions(rec_exp.decision_id)["challenges"]}
        self.assertFalse(proj_exp[like_exp_ch.challenge_id]["blocking"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
