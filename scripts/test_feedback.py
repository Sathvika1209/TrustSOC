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


if __name__ == "__main__":
    unittest.main(verbosity=2)
