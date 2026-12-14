"""Focused lifecycle tests for TrustSOC feedback and adaptive reliability."""

import importlib
import sys
import tempfile
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from agents.decision_intelligence import (  # noqa: E402
    AgentReliabilityProfile,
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
    report_fingerprint,
)
from feedback.service import (  # noqa: E402
    FeedbackService,
    IdempotencyConflictError,
)
from feedback.store import FeedbackStore  # noqa: E402
from decision.provenance import build_sample_provenance  # noqa: E402


NOW = datetime(2026, 12, 8, 5, 0, tzinfo=timezone.utc)
SPECIALIST_IDS = (
    "threat_intelligence",
    "context_analysis",
    "risk_assessment",
)


def load_workflow_functions():
    fake_threat_module = types.ModuleType("agents.threat_intel")
    fake_threat_module.ThreatIntelAgent = object
    original = sys.modules.get("agents.threat_intel")
    sys.modules["agents.threat_intel"] = fake_threat_module
    try:
        sys.modules.pop("run_trustsoc", None)
        module = importlib.import_module("run_trustsoc")
    finally:
        if original is None:
            sys.modules.pop("agents.threat_intel", None)
        else:
            sys.modules["agents.threat_intel"] = original
    return module.submit_analyst_feedback, module.run_full_workflow


submit_analyst_feedback, run_full_workflow = load_workflow_functions()


def make_evidence(
    evidence_id,
    kind=EvidenceKind.OBSERVED,
    event_value=None,
):
    status = kind.value
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,
        value={
            "event": event_value if event_value is not None else evidence_id
        },
        source_id=f"source:{evidence_id}",
        source_name="Synthetic TrustSOC feedback source",
        provenance={
            "category": "security_event_context",
            "field_path": "event_type",
            "source": {
                "status": status,
                "value": f"source:{evidence_id}",
            },
        },
        relevance="Synthetic direct source used for lifecycle validation.",
    )


def specialist_report(
    agent_id,
    investigation_id,
    event_value=None,
):
    evidence = make_evidence(
        f"evidence:{agent_id}:{investigation_id}",
        event_value=event_value,
    )
    if agent_id == "threat_intelligence":
        finding_id = "threat-finding"
        attributes = {"decision_target": "threat_activity"}
    else:
        finding_id = f"{agent_id}-finding"
        attributes = {}
    finding = AgentFinding(
        finding_id=finding_id,
        statement=f"Source-backed finding from {agent_id}.",
        status=FindingStatus.SUPPORTED,
        evidence_ids=(evidence.evidence_id,),
        attributes=attributes,
    )
    return AgentReport(
        investigation_id=investigation_id,
        agent_id=agent_id,
        agent_version="test",
        timestamp=NOW,
        status=ReportStatus.COMPLETED,
        findings=(finding,),
        evidence=(evidence,),
    )


def make_decision_record(decision_id):
    reports = tuple(
        specialist_report(agent_id, decision_id)
        for agent_id in SPECIALIST_IDS
    )
    context = InvestigationContext(
        investigation_id=decision_id,
        alert_id=decision_id,
    )
    decision_report = DecisionIntelligenceAgent().decide(
        context,
        reports,
        timestamp=NOW,
    )
    return DecisionAuditRecord(
        decision_id=decision_id,
        created_at=NOW,
        context=context,
        source_reports=reports,
        decision_report=decision_report,
    )


def make_assessment(record, agent_id, disposition, *, report=None,
                    finding_id=None, evidence_ids=None,
                    fingerprint=None):
    if report is None:
        report = next(
            item for item in record.source_reports
            if item.agent_id == agent_id
        )
    finding = next(
        (
            item for item in report.findings
            if item.finding_id == (finding_id or report.findings[0].finding_id)
        ),
        report.findings[0],
    )
    return FindingAssessment(
        agent_id=agent_id,
        report_fingerprint=fingerprint or report_fingerprint(report),
        finding_id=finding_id or finding.finding_id,
        disposition=disposition,
        evaluation_basis=(
            EvaluationBasis.RECOMMENDATION_QUALITY
            if agent_id == "decision_intelligence"
            else EvaluationBasis.FACTUAL_ACCURACY
        ),
        rationale="Analyst assessed this specific contribution.",
        evidence_ids=tuple(evidence_ids or finding.evidence_ids),
    )


def make_feedback(
    record,
    feedback_id,
    assessments=(),
    *,
    action=Action.APPROVE,
    idempotency_key=None,
    supersedes_feedback_id=None,
    revision=0,
):
    return AnalystFeedbackEvent(
        feedback_id=feedback_id,
        idempotency_key=idempotency_key or f"key:{feedback_id}",
        decision_id=record.decision_id,
        analyst_id="analyst-test",
        recorded_at=NOW,
        action=action,
        rationale="Decision feedback from a synthetic analyst.",
        selected_action=(
            "review_evidence"
            if action is Action.APPROVE
            else (
                "modified_review_action"
                if action is Action.MODIFY
                else None
            )
        ),
        finding_assessments=tuple(assessments),
        supersedes_feedback_id=supersedes_feedback_id,
        revision=revision,
    )


class FakeThreatIntelAgent:
    def load_alert(self, sample_number, data_path=None):
        return {
            "alert_id": f"NEXT-{sample_number}",
            "evidence_provenance": build_sample_provenance({}),
        }

    def analyze_alert(self, alert, top_k=5):
        return {
            "alert_id": alert["alert_id"],
            "overall_assessment": "insufficient_information",
            "observed_telemetry": {},
            "missing_context": [],
            "mitre_candidates": [],
            "limitations": [],
        }


class FakeContextAgent:
    def analyze(self, context, reports=(), timestamp=None):
        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id="context_analysis",
            agent_version="test",
            timestamp=timestamp or NOW,
            status=ReportStatus.INSUFFICIENT_INFORMATION,
        )


class FakeRiskAgent:
    def assess(self, context, reports=(), *, timestamp=None):
        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id="risk_assessment",
            agent_version="test",
            timestamp=timestamp or NOW,
            status=ReportStatus.INSUFFICIENT_INFORMATION,
            metadata={"risk_assessment": {
                "priority": "unassessed",
                "risk_index": None,
            }},
        )


class CapturingDecisionAgent:
    def __init__(self):
        self.profiles = None
        self.delegate = DecisionIntelligenceAgent()

    def decide(
        self,
        context,
        reports=(),
        reliability_profiles=None,
        timestamp=None,
    ):
        self.profiles = reliability_profiles
        return self.delegate.decide(
            context,
            reports,
            reliability_profiles,
            timestamp,
        )


class TrustSOCFeedbackWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temporary_directory.name) / "feedback.sqlite"
        self.store = FeedbackStore(self.database_path)
        self.service = FeedbackService(self.store)

    def tearDown(self):
        self.store.close()
        self.temporary_directory.cleanup()

    def persist_record(self, decision_id="decision-feedback"):
        record = make_decision_record(decision_id)
        self.service.record_decision(record)
        return record

    def test_feedback_for_unpersisted_decision_is_rejected(self):
        record = make_decision_record("unpersisted")
        event = make_feedback(record, "feedback-unpersisted")

        with self.assertRaisesRegex(ValueError, "must be recorded before feedback"):
            submit_analyst_feedback(self.database_path, event)

    def test_bad_fingerprint_finding_or_evidence_linkage_is_rejected(self):
        record = self.persist_record()
        bad_fingerprint = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.UPHELD,
            fingerprint="wrong-fingerprint",
        )
        unknown_finding = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.UPHELD,
            finding_id="not-a-finding",
        )
        bad_evidence = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.UPHELD,
            evidence_ids=("unlinked-evidence",),
        )

        for index, assessment in enumerate(
            (bad_fingerprint, unknown_finding, bad_evidence)
        ):
            event = make_feedback(
                record,
                f"invalid-attribution-{index}",
                (assessment,),
            )
            with self.subTest(index=index), self.assertRaises(ValueError):
                submit_analyst_feedback(self.database_path, event)

    def test_rejection_only_updates_explicitly_assessed_agent(self):
        record = self.persist_record()
        assessed = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.OVERTURNED,
        )
        event = make_feedback(
            record,
            "reject-recommendation",
            (assessed,),
            action=Action.REJECT,
        )

        receipt = self.service.record_feedback(event)

        self.assertEqual(receipt.updated_agents, ("threat_intelligence",))
        profiles = self.service.get_reliability_profiles()
        self.assertEqual(profiles["threat_intelligence"].sample_count, 1)
        self.assertEqual(profiles["context_analysis"].sample_count, 0)
        self.assertEqual(profiles["risk_assessment"].sample_count, 0)

    def test_partial_only_feedback_does_not_count_as_reliability_event(self):
        record = self.persist_record()
        assessment = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.PARTIALLY_UPHELD,
        )
        event = make_feedback(
            record,
            "partial-only",
            (assessment,),
            action=Action.MODIFY,
        )
        receipt = self.service.record_feedback(event)
        profile = self.service.get_reliability_profiles()["threat_intelligence"]

        self.assertEqual(receipt.updated_agents, ("threat_intelligence",))
        self.assertEqual(profile.tier, ReliabilityTier.UNRATED)
        self.assertEqual(profile.sample_count, 0)
        self.assertIsNone(profile.reliability_index)

    def test_duplicate_feedback_is_idempotent_and_key_conflicts_fail(self):
        record = self.persist_record()
        assessment = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.UPHELD,
        )
        event = make_feedback(
            record,
            "duplicate-feedback",
            (assessment,),
            idempotency_key="stable-key",
        )

        first = self.service.record_feedback(event)
        replay = submit_analyst_feedback(self.database_path, event)
        profile = self.service.get_reliability_profiles()["threat_intelligence"]

        self.assertFalse(first.duplicate)
        self.assertTrue(replay.duplicate)
        self.assertEqual(profile.sample_count, 1)
        conflicting = make_feedback(
            record,
            "different-feedback-id",
            (make_assessment(
                record,
                "threat_intelligence",
                FindingDisposition.OVERTURNED,
            ),),
            idempotency_key="stable-key",
        )
        with self.assertRaises(IdempotencyConflictError):
            submit_analyst_feedback(self.database_path, conflicting)

    def test_correction_replaces_outcome_and_preserves_audit_history(self):
        record = self.persist_record()
        originals = []
        for index in range(5):
            assessment = make_assessment(
                record,
                "threat_intelligence",
                FindingDisposition.UPHELD,
            )
            event = make_feedback(
                record,
                f"correction-seed-{index}",
                (assessment,),
            )
            self.service.record_feedback(event)
            originals.append(event)

        original = originals[0]
        corrected = make_assessment(
            record,
            "threat_intelligence",
            FindingDisposition.OVERTURNED,
        )
        correction = make_feedback(
            record,
            "correction-replacement",
            (corrected,),
            supersedes_feedback_id=original.feedback_id,
            revision=1,
        )
        submit_analyst_feedback(self.database_path, correction)

        history = self.service.list_feedback_events(record.decision_id)
        profile = self.service.get_reliability_profiles()["threat_intelligence"]
        original_row = next(
            item for item in history
            if item["feedback_id"] == original.feedback_id
        )
        self.assertEqual(len(history), 6)
        self.assertEqual(
            original_row["superseded_by_feedback_id"],
            correction.feedback_id,
        )
        self.assertEqual(profile.sample_count, 5)
        self.assertEqual(profile.reliability_index, 65)
        self.assertEqual(len(self.service.list_reliability_updates(
            "threat_intelligence"
        )), 6)

    def test_profiles_are_retrieved_from_sqlite_and_passed_to_next_workflow(self):
        record = self.persist_record("profile-seed")
        for index in range(5):
            assessment = make_assessment(
                record,
                "threat_intelligence",
                FindingDisposition.OVERTURNED,
            )
            self.service.record_feedback(make_feedback(
                record,
                f"profile-seed-event-{index}",
                (assessment,),
            ))

        decision_agent = CapturingDecisionAgent()
        result = run_full_workflow(
            1,
            threat_agent=FakeThreatIntelAgent(),
            context_agent=FakeContextAgent(),
            risk_agent=FakeRiskAgent(),
            decision_agent=decision_agent,
            timestamp=NOW,
            feedback_database_path=self.database_path,
        )

        self.assertEqual(
            decision_agent.profiles["threat_intelligence"].tier,
            ReliabilityTier.LIMITED,
        )
        self.assertEqual(
            decision_agent.profiles["threat_intelligence"].sample_count,
            5,
        )
        self.assertNotIn("decision_intelligence", decision_agent.profiles)
        self.assertEqual(
            result["decision_report"].metadata["decision"]["agent_reliability"]
            ["threat_intelligence"]["tier"],
            "limited",
        )

    def test_limited_reliability_requires_review_without_changing_confidence_or_priority(self):
        investigation_id = "limited-review"
        context = InvestigationContext(investigation_id=investigation_id)
        reports = tuple(
            specialist_report(
                agent_id,
                investigation_id,
                event_value="shared-synthetic-event",
            )
            for agent_id in SPECIALIST_IDS
        )
        agent = DecisionIntelligenceAgent()
        baseline = agent.decide(context, reports, timestamp=NOW)
        profile = AgentReliabilityProfile(
            agent_id="threat_intelligence",
            tier=ReliabilityTier.LIMITED,
            basis="Five eligible bounded operational observations.",
            sample_count=5,
            profile_version="bounded-index-v1",
            reliability_index=35,
        )
        limited = agent.decide(
            context,
            reports,
            {"threat_intelligence": profile},
            timestamp=NOW,
        )
        baseline_decision = baseline.metadata["decision"]
        limited_decision = limited.metadata["decision"]

        self.assertEqual(
            baseline_decision["confidence_assessment"],
            limited_decision["confidence_assessment"],
        )
        self.assertEqual(
            baseline_decision["investigation_priority"],
            limited_decision["investigation_priority"],
        )
        self.assertEqual(
            limited_decision["human_review"]["limited_reliability_agents"],
            ["threat_intelligence"],
        )
        self.assertIn(
            "supporting_agent_reliability_is_limited",
            limited_decision["human_review"]["reasons"],
        )

    def test_unrelated_supported_finding_does_not_trigger_limited_review(self):
        investigation_id = "unrelated-limited-review"
        context = InvestigationContext(investigation_id=investigation_id)
        reports = (
            AgentReport(
                investigation_id=investigation_id,
                agent_id="threat_intelligence",
                agent_version="test",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
            ),
            specialist_report("context_analysis", investigation_id),
            AgentReport(
                investigation_id=investigation_id,
                agent_id="risk_assessment",
                agent_version="test",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
            ),
        )
        profile = AgentReliabilityProfile(
            agent_id="context_analysis",
            tier=ReliabilityTier.LIMITED,
            basis="Five eligible bounded operational observations.",
            sample_count=5,
            profile_version="bounded-index-v1",
            reliability_index=35,
        )

        decision = DecisionIntelligenceAgent().decide(
            context,
            reports,
            {"context_analysis": profile},
            timestamp=NOW,
        )
        human_review = decision.metadata["decision"]["human_review"]

        self.assertEqual(human_review["limited_reliability_agents"], [])
        self.assertNotIn(
            "supporting_agent_reliability_is_limited",
            human_review["reasons"],
        )

    def test_conflicted_claim_evidence_does_not_trigger_limited_review(self):
        investigation_id = "conflicted-limited-review"
        context = InvestigationContext(investigation_id=investigation_id)
        reports = tuple(
            specialist_report(agent_id, investigation_id)
            for agent_id in SPECIALIST_IDS
        )
        profile = AgentReliabilityProfile(
            agent_id="threat_intelligence",
            tier=ReliabilityTier.LIMITED,
            basis="Five eligible bounded operational observations.",
            sample_count=5,
            profile_version="bounded-index-v1",
            reliability_index=35,
        )

        decision = DecisionIntelligenceAgent().decide(
            context,
            reports,
            {"threat_intelligence": profile},
            timestamp=NOW,
        )
        decision_data = decision.metadata["decision"]
        threat_evidence_id = reports[0].findings[0].evidence_ids[0]
        conflicted_ids = {
            observation["evidence_id"]
            for conflict in decision_data["structured_conflicts"]
            for observation in conflict["observations"]
        }

        self.assertIn(threat_evidence_id, conflicted_ids)
        self.assertEqual(
            decision_data["human_review"]["limited_reliability_agents"],
            [],
        )
        self.assertNotIn(
            "supporting_agent_reliability_is_limited",
            decision_data["human_review"]["reasons"],
        )

    def test_profiles_do_not_make_inferred_or_reference_evidence_factual(self):
        context = InvestigationContext(investigation_id="non-factual-profile")
        reports = []
        for agent_id in SPECIALIST_IDS:
            evidence = make_evidence(
                f"non-factual:{agent_id}",
                EvidenceKind.INFERRED,
            )
            finding = AgentFinding(
                finding_id=f"unverified:{agent_id}",
                statement="Unverified context only.",
                status=FindingStatus.INSUFFICIENT_INFORMATION,
                evidence_ids=(evidence.evidence_id,),
            )
            reports.append(AgentReport(
                investigation_id=context.investigation_id,
                agent_id=agent_id,
                agent_version="test",
                timestamp=NOW,
                status=ReportStatus.PARTIAL,
                findings=(finding,),
                evidence=(evidence,),
            ))
        reference = make_evidence(
            "retrieved:attack-candidate",
            EvidenceKind.RETRIEVED_REFERENCE,
        )
        threat_report = reports[0]
        candidate = AgentFinding(
            finding_id="mitre-candidate",
            statement="Retrieved technique candidate; reference only.",
            status=FindingStatus.CANDIDATE,
            evidence_ids=(reference.evidence_id,),
        )
        reports[0] = AgentReport(
            investigation_id=threat_report.investigation_id,
            agent_id=threat_report.agent_id,
            agent_version=threat_report.agent_version,
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(*threat_report.findings, candidate),
            evidence=(*threat_report.evidence, reference),
        )
        profiles = {
            agent_id: AgentReliabilityProfile(
                agent_id=agent_id,
                tier=ReliabilityTier.ESTABLISHED,
                basis="A sufficiently sampled bounded operational index.",
                sample_count=20,
                profile_version="bounded-index-v1",
                reliability_index=70,
            )
            for agent_id in SPECIALIST_IDS
        }

        decision = DecisionIntelligenceAgent().decide(
            context,
            tuple(reports),
            profiles,
            timestamp=NOW,
        )

        self.assertEqual(
            decision.metadata["decision"]["confidence_assessment"]["level"],
            "insufficient_evidence",
        )
        self.assertFalse(any(
            finding.attributes.get("decision_target") == "threat_activity"
            and finding.status is FindingStatus.SUPPORTED
            for finding in decision.findings
        ))
        self.assertEqual(
            decision.metadata["decision"]["investigation_priority"]["priority"],
            "unassessed",
        )

    def test_own_profile_is_excluded_and_workflow_without_persistence_stays_compatible(self):
        profiles = self.service.get_reliability_profiles()
        self.assertNotIn("decision_intelligence", profiles)

        unused_database_path = (
            Path(self.temporary_directory.name) / "not-opened.sqlite"
        )
        decision_agent = CapturingDecisionAgent()
        result = run_full_workflow(
            2,
            threat_agent=FakeThreatIntelAgent(),
            context_agent=FakeContextAgent(),
            risk_agent=FakeRiskAgent(),
            decision_agent=decision_agent,
            timestamp=NOW,
        )

        self.assertIsNone(decision_agent.profiles)
        self.assertFalse(unused_database_path.exists())
        self.assertEqual(
            result["decision_report"].metadata["decision"]
            ["recommended_action"]["action"],
            "collect_missing_context",
        )
        self.assertNotIn(
            "execution_status",
            result["decision_report"].metadata["decision"]["recommended_action"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
