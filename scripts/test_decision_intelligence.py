"""Focused tests for the standalone Decision Intelligence Agent."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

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


NOW = datetime(2026, 12, 7, 9, 50, tzinfo=timezone.utc)


def evidence(
    evidence_id,
    value,
    *,
    kind=EvidenceKind.OBSERVED,
    category="network_flow",
    field_path="flow.destination_port",
    source_id=None,
    source_name="test telemetry",
):
    source_id = source_id or f"source:{evidence_id}"
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,
        value=value,
        source_id=source_id,
        source_name=source_name,
        provenance={
            "category": category,
            "field_path": field_path,
            "source": {"status": kind.value, "value": source_id},
        },
        relevance="Supplied evidence for a synthetic test.",
    )


def make_report(
    agent_id,
    *,
    evidence_items=(),
    findings=(),
    status=ReportStatus.PARTIAL,
    missing_information=(),
    conflicts=(),
    limitations=(),
    metadata=None,
):
    return AgentReport(
        investigation_id="ALERT-1",
        agent_id=agent_id,
        agent_version="1.0.0",
        timestamp=NOW,
        status=status,
        findings=tuple(findings),
        evidence=tuple(evidence_items),
        missing_information=tuple(missing_information),
        conflicts=tuple(conflicts),
        limitations=tuple(limitations),
        metadata=metadata or {},
    )


def candidate_report(*, status=ReportStatus.COMPLETED):
    reference = evidence(
        "mitre:T1021",
        {"technique_id": "T1021", "technique_name": "Remote Services"},
        kind=EvidenceKind.RETRIEVED_REFERENCE,
        category="threat_intelligence_reference",
        field_path="technique_id",
        source_id="T1021",
        source_name="MITRE ATT&CK",
    )
    return make_report(
        "threat_intelligence",
        evidence_items=(reference,),
        findings=(AgentFinding(
            finding_id="mitre-candidate",
            statement="Retrieved ATT&CK candidate; not a confirmed observation.",
            status=FindingStatus.CANDIDATE,
            evidence_ids=(reference.evidence_id,),
        ),),
        status=status,
    )


def complete_specialist_set():
    flow = evidence("flow:1", 443)
    threat_report = candidate_report()
    risk_report = make_report(
        "risk_assessment",
        status=ReportStatus.COMPLETED,
    )
    context_report = make_report(
        "context_analysis",
        evidence_items=(flow,),
        findings=(AgentFinding(
            finding_id="context-network",
            statement="Source-backed network-flow context is available.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=(flow.evidence_id,),
            attributes={"context_category": "network_flow"},
        ),),
        status=ReportStatus.COMPLETED,
    )
    return threat_report, risk_report, context_report


def threat_claim(
    agent_id,
    finding_id,
    evidence_id,
    status,
    claim_id="claim-1",
    statement="A synthetic threat-activity claim for testing.",
):
    attributes = {"decision_target": "threat_activity"}
    if claim_id is not None:
        attributes["claim_id"] = claim_id
    return AgentFinding(
        finding_id=finding_id,
        statement=statement,
        status=status,
        evidence_ids=(evidence_id,),
        attributes=attributes,
    )


def risk_report(*, dimensions=None, ratings=(4, 4, 5), status=ReportStatus.COMPLETED):
    names = ("severity", "likelihood", "impact")
    items = tuple(
        evidence(
            f"risk:{name}",
            rating,
            category="security_event_context",
            field_path=f"risk_input.{name}",
        )
        for name, rating in zip(names, ratings)
    )
    if dimensions is None:
        dimensions = {
            name: {
                "status": "assessed",
                "rating": rating,
                "label": str(rating),
                "evidence_ids": [item.evidence_id],
                "sources": [f"risk_assessment:{name}"],
            }
            for name, rating, item in zip(names, ratings, items)
        }
    findings = tuple(
        AgentFinding(
            finding_id=f"risk-{name}",
            statement=f"Source-backed {name} rating.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=(item.evidence_id,),
        )
        for name, item in zip(names, items)
    )
    index = ratings[0] * ratings[1] * ratings[2]
    priority = (
        "low" if index <= 19 else
        "moderate" if index <= 49 else
        "high" if index <= 79 else
        "critical"
    )
    return make_report(
        "risk_assessment",
        evidence_items=items,
        findings=findings,
        status=status,
        metadata={
            "risk_assessment": {
                "dimensions": dimensions,
                "risk_index": index,
                "risk_index_method": "severity * likelihood * impact",
                "priority": priority,
                "risk_index_interpretation": "uncalibrated_ordinal_index",
            }
        },
    )


class DecisionIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.agent = DecisionIntelligenceAgent()
        self.context = InvestigationContext(investigation_id="ALERT-1")

    def decide_claim_pair(
        self,
        first_status,
        second_status,
        *,
        first_id="claim-1",
        second_id="claim-1",
        first_statement="The same synthetic threat activity occurred.",
        second_statement="The same synthetic threat activity occurred.",
    ):
        first = evidence(
            "claim-evidence-1",
            443,
            field_path="flow.destination_port",
            source_id="claim-source-1",
        )
        second = evidence(
            "claim-evidence-2",
            "process started",
            field_path="process.command_line",
            source_id="claim-source-2",
        )
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(first,),
                findings=(threat_claim(
                    "threat_intelligence",
                    "threat-claim-1",
                    first.evidence_id,
                    first_status,
                    claim_id=first_id,
                    statement=first_statement,
                ),),
                status=ReportStatus.COMPLETED,
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report(
                "context_analysis",
                evidence_items=(second,),
                findings=(threat_claim(
                    "context_analysis",
                    "threat-claim-2",
                    second.evidence_id,
                    second_status,
                    claim_id=second_id,
                    statement=second_statement,
                ),),
                status=ReportStatus.COMPLETED,
            ),
        )
        return self.agent.decide(self.context, reports, timestamp=NOW)

    def test_accepts_all_specialist_reports_and_returns_valid_agent_report(self):
        reports = complete_specialist_set()

        result = self.agent.decide(self.context, reports, timestamp=NOW)

        self.assertEqual(result.agent_id, "decision_intelligence")
        self.assertEqual(result.investigation_id, "ALERT-1")
        self.assertEqual(
            result.metadata["decision"]["missing_specialist_reports"], []
        )
        self.assertEqual(len(result.metadata["decision"]["input_reports"]), 3)
        self.assertEqual(AgentReport.from_dict(result.to_dict()), result)

    def test_missing_and_duplicate_reports_are_not_treated_as_agreement(self):
        threat_report = candidate_report()

        missing = self.agent.decide(
            self.context, (threat_report,), timestamp=NOW
        )
        decision = missing.metadata["decision"]
        self.assertEqual(
            set(decision["missing_specialist_reports"]),
            {"risk_assessment", "context_analysis"},
        )
        self.assertTrue(decision["human_review"]["required"])
        self.assertIn(
            "missing_specialist_report:risk_assessment",
            missing.missing_information,
        )
        with self.assertRaisesRegex(ValueError, "Duplicate specialist"):
            self.agent.decide(
                self.context,
                (threat_report, threat_report),
                timestamp=NOW,
            )

    def test_inferred_and_retrieved_evidence_cannot_support_threat_claims(self):
        inferred = evidence(
            "inferred-user",
            "svc-example",
            kind=EvidenceKind.INFERRED,
            category="identity_telemetry",
            field_path="user.account_name",
        )
        direct = evidence("context-flow", 443)
        context_report = make_report(
            "context_analysis",
            evidence_items=(inferred, direct),
            findings=(
                AgentFinding(
                    finding_id="inferred-identity",
                    statement="Inferred identity context, unverified.",
                    status=FindingStatus.INSUFFICIENT_INFORMATION,
                    evidence_ids=(inferred.evidence_id,),
                ),
                AgentFinding(
                    finding_id="context-network",
                    statement="Network-flow context is available.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(direct.evidence_id,),
                ),
            ),
            status=ReportStatus.PARTIAL,
        )
        reports = (
            candidate_report(),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            context_report,
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)
        decision = result.metadata["decision"]

        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "insufficient_evidence",
        )
        self.assertEqual(
            decision["confidence_assessment"]["evidence_ids"], []
        )
        self.assertFalse(any(
            finding.attributes.get("decision_target") == "threat_activity"
            for finding in result.findings
        ))
        self.assertEqual(
            decision["evidence_quality"]["provided_evidence_counts_by_kind"][
                EvidenceKind.INFERRED.value
            ],
            1,
        )

    def test_mitre_candidate_alone_does_not_raise_confidence_or_priority(self):
        reports = (
            candidate_report(),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)
        decision = result.metadata["decision"]

        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "insufficient_evidence",
        )
        self.assertEqual(
            decision["investigation_priority"]["priority"],
            "unassessed",
        )
        self.assertEqual(
            decision["recommended_action"]["action"],
            "verify_reference_candidates",
        )
        self.assertEqual(
            decision["recommended_action"]["evidence_ids"],
            ["mitre:T1021"],
        )

    def test_incomplete_provenance_and_unavailable_context_are_gaps(self):
        incomplete = EvidenceItem(
            evidence_id="unclassified",
            kind=EvidenceKind.OBSERVED,
            value="opaque",
            source_id="source:opaque",
            source_name="Unknown source system",
            provenance={"source": {"status": "unknown"}},
            relevance="Unclassified test evidence.",
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(incomplete,),
            provenance={
                "endpoint_telemetry": {"availability": "unavailable"},
            },
        )

        result = self.agent.decide(
            context,
            complete_specialist_set(),
            timestamp=NOW,
        )
        decision = result.metadata["decision"]

        self.assertEqual(
            decision["evidence_quality"]["provenance_status"],
            "partial",
        )
        self.assertIn("endpoint_telemetry", result.missing_information)
        self.assertTrue(any(
            "context gap, not a negative finding" in limitation
            for limitation in result.limitations
        ))
        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "insufficient_evidence",
        )

    def test_conflicted_evidence_is_preserved_and_excluded_from_consensus(self):
        first = evidence(
            "port-a",
            443,
            source_id="firewall-a",
            source_name="Firewall A",
        )
        second = evidence(
            "port-b",
            8443,
            source_id="firewall-b",
            source_name="Firewall B",
        )
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(first,),
                findings=(threat_claim(
                    "threat_intelligence",
                    "claim-a",
                    first.evidence_id,
                    FindingStatus.SUPPORTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
            make_report(
                "risk_assessment",
                status=ReportStatus.COMPLETED,
            ),
            make_report(
                "context_analysis",
                evidence_items=(second,),
                findings=(threat_claim(
                    "context_analysis",
                    "claim-b",
                    second.evidence_id,
                    FindingStatus.REFUTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)
        decision = result.metadata["decision"]

        self.assertEqual(decision["decision_status"], "evidence_conflicted")
        self.assertTrue(decision["human_review"]["required"])
        self.assertEqual(
            len(decision["structured_conflicts"]),
            1,
        )
        observations = decision["structured_conflicts"][0]["observations"]
        self.assertEqual([row["value"] for row in observations], [443, 8443])
        self.assertEqual(
            decision["recommended_action"]["action"],
            "review_conflicting_evidence",
        )
        self.assertEqual(
            set(decision["recommended_action"]["evidence_ids"]),
            {"port-a", "port-b"},
        )
        self.assertTrue(any(
            finding.finding_id.startswith("decision-claim-conflict-")
            for finding in result.findings
        ))
        weighted_claim = decision["trust_weighted_consensus"]["claims"][0]
        self.assertEqual(
            weighted_claim["consensus_status"],
            "unresolved_conflict",
        )
        self.assertEqual(weighted_claim["weighted_preference"], "not_assessed")
        self.assertIsNone(weighted_claim["weighted_balance"])
        self.assertEqual(weighted_claim["total_weight"], 0.0)
        self.assertTrue(all(
            not claim["used_in_consensus"]
            for claim in weighted_claim["claims"]
        ))

    def test_unrated_agents_receive_neutral_weight(self):
        result = self.decide_claim_pair(
            FindingStatus.SUPPORTED,
            FindingStatus.SUPPORTED,
        )
        decision = result.metadata["decision"]
        consensus = decision["trust_weighted_consensus"]

        self.assertEqual(consensus["weight_policy"]["unrated_weight"], 1.0)
        self.assertEqual(
            consensus["agent_contributions"]["threat_intelligence"]["weight"],
            1.0,
        )
        self.assertEqual(
            consensus["agent_contributions"]["context_analysis"]["weight"],
            1.0,
        )
        self.assertEqual(consensus["claims"][0]["weighted_balance"], 1.0)
        self.assertEqual(
            consensus["claims"][0]["consensus_status"],
            "support_only",
        )

    def test_duplicate_findings_do_not_multiply_one_agents_claim_weight(self):
        first = evidence(
            "duplicate-claim-evidence-1",
            443,
            field_path="flow.destination_port",
            source_id="duplicate-source-1",
        )
        second = evidence(
            "duplicate-claim-evidence-2",
            100,
            field_path="flow.packet_count",
            source_id="duplicate-source-2",
        )
        report = make_report(
            "threat_intelligence",
            evidence_items=(first, second),
            findings=(
                threat_claim(
                    "threat_intelligence",
                    "duplicate-claim-1",
                    first.evidence_id,
                    FindingStatus.SUPPORTED,
                ),
                threat_claim(
                    "threat_intelligence",
                    "duplicate-claim-2",
                    second.evidence_id,
                    FindingStatus.SUPPORTED,
                ),
            ),
            status=ReportStatus.COMPLETED,
        )
        reports = (
            report,
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)
        decision = result.metadata["decision"]
        consensus = decision["trust_weighted_consensus"]
        contribution = consensus["agent_contributions"]["threat_intelligence"]

        self.assertTrue(
            consensus["weight_policy"]
            ["one_contribution_per_agent_per_comparable_claim"]
        )
        self.assertEqual(consensus["claims"][0]["support_weight"], 1.0)
        self.assertEqual(contribution["eligible_claim_count"], 1)
        self.assertEqual(
            contribution["eligible_claims"][0]["finding_ids"],
            ["duplicate-claim-1", "duplicate-claim-2"],
        )

    def test_reliability_changes_weighted_preference_but_not_conflict_status(self):
        first = evidence(
            "trust-weighted-support",
            "suspicious event",
            category="security_event_context",
            field_path="event_type",
            source_id="trust-source-support",
        )
        second = evidence(
            "trust-weighted-refute",
            "suspicious event",
            category="security_event_context",
            field_path="event_type",
            source_id="trust-source-refute",
        )
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(first,),
                findings=(threat_claim(
                    "threat_intelligence",
                    "trust-support",
                    first.evidence_id,
                    FindingStatus.SUPPORTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report(
                "context_analysis",
                evidence_items=(second,),
                findings=(threat_claim(
                    "context_analysis",
                    "trust-refute",
                    second.evidence_id,
                    FindingStatus.REFUTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
        )
        established = AgentReliabilityProfile(
            agent_id="threat_intelligence",
            tier=ReliabilityTier.ESTABLISHED,
            basis="Sufficient eligible feedback; index 80.",
            sample_count=10,
            profile_version="profile-1",
            reliability_index=80,
        )
        limited_context = AgentReliabilityProfile(
            agent_id="context_analysis",
            tier=ReliabilityTier.LIMITED,
            basis="Sufficient eligible feedback; index 20.",
            sample_count=10,
            profile_version="profile-1",
            reliability_index=20,
        )
        limited_threat = AgentReliabilityProfile(
            agent_id="threat_intelligence",
            tier=ReliabilityTier.LIMITED,
            basis="Sufficient eligible feedback; index 20.",
            sample_count=10,
            profile_version="profile-1",
            reliability_index=20,
        )
        established_context = AgentReliabilityProfile(
            agent_id="context_analysis",
            tier=ReliabilityTier.ESTABLISHED,
            basis="Sufficient eligible feedback; index 80.",
            sample_count=10,
            profile_version="profile-1",
            reliability_index=80,
        )

        support_preferred = self.agent.decide(
            self.context,
            reports,
            {
                "threat_intelligence": established,
                "context_analysis": limited_context,
            },
            NOW,
        )
        refute_preferred = self.agent.decide(
            self.context,
            reports,
            {
                "threat_intelligence": limited_threat,
                "context_analysis": established_context,
            },
            NOW,
        )
        support_decision = support_preferred.metadata["decision"]
        refute_decision = refute_preferred.metadata["decision"]
        support_consensus = support_decision["trust_weighted_consensus"]["claims"][0]
        refute_consensus = refute_decision["trust_weighted_consensus"]["claims"][0]

        self.assertEqual(support_consensus["weighted_preference"], "support")
        self.assertEqual(support_consensus["weighted_balance"], 0.6)
        self.assertEqual(support_consensus["consensus_status"], "unresolved_conflict")
        self.assertEqual(refute_consensus["weighted_preference"], "refute")
        self.assertEqual(refute_consensus["weighted_balance"], -0.6)
        self.assertEqual(refute_consensus["consensus_status"], "unresolved_conflict")
        self.assertEqual(support_decision["decision_status"], "evidence_conflicted")
        self.assertTrue(support_decision["human_review"]["required"])
        self.assertEqual(
            support_decision["trust_weighted_consensus"]
            ["agent_contributions"]["threat_intelligence"]["weighted_support"],
            1.6,
        )
        self.assertEqual(
            support_decision["trust_weighted_consensus"]
            ["agent_contributions"]["context_analysis"]["weighted_refute"],
            0.4,
        )
        self.assertEqual(
            support_decision["confidence_assessment"],
            refute_decision["confidence_assessment"],
        )

    def test_high_reliability_cannot_make_unsupported_claim_eligible(self):
        mismatched = EvidenceItem(
            "high-trust-inferred",
            kind=EvidenceKind.OBSERVED,
            value="unverified event",
            source_id="source:high-trust-inferred",
            source_name="test telemetry",
            provenance={
                "category": "security_event_context",
                "field_path": "event_type",
                "source": {
                    "status": EvidenceKind.INFERRED.value,
                    "value": "source:high-trust-inferred",
                },
            },
            relevance="Synthetic mismatched-provenance evidence.",
        )
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(mismatched,),
                findings=(threat_claim(
                    "threat_intelligence",
                    "unsupported-threat-claim",
                    mismatched.evidence_id,
                    FindingStatus.SUPPORTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )
        profile = AgentReliabilityProfile(
            agent_id="threat_intelligence",
            tier=ReliabilityTier.ESTABLISHED,
            basis="Sufficient eligible feedback; index 80.",
            sample_count=10,
            profile_version="profile-1",
            reliability_index=80,
        )

        result = self.agent.decide(
            self.context,
            reports,
            {"threat_intelligence": profile},
            NOW,
        )
        decision = result.metadata["decision"]
        contribution = decision["trust_weighted_consensus"][
            "agent_contributions"
        ]["threat_intelligence"]

        self.assertEqual(contribution["weight"], 1.6)
        self.assertEqual(contribution["eligible_claim_count"], 0)
        self.assertEqual(contribution["weighted_support"], 0.0)
        self.assertEqual(
            contribution["excluded_claims"][0]["reason"],
            "no_linked_observed_or_analyst_supplied_evidence",
        )
        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "insufficient_evidence",
        )
        self.assertTrue(decision["human_review"]["required"])

    def test_opposing_claims_with_matching_ids_are_conflicted(self):
        result = self.decide_claim_pair(
            FindingStatus.SUPPORTED,
            FindingStatus.REFUTED,
            first_id="shared-claim",
            second_id="shared-claim",
        )
        decision = result.metadata["decision"]

        self.assertEqual(decision["decision_status"], "evidence_conflicted")
        self.assertEqual(len(decision["claim_disagreements"]), 1)
        self.assertEqual(
            decision["claim_disagreements"][0]["claim_id"],
            "shared-claim",
        )
        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "insufficient_evidence",
        )

    def test_opposing_claims_with_different_ids_and_same_subject_conflict(self):
        result = self.decide_claim_pair(
            FindingStatus.SUPPORTED,
            FindingStatus.REFUTED,
            first_id="claim-one",
            second_id="claim-two",
        )
        decision = result.metadata["decision"]

        self.assertEqual(decision["decision_status"], "evidence_conflicted")
        self.assertEqual(len(decision["claim_disagreements"]), 1)
        self.assertIsNone(decision["claim_disagreements"][0]["claim_id"])
        self.assertEqual(
            decision["claim_disagreements"][0]["claim_subject"],
            "The same synthetic threat activity occurred.",
        )

    def test_unidentified_claims_with_different_subjects_remain_uncertain(self):
        result = self.decide_claim_pair(
            FindingStatus.SUPPORTED,
            FindingStatus.REFUTED,
            first_id=None,
            second_id=None,
            first_statement="A connection used an unusual destination port.",
            second_statement="A process launched from a temporary directory.",
        )
        decision = result.metadata["decision"]

        self.assertEqual(decision["claim_disagreements"], [])
        self.assertNotEqual(decision["decision_status"], "evidence_conflicted")
        self.assertEqual(decision["confidence_assessment"]["level"], "low")

    def test_refuted_claims_do_not_increase_confidence(self):
        result = self.decide_claim_pair(
            FindingStatus.REFUTED,
            FindingStatus.REFUTED,
            first_id="refuted-one",
            second_id="refuted-two",
        )
        confidence = result.metadata["decision"]["confidence_assessment"]

        self.assertEqual(confidence["level"], "insufficient_evidence")
        self.assertEqual(confidence["supporting_agents"], [])
        self.assertEqual(confidence["evidence_ids"], [])

    def test_comparable_non_conflicting_supported_claims_retain_high_confidence(self):
        result = self.decide_claim_pair(
            FindingStatus.SUPPORTED,
            FindingStatus.SUPPORTED,
            first_id="claim-one",
            second_id="claim-two",
        )
        decision = result.metadata["decision"]

        self.assertEqual(decision["claim_disagreements"], [])
        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "high",
        )

    def test_reliability_profiles_do_not_change_confidence_or_priority(self):
        first = evidence(
            "claim-a",
            "suspicious event",
            category="security_event_context",
            field_path="event_type",
            source_id="source-a",
        )
        second = evidence(
            "claim-b",
            "suspicious event",
            category="security_event_context",
            field_path="event_type",
            source_id="source-b",
        )
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(first,),
                findings=(threat_claim(
                    "threat_intelligence",
                    "claim-a",
                    first.evidence_id,
                    FindingStatus.SUPPORTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report(
                "context_analysis",
                evidence_items=(second,),
                findings=(threat_claim(
                    "context_analysis",
                    "claim-b",
                    second.evidence_id,
                    FindingStatus.SUPPORTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
        )
        unrated_result = self.agent.decide(
            self.context, reports, timestamp=NOW
        )
        limited_profile = AgentReliabilityProfile(
            agent_id="threat_intelligence",
            tier=ReliabilityTier.LIMITED,
            basis="Five eligible analyst observations; bounded index is 35.",
            sample_count=5,
            profile_version="profile-1",
            reliability_index=35,
        )
        limited_result = self.agent.decide(
            self.context,
            reports,
            {"threat_intelligence": limited_profile},
            NOW,
        )
        unrated_decision = unrated_result.metadata["decision"]
        limited_decision = limited_result.metadata["decision"]

        self.assertEqual(
            unrated_decision["agent_reliability"]["threat_intelligence"]["tier"],
            "unrated",
        )
        self.assertEqual(
            limited_decision["agent_reliability"]["threat_intelligence"]["tier"],
            "limited",
        )
        self.assertEqual(
            unrated_decision["confidence_assessment"]["level"],
            "high",
        )
        self.assertEqual(
            limited_decision["confidence_assessment"]["level"],
            unrated_decision["confidence_assessment"]["level"],
        )
        self.assertEqual(
            limited_decision["confidence_assessment"],
            unrated_decision["confidence_assessment"],
        )
        self.assertEqual(
            limited_decision["investigation_priority"],
            unrated_decision["investigation_priority"],
        )
        self.assertNotIn(
            "supporting_agent_reliability_is_limited",
            unrated_decision["human_review"]["reasons"],
        )
        self.assertIn(
            "supporting_agent_reliability_is_limited",
            limited_decision["human_review"]["reasons"],
        )

    def test_only_complete_unconflicted_risk_ordinal_is_reused(self):
        reports = (
            candidate_report(),
            risk_report(),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)

        self.assertEqual(
            result.metadata["decision"]["investigation_priority"]["priority"],
            "critical",
        )
        self.assertEqual(
            result.metadata["decision"]["investigation_priority"]["risk_index"],
            80,
        )
        self.assertTrue(any(
            finding.finding_id == "decision-risk-priority"
            for finding in result.findings
        ))

        conflicted_dimensions = risk_report().metadata[
            "risk_assessment"
        ]["dimensions"]
        conflicted_dimensions["impact"]["status"] = "conflicted"
        invalid = risk_report(
            dimensions=conflicted_dimensions,
            status=ReportStatus.PARTIAL,
        )
        invalid_result = self.agent.decide(
            self.context,
            (candidate_report(), invalid,
             make_report("context_analysis", status=ReportStatus.COMPLETED)),
            timestamp=NOW,
        )
        self.assertEqual(
            invalid_result.metadata["decision"]["investigation_priority"][
                "priority"
            ],
            "unassessed",
        )

    def test_phase4_regression_provenance_mismatch_cannot_support_claim_or_risk(self):
        mismatched = EvidenceItem(
            evidence_id="inferred-as-observed",
            kind=EvidenceKind.OBSERVED,
            value="suspicious event",
            source_id="source:mismatched",
            source_name="test telemetry",
            provenance={
                "category": "security_event_context",
                "field_path": "risk_input.severity",
                "source": {
                    "status": EvidenceKind.INFERRED.value,
                    "value": "source:mismatched",
                },
            },
            relevance="Synthetic mismatched-kind regression evidence.",
        )
        likelihood = evidence(
            "risk:likelihood",
            4,
            category="security_event_context",
            field_path="risk_input.likelihood",
        )
        impact = evidence(
            "risk:impact",
            5,
            category="security_event_context",
            field_path="risk_input.impact",
        )
        risk = make_report(
            "risk_assessment",
            evidence_items=(mismatched, likelihood, impact),
            findings=(
                AgentFinding(
                    finding_id="risk-severity",
                    statement="Source-backed severity rating.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(mismatched.evidence_id,),
                ),
                AgentFinding(
                    finding_id="risk-likelihood",
                    statement="Source-backed likelihood rating.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(likelihood.evidence_id,),
                ),
                AgentFinding(
                    finding_id="risk-impact",
                    statement="Source-backed impact rating.",
                    status=FindingStatus.SUPPORTED,
                    evidence_ids=(impact.evidence_id,),
                ),
            ),
            status=ReportStatus.COMPLETED,
            metadata={
                "risk_assessment": {
                    "dimensions": {
                        "severity": {
                            "status": "assessed",
                            "rating": 4,
                            "evidence_ids": [mismatched.evidence_id],
                        },
                        "likelihood": {
                            "status": "assessed",
                            "rating": 4,
                            "evidence_ids": [likelihood.evidence_id],
                        },
                        "impact": {
                            "status": "assessed",
                            "rating": 5,
                            "evidence_ids": [impact.evidence_id],
                        },
                    },
                    "risk_index": 80,
                    "risk_index_method": "severity * likelihood * impact",
                    "priority": "critical",
                    "risk_index_interpretation": "uncalibrated_ordinal_index",
                }
            },
        )
        threat = make_report(
            "threat_intelligence",
            evidence_items=(mismatched,),
            findings=(threat_claim(
                "threat_intelligence",
                "mismatched-threat-claim",
                mismatched.evidence_id,
                FindingStatus.SUPPORTED,
            ),),
            status=ReportStatus.COMPLETED,
        )
        reports = (
            threat,
            risk,
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)
        decision = result.metadata["decision"]

        self.assertFalse(any(
            finding.attributes.get("source_finding_id")
            == "mismatched-threat-claim"
            for finding in result.findings
        ))
        self.assertEqual(
            decision["investigation_priority"]["priority"],
            "unassessed",
        )
        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "insufficient_evidence",
        )
        self.assertTrue(any(
            issue["evidence_id"] == mismatched.evidence_id
            and issue["issue"] == "evidence_kind_provenance_mismatch"
            for issue in decision["evidence_quality"]["issues"]
        ))
        self.assertTrue(any(
            "excluded from factual support and risk assessment" in limitation
            for limitation in result.limitations
        ))
        self.assertIn(mismatched, result.evidence)

    def test_phase4_regression_conflicted_risk_dimension_leaves_priority_unassessed(self):
        risk = risk_report()
        contradictory = evidence(
            "risk:severity-conflicting",
            2,
            category="security_event_context",
            field_path="risk_input.severity",
            source_id="source:risk-severity-conflict",
        )
        dimensions = {
            name: dict(details)
            for name, details in risk.metadata["risk_assessment"][
                "dimensions"
            ].items()
        }
        dimensions["severity"]["evidence_ids"].append(
            contradictory.evidence_id
        )
        risk_metadata = dict(risk.metadata["risk_assessment"])
        risk_metadata["dimensions"] = dimensions
        findings = list(risk.findings)
        findings[0] = AgentFinding(
            finding_id="risk-severity",
            statement="Source-backed severity rating.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=(
                "risk:severity",
                contradictory.evidence_id,
            ),
        )
        conflicted_risk = make_report(
            "risk_assessment",
            evidence_items=(*risk.evidence, contradictory),
            findings=tuple(findings),
            status=ReportStatus.COMPLETED,
            metadata={"risk_assessment": risk_metadata},
        )
        reports = (
            candidate_report(),
            conflicted_risk,
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )

        result = self.agent.decide(self.context, reports, timestamp=NOW)
        decision = result.metadata["decision"]
        priority = decision["investigation_priority"]

        self.assertEqual(priority["priority"], "unassessed")
        self.assertIsNone(priority["risk_index"])
        self.assertEqual(priority["conflicted_dimensions"], ["severity"])
        self.assertEqual(priority["dimensions"]["severity"]["status"], "conflicted")
        self.assertEqual(len(priority["evidence_conflicts"]), 1)
        observations = priority["evidence_conflicts"][0]["observations"]
        self.assertEqual(
            {item["value"] for item in observations},
            {4, 2},
        )
        self.assertEqual(
            {item["evidence_id"] for item in observations},
            {"risk:severity", "risk:severity-conflicting"},
        )

    def test_recommendations_escalate_with_traceable_reasons_and_evidence(self):
        flow = evidence("available-flow", 443)
        reports = (
            candidate_report(),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(flow,),
            missing_information=("endpoint_telemetry",),
        )

        insufficient = self.agent.decide(context, reports, timestamp=NOW)
        decision = insufficient.metadata["decision"]
        self.assertEqual(
            decision["recommended_action"]["action"],
            "collect_missing_context",
        )
        self.assertIn(
            "available-flow",
            decision["recommended_action"]["evidence_ids"],
        )
        self.assertTrue(decision["human_review"]["required"])
        self.assertIn(
            "material_context_gaps_reported",
            decision["human_review"]["reasons"],
        )

        claim_evidence = evidence(
            "supported-claim",
            "security event",
            category="security_event_context",
            field_path="event_type",
        )
        claim_reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(claim_evidence,),
                findings=(threat_claim(
                    "threat_intelligence",
                    "supported",
                    claim_evidence.evidence_id,
                    FindingStatus.SUPPORTED,
                ),),
                status=ReportStatus.COMPLETED,
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )
        supported = self.agent.decide(
            self.context, claim_reports, timestamp=NOW
        )
        supported_decision = supported.metadata["decision"]
        self.assertEqual(
            supported_decision["recommended_action"]["action"],
            "analyst_review_assessment",
        )
        self.assertIn(
            "supported-claim",
            supported_decision["recommended_action"]["evidence_ids"],
        )
        self.assertTrue(supported_decision["human_review"]["required"])

    def test_audit_record_round_trips_and_collisions_are_traceable(self):
        original = evidence(
            "shared",
            443,
            source_id="source-context",
        )
        different = evidence(
            "shared",
            8443,
            source_id="source-threat",
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(original,),
            provenance={
                "network_flow": {
                    "availability": "observed",
                    "source": {
                        "status": "observed",
                        "value": "offline sample",
                    },
                }
            },
        )
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(different,),
                status=ReportStatus.PARTIAL,
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report("context_analysis", status=ReportStatus.COMPLETED),
        )

        first = self.agent.decide(context, reports, timestamp=NOW)
        second = self.agent.decide(context, reports, timestamp=NOW)
        remapped = next(
            item for item in first.evidence
            if item.evidence_id != "shared"
        )
        remap_record = remapped.provenance[
            "decision_intelligence_id_remappings"
        ][0]

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(remap_record["original_evidence_id"], "shared")
        self.assertEqual(
            remap_record["remapped_evidence_id"], remapped.evidence_id
        )
        self.assertEqual(
            AgentReport.from_json(first.to_json()),
            first,
        )
        self.assertEqual(
            first.metadata["decision"]["input_reports"][0][
                "evidence_id_map"
            ]["shared"],
            remapped.evidence_id,
        )
        self.assertIn(
            "offline sample",
            str(first.metadata["decision"]["context_provenance"]),
        )

    def test_fix5_partial_risk_dimensions_retained_without_fabricated_priority(self):
        from agents.risk_assessment import RiskAssessmentAgent

        sev_ev = EvidenceItem(
            evidence_id="observed-sev-high",
            kind=EvidenceKind.OBSERVED,
            value="high",
            source_id="sensor-siem",
            source_name="SIEM",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "observed", "value": "sensor-siem"},
            },
            relevance="Observed alert severity.",
        )
        context = InvestigationContext(investigation_id="ALERT-1", evidence=(sev_ev,))
        partial_risk = RiskAssessmentAgent().assess(context, (), timestamp=NOW)
        self.assertEqual(partial_risk.status, ReportStatus.PARTIAL)

        result = self.agent.decide(
            context,
            (
                candidate_report(),
                partial_risk,
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        )
        priority = result.metadata["decision"]["investigation_priority"]
        self.assertEqual(priority["priority"], "unassessed")
        self.assertIsNone(priority["risk_index"])
        self.assertEqual(priority["dimensions"]["severity"]["status"], "assessed")
        self.assertEqual(priority["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(priority["dimensions"]["severity"]["evidence_ids"], [sev_ev.evidence_id])
        self.assertEqual(priority["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(priority["dimensions"]["impact"]["status"], "unassessed")
        self.assertFalse(any(
            finding.finding_id == "decision-risk-priority"
            for finding in result.findings
        ))

    def test_fix6_source_independence_and_corroboration_safeguards(self):
        # 2. Two agents reading different fields from one source do not create independence.
        field_a = evidence(
            "evt:det", "Custom implant rule", category="security_event_context",
            field_path="security_event_context.detection_name", source_id="evt-1",
        )
        field_b = evidence(
            "evt:proc", "custom_implant.exe", category="endpoint_telemetry",
            field_path="process.name", source_id="evt-1",
        )
        single_ctx = InvestigationContext(investigation_id="ALERT-1", evidence=(field_a, field_b))
        rep_ti = make_report(
            "threat_intelligence",
            evidence_items=(field_a,),
            findings=(threat_claim("threat_intelligence", "c-ti", field_a.evidence_id, FindingStatus.SUPPORTED, claim_id="threat_activity:detection"),),
            status=ReportStatus.COMPLETED,
        )
        rep_ctx = make_report(
            "context_analysis",
            evidence_items=(field_b,),
            findings=(threat_claim("context_analysis", "c-ctx", field_b.evidence_id, FindingStatus.SUPPORTED, claim_id="threat_activity:detection"),),
            status=ReportStatus.COMPLETED,
        )
        single_res = self.agent.decide(
            single_ctx,
            (rep_ti, rep_ctx, make_report("risk_assessment", status=ReportStatus.COMPLETED)),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(single_res["confidence_assessment"]["independent_source_count"], 1)
        self.assertEqual(single_res["confidence_assessment"]["level"], "low")

        # 3 & 6. Two genuinely distinct valid sources yield high confidence ONLY when no gaps/conflicts exist.
        distinct_a = evidence(
            "sensor:a", "Custom implant rule", category="security_event_context",
            field_path="security_event_context.detection_name", source_id="siem-sensor-a",
        )
        distinct_b = evidence(
            "sensor:b", "custom_implant.exe", category="endpoint_telemetry",
            field_path="process.name", source_id="edr-sensor-b",
        )
        distinct_ctx = InvestigationContext(investigation_id="ALERT-1", evidence=(distinct_a, distinct_b))
        rep_ti_2 = make_report(
            "threat_intelligence",
            evidence_items=(distinct_a,),
            findings=(threat_claim("threat_intelligence", "c-ti2", distinct_a.evidence_id, FindingStatus.SUPPORTED, claim_id="threat_activity:detection"),),
            status=ReportStatus.COMPLETED,
        )
        rep_ctx_2 = make_report(
            "context_analysis",
            evidence_items=(distinct_b,),
            findings=(threat_claim("context_analysis", "c-ctx2", distinct_b.evidence_id, FindingStatus.SUPPORTED, claim_id="threat_activity:detection"),),
            status=ReportStatus.COMPLETED,
        )
        full_distinct_res = self.agent.decide(
            distinct_ctx,
            (rep_ti_2, rep_ctx_2, make_report("risk_assessment", status=ReportStatus.COMPLETED)),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(full_distinct_res["confidence_assessment"]["independent_source_count"], 2)
        self.assertEqual(full_distinct_res["confidence_assessment"]["level"], "high")

        # With missing context information, high confidence remains blocked even with 2 sources.
        gapped_ctx = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(distinct_a, distinct_b),
            missing_information=("network: Not observed.",),
        )
        gapped_res = self.agent.decide(
            gapped_ctx,
            (rep_ti_2, rep_ctx_2, make_report("risk_assessment", status=ReportStatus.COMPLETED)),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(gapped_res["confidence_assessment"]["independent_source_count"], 2)
        self.assertEqual(gapped_res["confidence_assessment"]["level"], "insufficient_evidence")

        # 4. Missing/unknown source provenance remains conservative and cannot establish independence.
        missing_src_analyst = EvidenceItem(
            evidence_id="analyst-no-src",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="corroborated",
            source_id="unknown",
            source_name="Analyst",
            provenance={
                "category": "security_event_context",
                "field_path": "analyst_note",
                "source": {"status": "analyst_supplied"},
            },
            relevance="Unverified source metadata.",
        )
        rep_ctx_bad_src = make_report(
            "context_analysis",
            evidence_items=(missing_src_analyst,),
            findings=(threat_claim("context_analysis", "c-ctx-bad", missing_src_analyst.evidence_id, FindingStatus.SUPPORTED, claim_id="threat_activity:detection"),),
            status=ReportStatus.COMPLETED,
        )
        weak_src_res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(distinct_a, missing_src_analyst)),
            (rep_ti_2, rep_ctx_bad_src, make_report("risk_assessment", status=ReportStatus.COMPLETED)),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(weak_src_res["confidence_assessment"]["independent_source_count"], 1)
        self.assertEqual(weak_src_res["confidence_assessment"]["level"], "low")

        # 5. Retrieved references do not establish source independence.
        ref = evidence(
            "mitre:T1059.001", "PowerShell", kind=EvidenceKind.RETRIEVED_REFERENCE,
            category="threat_intelligence_reference", field_path="technique_id", source_id="mitre-attack-db",
        )
        with self.assertRaises(ValueError):
            AgentReport(
                investigation_id="ALERT-1",
                agent_id="context_analysis",
                agent_version="1.0.0",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
                findings=(threat_claim("context_analysis", "c-ref", ref.evidence_id, FindingStatus.SUPPORTED, claim_id="threat_activity:detection"),),
                evidence=(ref,),
            )
        ref_candidate = AgentReport(
            investigation_id="ALERT-1",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(threat_claim("context_analysis", "c-ref-cand", ref.evidence_id, FindingStatus.CANDIDATE, claim_id="threat_activity:detection"),),
            evidence=(ref,),
        )
        ref_res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(distinct_a, ref)),
            (rep_ti_2, ref_candidate, make_report("risk_assessment", status=ReportStatus.COMPLETED)),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(ref_res["confidence_assessment"]["independent_source_count"], 1)
        self.assertEqual(ref_res["confidence_assessment"]["level"], "low")

    def test_audit_finding4_partial_and_conflicted_risk_preserve_rationale_rules_and_keys(self):
        sev_ev = evidence(
            "sev-4", "high", category="security_event_context", field_path="security_event_context.severity",
            source_id="edr-1",
        )
        crit_hi = evidence(
            "crit-hi", "critical", category="asset_and_vulnerability_context", field_path="asset.criticality",
            source_id="cmdb-1",
        )
        crit_lo = evidence(
            "crit-lo", "low", category="asset_and_vulnerability_context", field_path="asset.criticality",
            source_id="netbox-1",
        )
        partial_risk = make_report(
            "risk_assessment",
            status=ReportStatus.PARTIAL,
            evidence_items=(sev_ev,),
            metadata={
                "risk_assessment": {
                    "risk_index_method": "severity * likelihood * impact",
                    "risk_index_interpretation": "uncalibrated_ordinal_index",
                    "risk_index": None,
                    "priority": "unassessed",
                    "rationale": "Risk index and priority remained unassessed because missing dimensions remain: likelihood, impact.",
                    "dimensions": {
                        "severity": {
                            "status": "assessed",
                            "rating": 4,
                            "evidence_ids": ["sev-4"],
                            "rationale": "Mapped eligible observed severity to 4/5.",
                            "rules": ["observed_severity_scale", 123, ""],
                        },
                        "likelihood": {
                            "status": "unassessed",
                            "rating": None,
                            "evidence_ids": [],
                            "rationale": "Likelihood remained unassessed because specialist threat-activity claims are conflicted.",
                        },
                        "impact": {
                            "status": "unassessed",
                            "rating": None,
                            "evidence_ids": [],
                            "rationale": "Impact is unassessed because no valid evidence-backed rule input was available.",
                        },
                    },
                }
            },
        )
        res_partial = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(sev_ev,)),
            (partial_risk,),
            timestamp=NOW,
        ).metadata["decision"]["investigation_priority"]
        self.assertEqual(res_partial["priority"], "unassessed")
        self.assertEqual(res_partial["conflicted_dimensions"], [])
        self.assertEqual(res_partial["evidence_conflicts"], [])
        self.assertIn("missing dimensions remain", res_partial["rationale"])
        self.assertEqual(res_partial["dimensions"]["severity"]["rules"], ["observed_severity_scale"])
        self.assertIn("conflicted", res_partial["dimensions"]["likelihood"]["rationale"])
        self.assertIn("unassessed", res_partial["dimensions"]["impact"]["rationale"])

        conflicted_risk = make_report(
            "risk_assessment",
            status=ReportStatus.PARTIAL,
            evidence_items=(sev_ev, crit_hi, crit_lo),
            metadata={
                "risk_assessment": {
                    "risk_index_method": "severity * likelihood * impact",
                    "risk_index_interpretation": "uncalibrated_ordinal_index",
                    "risk_index": None,
                    "priority": "unassessed",
                    "dimensions": {
                        "severity": {
                            "status": "assessed",
                            "rating": 4,
                            "evidence_ids": ["sev-4"],
                            "rationale": "Severity 4/5.",
                            "rules": ["observed_severity_scale"],
                        },
                        "likelihood": {
                            "status": "unassessed",
                            "rating": None,
                            "evidence_ids": [],
                            "rationale": "No likelihood evidence.",
                        },
                        "impact": {
                            "status": "conflicted",
                            "rating": None,
                            "evidence_ids": ["crit-hi", "crit-lo"],
                            "competing_ratings": [2, 5],
                            "rationale": "Conflicting impact evidence produced competing ordinal ratings (2, 5).",
                            "rules": ["explicit_impact_or_asset_criticality", None],
                        },
                    },
                }
            },
        )
        res_conf = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(sev_ev, crit_hi, crit_lo)),
            (conflicted_risk,),
            timestamp=NOW,
        ).metadata["decision"]["investigation_priority"]
        self.assertEqual(res_conf["conflicted_dimensions"], ["impact"])
        self.assertIn("competing ordinal ratings", res_conf["dimensions"]["impact"]["rationale"])
        self.assertEqual(res_conf["dimensions"]["impact"]["rules"], ["explicit_impact_or_asset_criticality"])
        self.assertIn("No likelihood evidence", res_conf["dimensions"]["likelihood"]["rationale"])

    def test_phase3a_all_four_sufficiency_states_and_levels(self):
        # 1. SUFFICIENT across claim, risk dimensions, and overall investigation
        proc = evidence(
            "e-proc",
            "whoami.exe /groups",
            category="endpoint_telemetry",
            field_path="process.command_line",
            source_id="edr-1",
        )
        # Use non-dual-use explicit malicious artifact so no benign-tool note confounds baseline
        proc = evidence(
            "e-proc",
            "evil_payload.exe --dump-lsass",
            category="endpoint_telemetry",
            field_path="process.command_line",
            source_id="edr-1",
        )
        auth = evidence(
            "e-auth",
            "suspicious service logon",
            category="identity_telemetry",
            field_path="authentication_events.status",
            source_id="idp-1",
        )
        sev_ev = evidence("r-sev", "high", category="security_event_context", field_path="severity", source_id="siem-1")
        lik_ev = evidence("r-lik", True, category="endpoint_telemetry", field_path="exploitation_confirmed", source_id="edr-1")
        imp_ev = evidence("r-imp", "critical", category="asset_and_vulnerability_context", field_path="asset_criticality", source_id="cmdb-1")
        full_risk = risk_report(ratings=(4, 5, 5), status=ReportStatus.COMPLETED)
        res_suff = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(proc, auth, sev_ev, lik_ev, imp_ev)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(proc,),
                    findings=(threat_claim("threat_intelligence", "ti-1", proc.evidence_id, FindingStatus.SUPPORTED, claim_id="c-1"),),
                    status=ReportStatus.COMPLETED,
                ),
                full_risk,
                make_report(
                    "context_analysis",
                    evidence_items=(auth,),
                    findings=(threat_claim("context_analysis", "ctx-1", auth.evidence_id, FindingStatus.SUPPORTED, claim_id="c-1"),),
                    status=ReportStatus.COMPLETED,
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res_suff["evidence_sufficiency"]["claims"][0]["status"], "sufficient")
        for dim in ("severity", "likelihood", "impact"):
            self.assertEqual(res_suff["evidence_sufficiency"]["risk_dimensions"][dim]["status"], "sufficient")
        self.assertEqual(res_suff["evidence_sufficiency"]["overall"]["status"], "sufficient")

        # 2. INSUFFICIENT when evidence/dimensions are missing
        res_insuff = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", missing_information=("endpoint_telemetry",)),
            (
                make_report("threat_intelligence", status=ReportStatus.INSUFFICIENT_INFORMATION, missing_information=("endpoint_telemetry",)),
                make_report("risk_assessment", status=ReportStatus.INSUFFICIENT_INFORMATION),
                make_report("context_analysis", status=ReportStatus.INSUFFICIENT_INFORMATION, missing_information=("endpoint_telemetry",)),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res_insuff["evidence_sufficiency"]["overall"]["status"], "insufficient")
        for dim in ("severity", "likelihood", "impact"):
            self.assertEqual(res_insuff["evidence_sufficiency"]["risk_dimensions"][dim]["status"], "insufficient")

        # 3. CONFLICTING when direct evidence conflicts
        c_left = evidence("conf-a", "10.0.0.1", category="network_flow", field_path="connection.destination_ip", source_id="fw-1")
        c_right = evidence("conf-b", "10.0.0.2", category="network_flow", field_path="connection.destination_ip", source_id="fw-2")
        res_conf = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(c_left, c_right)),
            (
                make_report("threat_intelligence", evidence_items=(c_left,), findings=(threat_claim("threat_intelligence", "c-a", c_left.evidence_id, FindingStatus.SUPPORTED),), status=ReportStatus.COMPLETED),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report("context_analysis", evidence_items=(c_right,), findings=(threat_claim("context_analysis", "c-b", c_right.evidence_id, FindingStatus.REFUTED),), status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res_conf["evidence_sufficiency"]["overall"]["status"], "conflicting")
        self.assertEqual(res_conf["evidence_sufficiency"]["claims"][0]["status"], "conflicting")

        # 4. UNVERIFIABLE when only retrieved/inferred evidence exists
        res_unv = self.agent.decide(
            self.context,
            complete_specialist_set(),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res_unv["evidence_sufficiency"]["claims"][0]["status"], "unverifiable")
        self.assertEqual(res_unv["evidence_sufficiency"]["overall"]["status"], "unverifiable")

    def test_phase3a_single_source_complete_evidence_is_claim_sufficient_but_low_confidence(self):
        proc = evidence(
            "single-proc",
            "beacon_agent.bin --connect 198.51.100.77",
            category="endpoint_telemetry",
            field_path="process.command_line",
            source_id="edr-only",
        )
        res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(proc,)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(proc,),
                    findings=(threat_claim("threat_intelligence", "ti-single", proc.evidence_id, FindingStatus.SUPPORTED, claim_id="c-single"),),
                    status=ReportStatus.COMPLETED,
                ),
                risk_report(ratings=(3, 3, 3), status=ReportStatus.COMPLETED),
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res["evidence_sufficiency"]["claims"][0]["status"], "sufficient")
        self.assertEqual(res["evidence_sufficiency"]["claims"][0]["independent_source_count"], 1)
        self.assertEqual(res["confidence_assessment"]["level"], "low")
        self.assertTrue(res["human_review"]["required"])

    def test_phase3a_partial_and_inconsistent_provenance_are_unverifiable(self):
        partial_item = EvidenceItem(
            evidence_id="partial-ev",
            kind=EvidenceKind.OBSERVED,
            value="malicious_binary.exe",
            source_id="edr-partial",
            source_name="edr-partial",
            provenance={"source": {"status": "observed", "value": "edr-partial"}},
            relevance="Partial provenance missing category and field_path.",
        )
        res_partial = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(partial_item,)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(partial_item,),
                    findings=(threat_claim("threat_intelligence", "ti-p", partial_item.evidence_id, FindingStatus.SUPPORTED, claim_id="c-partial"),),
                    status=ReportStatus.COMPLETED,
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res_partial["evidence_sufficiency"]["claims"][0]["status"], "unverifiable")
        self.assertIn("complete_evidence_provenance", res_partial["evidence_sufficiency"]["claims"][0]["missing_requirements"])

        inconsistent_item = EvidenceItem(
            evidence_id="bad-prov",
            kind=EvidenceKind.OBSERVED,
            value="malicious_binary.exe",
            source_id="edr-bad",
            source_name="edr-bad",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "process.name",
                "source": {"status": "inferred", "value": "edr-bad"},
            },
            relevance="Mismatched provenance.",
        )
        res_bad = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(inconsistent_item,)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(inconsistent_item,),
                    findings=(threat_claim("threat_intelligence", "ti-bad", inconsistent_item.evidence_id, FindingStatus.SUPPORTED, claim_id="c-bad"),),
                    status=ReportStatus.COMPLETED,
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res_bad["evidence_sufficiency"]["overall"]["status"], "unverifiable")
        self.assertTrue(any(
            c["category"] == "unverified_reference_or_inference" and c["materiality"] == "material"
            for c in res_bad["independent_challenges"]
        ))

    def test_phase3a_missing_evidence_is_not_refutation(self):
        ctx = InvestigationContext(
            investigation_id="ALERT-1",
            missing_information=("missing_category:endpoint_telemetry", "missing_category:identity_telemetry"),
        )
        res = self.agent.decide(
            ctx,
            (
                make_report("threat_intelligence", status=ReportStatus.INSUFFICIENT_INFORMATION, missing_information=("missing_category:endpoint_telemetry",)),
                make_report("risk_assessment", status=ReportStatus.INSUFFICIENT_INFORMATION),
                make_report("context_analysis", status=ReportStatus.INSUFFICIENT_INFORMATION, missing_information=("missing_category:identity_telemetry",)),
            ),
            timestamp=NOW,
        )
        decision = res.metadata["decision"]
        self.assertEqual(decision["evidence_sufficiency"]["overall"]["status"], "insufficient")
        self.assertEqual(decision["decision_status"], "insufficient_information")
        self.assertFalse(any(f.status is FindingStatus.REFUTED for f in res.findings))
        self.assertFalse(any(c["category"] == "contradictory_evidence" for c in decision["independent_challenges"]))
        self.assertTrue(any(c["category"] == "missing_critical_context" for c in decision["independent_challenges"]))

    def test_phase3a_retrieved_attack_and_cve_references_remain_non_factual(self):
        attack_ref = evidence(
            "mitre:T1059",
            {"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter"},
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            category="threat_intelligence_reference",
            field_path="technique_id",
            source_id="T1059",
            source_name="MITRE ATT&CK",
        )
        cve_ref = evidence(
            "nvd:CVE-2026-9999",
            {"cve_id": "CVE-2026-9999", "description": "Unverified CVE candidate."},
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            category="vulnerability_reference",
            field_path="cve_id",
            source_id="CVE-2026-9999",
            source_name="NVD CVE",
        )
        # Contract enforces retrieved references alone cannot support a finding
        with self.assertRaisesRegex(ValueError, "Retrieved references alone cannot support"):
            make_report(
                "threat_intelligence",
                evidence_items=(attack_ref,),
                findings=(threat_claim("threat_intelligence", "ti-ref-claim", attack_ref.evidence_id, FindingStatus.SUPPORTED, claim_id="c-ref"),),
                status=ReportStatus.COMPLETED,
            )

        # When ATT&CK / CVE remain CANDIDATE alongside an inferred/inconsistent claim, Decision Intelligence keeps refs non-factual
        mismatched = EvidenceItem(
            evidence_id="ref-plus-bad-obs",
            kind=EvidenceKind.OBSERVED,
            value="heuristic alert match",
            source_id="heur-1",
            source_name="heur-1",
            provenance={"category": "security_event_context", "field_path": "event_type", "source": {"status": "inferred", "value": "heur-1"}},
            relevance="Inconsistent provenance alongside retrieved reference.",
        )
        report = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1"),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(attack_ref, cve_ref, mismatched),
                    findings=(
                        AgentFinding(
                            finding_id="ti-bad-claim",
                            statement="Synthetic claim backed by mismatched provenance and ATT&CK reference.",
                            status=FindingStatus.SUPPORTED,
                            evidence_ids=(mismatched.evidence_id, attack_ref.evidence_id),
                            attributes={"decision_target": "threat_activity", "claim_id": "c-ref"},
                        ),
                        AgentFinding(
                            finding_id="cve-cand",
                            statement="Candidate CVE retrieved from KB; unverified.",
                            status=FindingStatus.CANDIDATE,
                            evidence_ids=(cve_ref.evidence_id,),
                        ),
                    ),
                    status=ReportStatus.COMPLETED,
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        )
        decision = report.metadata["decision"]
        self.assertEqual(decision["confidence_assessment"]["level"], "insufficient_evidence")
        self.assertEqual(decision["trust_weighted_consensus"]["claims"], [])
        self.assertTrue(any(
            c["category"] == "unverified_reference_or_inference"
            and c["materiality"] == "material"
            and attack_ref.evidence_id in c["supporting_evidence_ids"]
            for c in decision["independent_challenges"]
        ))
        self.assertTrue(any(
            c["category"] == "unverified_reference_or_inference"
            and c["materiality"] == "advisory"
            and cve_ref.evidence_id in c["supporting_evidence_ids"]
            for c in decision["independent_challenges"]
        ))
        self.assertEqual(decision["evidence_sufficiency"]["claims"][0]["status"], "unverifiable")

    def test_phase3a_shared_source_dependence_emits_material_challenge(self):
        shared_proc = evidence(
            "shared:cmd",
            "encoded_beacon.exe -exec",
            category="endpoint_telemetry",
            field_path="process.command_line",
            source_id="edr-single",
        )
        shared_net = evidence(
            "shared:net",
            "198.51.100.10",
            category="network_flow",
            field_path="connection.destination_ip",
            source_id="edr-single",
        )
        res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(shared_proc, shared_net)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(shared_proc,),
                    findings=(threat_claim("threat_intelligence", "ti-sh", shared_proc.evidence_id, FindingStatus.SUPPORTED, claim_id="c-shared"),),
                    status=ReportStatus.COMPLETED,
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report(
                    "context_analysis",
                    evidence_items=(shared_net,),
                    findings=(threat_claim("context_analysis", "ctx-sh", shared_net.evidence_id, FindingStatus.SUPPORTED, claim_id="c-shared"),),
                    status=ReportStatus.COMPLETED,
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        shared_challenges = [
            c for c in res["independent_challenges"]
            if c["category"] == "shared_source_dependence" and c["materiality"] == "material"
        ]
        self.assertTrue(shared_challenges)
        self.assertEqual(res["confidence_assessment"]["level"], "low")
        self.assertTrue(res["human_review"]["required"])

    def test_phase3a_dual_use_tool_missing_context_vs_complete_context(self):
        # 8. Dual-use tool with missing identity/network context -> MATERIAL challenge
        dual_use_cmd = evidence(
            "du-cmd",
            "ipconfig /all",
            category="endpoint_telemetry",
            field_path="process.command_line",
            source_id="edr-1",
        )
        res_missing = self.agent.decide(
            InvestigationContext(
                investigation_id="ALERT-1",
                evidence=(dual_use_cmd,),
                provenance={
                    "identity_telemetry": {"availability": "unavailable", "source": {"status": "unavailable", "value": "not_supplied"}},
                },
            ),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(dual_use_cmd,),
                    findings=(threat_claim("threat_intelligence", "ti-du", dual_use_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du"),),
                    status=ReportStatus.PARTIAL,
                    missing_information=("missing_category:identity_telemetry",),
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report("context_analysis", status=ReportStatus.PARTIAL, missing_information=("missing_category:identity_telemetry",)),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        mat_dual = [
            c for c in res_missing["independent_challenges"]
            if c["category"] == "plausible_benign_alternative" and c["materiality"] == "material"
        ]
        self.assertTrue(mat_dual)
        self.assertIn("identity_telemetry", mat_dual[0]["missing_context_categories"])
        self.assertNotEqual(res_missing["confidence_assessment"]["level"], "high")

        # 9. Dual-use tool with complete multi-source context -> ADVISORY only; does not block HIGH confidence
        id_ev = evidence("du-id", "svc_net_audit", category="identity_telemetry", field_path="user.username", source_id="idp-2")
        net_ev = evidence("du-net", "dns_anomaly_beacon", category="network_flow", field_path="connection.dns_query", source_id="zeek-2")
        res_complete = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(dual_use_cmd, id_ev, net_ev)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(dual_use_cmd,),
                    findings=(threat_claim("threat_intelligence", "ti-du2", dual_use_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du2"),),
                    status=ReportStatus.COMPLETED,
                ),
                risk_report(ratings=(2, 2, 2), status=ReportStatus.COMPLETED),
                make_report(
                    "context_analysis",
                    evidence_items=(id_ev, net_ev),
                    findings=(threat_claim("context_analysis", "ctx-du2", id_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du2"),),
                    status=ReportStatus.COMPLETED,
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        adv_dual = [
            c for c in res_complete["independent_challenges"]
            if c["category"] == "plausible_benign_alternative"
        ]
        self.assertEqual(len(adv_dual), 1)
        self.assertEqual(adv_dual[0]["materiality"], "advisory")
        self.assertEqual(res_complete["confidence_assessment"]["level"], "high")
        self.assertFalse(res_complete["human_review"]["required"])

    def test_phase3a_contradictory_evidence_preserves_specialist_findings(self):
        ev_ti = evidence("ev-ti", "c2_beacon.exe", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-a")
        ev_ctx = evidence("ev-ctx", "maintenance_window", category="identity_telemetry", field_path="user.authorized_activity", source_id="idp-b")
        ti_report = make_report(
            "threat_intelligence",
            evidence_items=(ev_ti,),
            findings=(threat_claim("threat_intelligence", "ti-con", ev_ti.evidence_id, FindingStatus.SUPPORTED, claim_id="c-con"),),
            status=ReportStatus.COMPLETED,
        )
        ctx_report = make_report(
            "context_analysis",
            evidence_items=(ev_ctx,),
            findings=(threat_claim("context_analysis", "ctx-con", ev_ctx.evidence_id, FindingStatus.REFUTED, claim_id="c-con"),),
            status=ReportStatus.COMPLETED,
        )
        res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_ti, ev_ctx)),
            (ti_report, make_report("risk_assessment", status=ReportStatus.COMPLETED), ctx_report),
            timestamp=NOW,
        )
        # Specialist reports & findings remain completely unmutated
        self.assertEqual(ti_report.findings[0].status, FindingStatus.SUPPORTED)
        self.assertEqual(ctx_report.findings[0].status, FindingStatus.REFUTED)
        decision = res.metadata["decision"]
        self.assertEqual(decision["input_reports"][0]["findings"][0]["status"], "supported")
        self.assertEqual(decision["input_reports"][2]["findings"][0]["status"], "refuted")
        self.assertTrue(any(
            c["category"] == "contradictory_evidence" and c["materiality"] == "material"
            for c in decision["independent_challenges"]
        ))

    def test_phase3a_completed_reports_with_calibration_limitations_no_false_challenge(self):
        ev_a = evidence("cal-a", "beacon.exe -c2", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        ev_b = evidence("cal-b", "unusual_krb_tgt", category="identity_telemetry", field_path="authentication_events.detail", source_id="idp-2")
        res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_a, ev_b)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(ev_a,),
                    findings=(threat_claim("threat_intelligence", "ti-cal", ev_a.evidence_id, FindingStatus.SUPPORTED, claim_id="c-cal"),),
                    status=ReportStatus.COMPLETED,
                    limitations=("Ordinal confidence is qualitative and not a calibrated probability.",),
                ),
                risk_report(ratings=(2, 2, 2), status=ReportStatus.COMPLETED),
                make_report(
                    "context_analysis",
                    evidence_items=(ev_b,),
                    findings=(threat_claim("context_analysis", "ctx-cal", ev_b.evidence_id, FindingStatus.SUPPORTED, claim_id="c-cal"),),
                    status=ReportStatus.COMPLETED,
                    limitations=("Context analysis observed supplied telemetry categories.",),
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res["independent_challenges"], [])
        self.assertEqual(res["confidence_assessment"]["level"], "high")
        self.assertFalse(res["human_review"]["required"])

    def test_phase3a_shallow_detection_metadata_triggers_conclusion_exceeds_evidence(self):
        port_ev = evidence("sh-port", 4444, category="network_flow", field_path="flow.destination_port", source_id="fw-1")
        rule_ev = evidence("sh-rule", "Suspicious Port 4444", category="security_event_context", field_path="rule_name", source_id="siem-2")
        res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(port_ev, rule_ev)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(port_ev,),
                    findings=(threat_claim("threat_intelligence", "ti-sh", port_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-shallow"),),
                    status=ReportStatus.COMPLETED,
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                make_report(
                    "context_analysis",
                    evidence_items=(rule_ev,),
                    findings=(threat_claim("context_analysis", "ctx-sh", rule_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-shallow"),),
                    status=ReportStatus.COMPLETED,
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        exceeds = [
            c for c in res["independent_challenges"]
            if c["category"] == "conclusion_exceeds_evidence" and c["materiality"] == "material"
        ]
        self.assertTrue(exceeds)
        self.assertEqual(res["confidence_assessment"]["level"], "low")
        self.assertEqual(res["evidence_sufficiency"]["claims"][0]["status"], "insufficient")

    def test_phase3a_high_risk_with_low_confidence_triggers_review_without_altering_risk(self):
        single_ev = evidence("hr-1", "beacon.exe --c2", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        hr_risk = risk_report(ratings=(5, 4, 4), status=ReportStatus.COMPLETED)
        res = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(single_ev,)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(single_ev,),
                    findings=(threat_claim("threat_intelligence", "ti-hr", single_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-hr"),),
                    status=ReportStatus.COMPLETED,
                ),
                hr_risk,
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertEqual(res["investigation_priority"]["risk_index"], 80)
        self.assertEqual(res["investigation_priority"]["priority"], "critical")
        self.assertEqual(res["confidence_assessment"]["level"], "low")
        self.assertTrue(res["human_review"]["required"])
        self.assertIn("high_risk_low_confidence_disagreement", res["human_review"]["reasons"])
        self.assertIn("high_or_critical_investigation_priority", res["human_review"]["reasons"])

    def test_phase3a_material_challenges_block_high_confidence_while_advisory_does_not(self):
        # Independent corroborated claim, PLUS an advisory candidate reference -> stays HIGH confidence and no review block
        ev_a = evidence("adv-a", "custom_dropper.exe --run", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-a")
        ev_b = evidence("adv-b", "c2_callback_domain", category="network_flow", field_path="connection.dns_query", source_id="zeek-b")
        cand_ref = evidence(
            "mitre:T1105",
            {"technique_id": "T1105", "technique_name": "Ingress Tool Transfer"},
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            category="threat_intelligence_reference",
            field_path="technique_id",
            source_id="T1105",
            source_name="MITRE ATT&CK",
        )
        res_adv = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_a, ev_b)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(ev_a, cand_ref),
                    findings=(
                        threat_claim("threat_intelligence", "ti-adv", ev_a.evidence_id, FindingStatus.SUPPORTED, claim_id="c-adv"),
                        AgentFinding(finding_id="ti-cand", statement="Candidate T1105 reference.", status=FindingStatus.CANDIDATE, evidence_ids=(cand_ref.evidence_id,)),
                    ),
                    status=ReportStatus.COMPLETED,
                ),
                risk_report(ratings=(2, 2, 2), status=ReportStatus.COMPLETED),
                make_report(
                    "context_analysis",
                    evidence_items=(ev_b,),
                    findings=(threat_claim("context_analysis", "ctx-adv", ev_b.evidence_id, FindingStatus.SUPPORTED, claim_id="c-adv"),),
                    status=ReportStatus.COMPLETED,
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertTrue(any(c["materiality"] == "advisory" for c in res_adv["independent_challenges"]))
        self.assertEqual(res_adv["confidence_assessment"]["level"], "high")
        self.assertEqual(res_adv["confidence_assessment"]["unresolved_material_challenge_count"], 0)
        self.assertFalse(res_adv["human_review"]["required"])

        # Add a second finding promoting an unverified reference -> MATERIAL challenge blocks HIGH confidence
        res_mat = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_a, ev_b)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(ev_a, cand_ref),
                    findings=(
                        threat_claim("threat_intelligence", "ti-adv", ev_a.evidence_id, FindingStatus.SUPPORTED, claim_id="c-adv"),
                        AgentFinding(finding_id="ti-bad-ref", statement="Claimed confirmed T1105 from reference alone.", status=FindingStatus.SUPPORTED, evidence_ids=(ev_a.evidence_id, cand_ref.evidence_id)),
                    ),
                    status=ReportStatus.COMPLETED,
                ),
                risk_report(ratings=(2, 2, 2), status=ReportStatus.COMPLETED),
                make_report(
                    "context_analysis",
                    evidence_items=(ev_b,),
                    findings=(threat_claim("context_analysis", "ctx-adv", ev_b.evidence_id, FindingStatus.SUPPORTED, claim_id="c-adv"),),
                    status=ReportStatus.COMPLETED,
                ),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertGreater(res_mat["confidence_assessment"]["unresolved_material_challenge_count"], 0)
        self.assertEqual(res_mat["confidence_assessment"]["level"], "low")
        self.assertTrue(res_mat["human_review"]["required"])
        self.assertIn("unresolved_material_challenges", res_mat["human_review"]["reasons"])

    def test_phase3a_challenge_id_stability_and_non_collision(self):
        ev_1 = evidence("stab-1", "powershell -enc AAA", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        ev_2 = evidence("stab-2", 443, category="network_flow", field_path="flow.destination_port", source_id="edr-1")
        reports = (
            make_report(
                "threat_intelligence",
                evidence_items=(ev_1,),
                findings=(threat_claim("threat_intelligence", "f-ti", ev_1.evidence_id, FindingStatus.SUPPORTED, claim_id="c-stab"),),
                status=ReportStatus.PARTIAL,
                missing_information=("missing_category:identity_telemetry",),
            ),
            make_report("risk_assessment", status=ReportStatus.COMPLETED),
            make_report(
                "context_analysis",
                evidence_items=(ev_2,),
                findings=(threat_claim("context_analysis", "f-ctx", ev_2.evidence_id, FindingStatus.SUPPORTED, claim_id="c-stab"),),
                status=ReportStatus.PARTIAL,
                missing_information=("missing_category:identity_telemetry",),
            ),
        )
        run1 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_1, ev_2)),
            reports,
            timestamp=NOW,
        ).metadata["decision"]["independent_challenges"]
        # Reordered reports + evidence items yield identical challenge IDs
        run2 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_2, ev_1)),
            (reports[2], reports[1], reports[0]),
            timestamp=NOW,
        ).metadata["decision"]["independent_challenges"]
        self.assertEqual(sorted(c["challenge_id"] for c in run1), sorted(c["challenge_id"] for c in run2))
        self.assertEqual(len({c["challenge_id"] for c in run1}), len(run1))

        # Distinct investigation with different evidence targeting same claim_id gets non-colliding challenge IDs
        ev_3 = evidence("stab-3", "certutil -urlcache", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-2")
        run3 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ev_3, ev_2)),
            (
                make_report(
                    "threat_intelligence",
                    evidence_items=(ev_3,),
                    findings=(threat_claim("threat_intelligence", "f-ti", ev_3.evidence_id, FindingStatus.SUPPORTED, claim_id="c-stab"),),
                    status=ReportStatus.PARTIAL,
                    missing_information=("missing_category:identity_telemetry",),
                ),
                make_report("risk_assessment", status=ReportStatus.COMPLETED),
                reports[2],
            ),
            timestamp=NOW,
        ).metadata["decision"]["independent_challenges"]
        ids_1 = {c["challenge_id"] for c in run1 if c["category"] == "plausible_benign_alternative"}
        ids_3 = {c["challenge_id"] for c in run3 if c["category"] == "plausible_benign_alternative"}
        self.assertTrue(ids_1)
        self.assertTrue(ids_3)
        self.assertTrue(ids_1.isdisjoint(ids_3))

    def test_remediation_finding1_overall_sufficiency_precedence_and_inapplicable_dimensions(self):
        proc = evidence("f1-p", "beacon_agent.exe --c2", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        auth = evidence("f1-a", "anomalous logon", category="identity_telemetry", field_path="authentication_events.status", source_id="idp-2")
        sev = evidence("f1-s", "high", category="security_event_context", field_path="severity", source_id="siem-1")
        lik = evidence("f1-l", True, category="endpoint_telemetry", field_path="exploitation_confirmed", source_id="edr-1")
        imp = evidence("f1-i", "critical", category="asset_and_vulnerability_context", field_path="asset_criticality", source_id="cmdb-1")
        bad_imp = EvidenceItem("f1-bad", EvidenceKind.RETRIEVED_REFERENCE, {"cve_id": "CVE-2026-1"}, "CVE-2026-1", "NVD", {"category": "vulnerability_reference", "field_path": "cve_id", "source": {"status": "retrieved_reference", "value": "CVE-2026-1"}}, "ref")
        c_left = evidence("f1-cl", 5, category="asset_and_vulnerability_context", field_path="asset_criticality", source_id="cmdb-1")
        c_right = evidence("f1-cr", 2, category="asset_and_vulnerability_context", field_path="asset_criticality", source_id="cmdb-2")

        def run_with_risk(r_rep, extra_ev=()):
            return self.agent.decide(
                InvestigationContext(investigation_id="ALERT-1", evidence=(proc, auth, sev, lik, *extra_ev)),
                (
                    make_report("threat_intelligence", evidence_items=(proc,), findings=(threat_claim("threat_intelligence", "ti", proc.evidence_id, FindingStatus.SUPPORTED, claim_id="c-1"),), status=ReportStatus.COMPLETED),
                    r_rep,
                    make_report("context_analysis", evidence_items=(auth,), findings=(threat_claim("context_analysis", "ctx", auth.evidence_id, FindingStatus.SUPPORTED, claim_id="c-1"),), status=ReportStatus.COMPLETED),
                ),
                timestamp=NOW,
            ).metadata["decision"]

        # 1. SUFFICIENT + SUFFICIENT + INSUFFICIENT dimensions -> overall INSUFFICIENT while claim stays SUFFICIENT
        r_ssi = make_report(
            "risk_assessment",
            evidence_items=(sev, lik),
            findings=(AgentFinding("rs", "sev", FindingStatus.SUPPORTED, ("f1-s",)), AgentFinding("rl", "lik", FindingStatus.SUPPORTED, ("f1-l",))),
            status=ReportStatus.PARTIAL,
            metadata={"risk_assessment": {"risk_index_method": "severity * likelihood * impact", "risk_index_interpretation": "uncalibrated_ordinal_index", "dimensions": {
                "severity": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-s"]},
                "likelihood": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-l"]},
                "impact": {"status": "unassessed", "rating": None, "evidence_ids": []},
            }}},
        )
        d_ssi = run_with_risk(r_ssi)
        self.assertEqual(d_ssi["evidence_sufficiency"]["claims"][0]["status"], "sufficient")
        self.assertEqual(d_ssi["evidence_sufficiency"]["risk_dimensions"]["severity"]["status"], "sufficient")
        self.assertEqual(d_ssi["evidence_sufficiency"]["risk_dimensions"]["likelihood"]["status"], "sufficient")
        self.assertEqual(d_ssi["evidence_sufficiency"]["risk_dimensions"]["impact"]["status"], "insufficient")
        self.assertEqual(d_ssi["evidence_sufficiency"]["overall"]["status"], "insufficient")

        # 2. SUFFICIENT + SUFFICIENT + UNVERIFIABLE dimensions -> overall UNVERIFIABLE
        r_ssu = make_report(
            "risk_assessment",
            evidence_items=(sev, lik, bad_imp),
            findings=(AgentFinding("rs", "sev", FindingStatus.SUPPORTED, ("f1-s",)), AgentFinding("rl", "lik", FindingStatus.SUPPORTED, ("f1-l",))),
            status=ReportStatus.PARTIAL,
            metadata={"risk_assessment": {"risk_index_method": "severity * likelihood * impact", "risk_index_interpretation": "uncalibrated_ordinal_index", "dimensions": {
                "severity": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-s"]},
                "likelihood": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-l"]},
                "impact": {"status": "unassessed", "rating": None, "evidence_ids": ["f1-bad"]},
            }}},
        )
        d_ssu = run_with_risk(r_ssu)
        self.assertEqual(d_ssu["evidence_sufficiency"]["risk_dimensions"]["impact"]["status"], "unverifiable")
        self.assertEqual(d_ssu["evidence_sufficiency"]["overall"]["status"], "unverifiable")

        # 3. SUFFICIENT + CONFLICTING + SUFFICIENT dimensions -> overall CONFLICTING
        r_scs = make_report(
            "risk_assessment",
            evidence_items=(sev, c_left, c_right),
            findings=(AgentFinding("rs", "sev", FindingStatus.SUPPORTED, ("f1-s",)),),
            status=ReportStatus.PARTIAL,
            metadata={"risk_assessment": {"risk_index_method": "severity * likelihood * impact", "risk_index_interpretation": "uncalibrated_ordinal_index", "dimensions": {
                "severity": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-s"]},
                "likelihood": {"status": "conflicted", "rating": None, "evidence_ids": ["f1-cl", "f1-cr"]},
                "impact": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-s"]},
            }}},
        )
        d_scs = run_with_risk(r_scs, extra_ev=(c_left, c_right))
        self.assertEqual(d_scs["evidence_sufficiency"]["overall"]["status"], "conflicting")

        # 4. All required dimensions SUFFICIENT -> overall SUFFICIENT
        d_all_s = run_with_risk(risk_report(ratings=(4, 4, 4), status=ReportStatus.COMPLETED), extra_ev=(imp,))
        self.assertEqual(d_all_s["evidence_sufficiency"]["overall"]["status"], "sufficient")

        # 5. Optional or inapplicable dimensions are not treated as missing
        r_inapp = make_report(
            "risk_assessment",
            evidence_items=(sev, lik),
            findings=(AgentFinding("rs", "sev", FindingStatus.SUPPORTED, ("f1-s",)), AgentFinding("rl", "lik", FindingStatus.SUPPORTED, ("f1-l",))),
            status=ReportStatus.PARTIAL,
            metadata={"risk_assessment": {"risk_index_method": "severity * likelihood * impact", "risk_index_interpretation": "uncalibrated_ordinal_index", "dimensions": {
                "severity": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-s"]},
                "likelihood": {"status": "assessed", "rating": 4, "evidence_ids": ["f1-l"]},
                "impact": {"status": "inapplicable", "applicable": False, "rating": None, "evidence_ids": []},
            }}},
        )
        d_inapp = run_with_risk(r_inapp)
        self.assertEqual(d_inapp["evidence_sufficiency"]["risk_dimensions"]["impact"]["applicability"], "inapplicable")
        self.assertEqual(d_inapp["evidence_sufficiency"]["risk_dimensions"]["impact"]["missing_requirements"], [])
        self.assertEqual(d_inapp["evidence_sufficiency"]["overall"]["status"], "sufficient")

    def test_remediation_finding2_candidate_hypotheses_always_visible_without_promotion(self):
        proc = evidence("c2-p", "evil_loader.exe --exec", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        auth = evidence("c2-a", "suspicious Kerberos ticket", category="identity_telemetry", field_path="authentication_events.detail", source_id="idp-2")
        att_ref1 = evidence("mitre:T1059", {"technique_id": "T1059"}, kind=EvidenceKind.RETRIEVED_REFERENCE, category="threat_intelligence_reference", field_path="technique_id", source_id="T1059", source_name="MITRE ATT&CK")
        cve_ref1 = evidence("nvd:CVE-2026-4242", {"cve_id": "CVE-2026-4242"}, kind=EvidenceKind.RETRIEVED_REFERENCE, category="vulnerability_reference", field_path="cve_id", source_id="CVE-2026-4242", source_name="NVD CVE")
        full_risk = risk_report(ratings=(3, 3, 3), status=ReportStatus.COMPLETED)

        # 1. Candidate-only investigation
        cand_only = self.agent.decide(
            self.context,
            (candidate_report(),),
            timestamp=NOW,
        )
        d_cand_only = cand_only.metadata["decision"]
        self.assertEqual(len(d_cand_only["evidence_sufficiency"]["claims"]), 1)
        self.assertEqual(d_cand_only["evidence_sufficiency"]["claims"][0]["status"], "unverifiable")
        self.assertEqual(d_cand_only["trust_weighted_consensus"]["claims"], [])

        # 2 & 3 & 4 & 5 & 6: Supported claim(s) + ATT&CK + CVE + duplicate candidate ref without promotion or duplication
        ti_report = make_report(
            "threat_intelligence",
            evidence_items=(proc, att_ref1, cve_ref1),
            findings=(
                threat_claim("threat_intelligence", "ti-sup", proc.evidence_id, FindingStatus.SUPPORTED, claim_id="c-sup-1"),
                AgentFinding("cand-attack", "Candidate ATT&CK T1059.", FindingStatus.CANDIDATE, (att_ref1.evidence_id,)),
                AgentFinding("cand-cve", "Candidate CVE-2026-4242.", FindingStatus.CANDIDATE, (cve_ref1.evidence_id,)),
                AgentFinding("cand-cve-dup", "Duplicate candidate CVE-2026-4242.", FindingStatus.CANDIDATE, (cve_ref1.evidence_id,)),
            ),
            status=ReportStatus.COMPLETED,
        )
        ctx_report = make_report(
            "context_analysis",
            evidence_items=(auth,),
            findings=(threat_claim("context_analysis", "ctx-sup", auth.evidence_id, FindingStatus.SUPPORTED, claim_id="c-sup-2", statement="Independent Kerberos anomaly."),),
            status=ReportStatus.COMPLETED,
        )
        dec = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(proc, auth)),
            (ti_report, full_risk, ctx_report),
            timestamp=NOW,
        ).metadata["decision"]
        claims_suf = dec["evidence_sufficiency"]["claims"]
        by_target = {entry["target_id"]: entry for entry in claims_suf}
        self.assertEqual(by_target["c-sup-1"]["status"], "sufficient")
        self.assertEqual(by_target["c-sup-2"]["status"], "sufficient")
        self.assertIn("threat_intelligence:cand-attack", by_target)
        self.assertIn("threat_intelligence:cand-cve", by_target)
        self.assertNotIn("threat_intelligence:cand-cve-dup", by_target)
        self.assertEqual(by_target["threat_intelligence:cand-attack"]["status"], "unverifiable")
        self.assertEqual(by_target["threat_intelligence:cand-cve"]["status"], "unverifiable")
        # Candidate findings remain CANDIDATE in specialist summary and excluded from consensus
        ti_summary = dec["input_reports"][0]["findings"]
        self.assertEqual([f["status"] for f in ti_summary if f["finding_id"].startswith("cand-")].count("candidate"), 3)
        self.assertEqual(dec["evidence_sufficiency"]["overall"]["status"], "sufficient")

    def test_remediation_finding3a_conclusion_exceeds_evidence_filtering(self):
        sev = evidence("f3a-sev", "high", category="security_event_context", field_path="severity", source_id="siem-1")
        port = evidence("f3a-port", 4444, category="network_flow", field_path="flow.destination_port", source_id="fw-2")
        uname = evidence("f3a-user", "alice", category="identity_telemetry", field_path="user.username", source_id="idp-2")
        pid = evidence("f3a-pid", 4120, category="endpoint_telemetry", field_path="process.pid", source_id="edr-2")
        cmd = evidence("f3a-cmd", "dropper.exe --exfil", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-2")
        scanner = evidence("f3a-scan", True, category="asset_and_vulnerability_context", field_path="asset.authorized_scanner", source_id="cmdb-2")
        full_risk = risk_report(ratings=(3, 3, 3), status=ReportStatus.COMPLETED)

        def eval_claim(ti_items, ti_ev_ids, ctx_items, ctx_ev_ids, *, ctx_status=FindingStatus.SUPPORTED, claim_id="c-f3a"):
            ti_rep = make_report("threat_intelligence", evidence_items=ti_items, findings=(threat_claim("threat_intelligence", "ti-c", ti_ev_ids[0], FindingStatus.SUPPORTED, claim_id=claim_id) if len(ti_ev_ids) == 1 else AgentFinding("ti-c", "Synthetic threat claim.", FindingStatus.SUPPORTED, ti_ev_ids, attributes={"decision_target": "threat_activity", "claim_id": claim_id}),), status=ReportStatus.COMPLETED)
            ctx_rep = make_report("context_analysis", evidence_items=ctx_items, findings=(AgentFinding("ctx-c", "Synthetic threat claim.", ctx_status, ctx_ev_ids, attributes={"decision_target": "threat_activity", "claim_id": claim_id}),) if ctx_ev_ids else (), status=ReportStatus.COMPLETED)
            return self.agent.decide(
                InvestigationContext(investigation_id="ALERT-1", evidence=tuple({item.evidence_id: item for item in (ti_items + ctx_items)}.values())),
                (ti_rep, full_risk, ctx_rep),
                timestamp=NOW,
            ).metadata["decision"]

        # 1. Severity + destination_port alone -> MATERIAL conclusion_exceeds_evidence
        d1 = eval_claim((sev,), (sev.evidence_id,), (port,), (port.evidence_id,))
        self.assertTrue(any(c["category"] == "conclusion_exceeds_evidence" and c["materiality"] == "material" for c in d1["independent_challenges"]))
        self.assertEqual(d1["confidence_assessment"]["level"], "low")

        # 2. Shallow metadata + unrelated username -> STILL MATERIAL conclusion_exceeds_evidence
        d2 = eval_claim((sev, port), (sev.evidence_id, port.evidence_id), (uname,), (uname.evidence_id,))
        self.assertTrue(any(c["category"] == "conclusion_exceeds_evidence" and c["materiality"] == "material" for c in d2["independent_challenges"]))
        self.assertEqual(d2["confidence_assessment"]["level"], "low")

        # 3. Shallow metadata + unrelated process.pid -> STILL MATERIAL conclusion_exceeds_evidence
        d3 = eval_claim((sev, port), (sev.evidence_id, port.evidence_id), (pid,), (pid.evidence_id,))
        self.assertTrue(any(c["category"] == "conclusion_exceeds_evidence" and c["materiality"] == "material" for c in d3["independent_challenges"]))
        self.assertEqual(d3["confidence_assessment"]["level"], "low")

        # 4. Shallow metadata + genuinely relevant direct command_line evidence -> clean
        d4 = eval_claim((sev, port), (sev.evidence_id, port.evidence_id), (cmd,), (cmd.evidence_id,))
        self.assertFalse(any(c["category"] == "conclusion_exceeds_evidence" for c in d4["independent_challenges"]))
        self.assertEqual(d4["confidence_assessment"]["level"], "high")

        # 5. Legitimate refutation backed by asset.authorized_scanner -> no conclusion_exceeds_evidence
        ctx_only_refute = make_report(
            "context_analysis",
            evidence_items=(scanner,),
            findings=(AgentFinding("ctx-ref", "Authorized vulnerability scanner activity.", FindingStatus.REFUTED, (scanner.evidence_id,), attributes={"decision_target": "threat_activity", "claim_id": "c-scan"}),),
            status=ReportStatus.COMPLETED,
        )
        d5 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(scanner,)),
            (make_report("threat_intelligence", status=ReportStatus.COMPLETED), full_risk, ctx_only_refute),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertFalse(any(c["category"] == "conclusion_exceeds_evidence" for c in d5["independent_challenges"]))
        self.assertEqual(ctx_only_refute.findings[0].status, FindingStatus.REFUTED)

    def test_remediation_finding3b_dual_use_tool_requires_observed_identity_and_network_context(self):
        du_cmd = evidence("du-cmd", "ipconfig /all", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        siem_det = evidence("du-det", "Discovery rule alert", category="security_event_context", field_path="detection_name", source_id="siem-2")
        id_ev = evidence("du-id", "svc_audit", category="identity_telemetry", field_path="user.username", source_id="idp-2")
        net_ev = evidence("du-net", "dns.internal", category="network_flow", field_path="connection.dns_query", source_id="zeek-2")
        auth_ev = evidence("du-auth", True, category="identity_telemetry", field_path="user.authorized_activity", source_id="idp-2")
        ord_cmd = evidence("ord-cmd", "custom_implant.exe --dump", category="endpoint_telemetry", field_path="process.command_line", source_id="edr-1")
        full_risk = risk_report(ratings=(2, 2, 2), status=ReportStatus.COMPLETED)

        # 1. Dual-use utility, 1 source, missing identity/network -> MATERIAL
        r1 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(du_cmd,)),
            (
                make_report("threat_intelligence", evidence_items=(du_cmd,), findings=(threat_claim("threat_intelligence", "t1", du_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du1"),), status=ReportStatus.COMPLETED),
                full_risk,
                make_report("context_analysis", status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertTrue(any(c["category"] == "plausible_benign_alternative" and c["materiality"] == "material" for c in r1["independent_challenges"]))

        # 2. Dual-use utility, 2 independent sources, missing identity/network -> STILL MATERIAL and blocks HIGH confidence
        r2 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(du_cmd, siem_det)),
            (
                make_report("threat_intelligence", evidence_items=(siem_det,), findings=(threat_claim("threat_intelligence", "t2a", siem_det.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du2"),), status=ReportStatus.COMPLETED),
                full_risk,
                make_report("context_analysis", evidence_items=(du_cmd,), findings=(threat_claim("context_analysis", "t2b", du_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du2"),), status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        mat2 = [c for c in r2["independent_challenges"] if c["category"] == "plausible_benign_alternative" and c["materiality"] == "material"]
        self.assertTrue(mat2)
        self.assertEqual(set(mat2[0]["missing_context_categories"]), {"identity_telemetry", "network_flow"})
        self.assertEqual(r2["confidence_assessment"]["level"], "low")

        # 3. Dual-use utility, multiple sources, complete observed context -> ADVISORY only, HIGH confidence intact
        r3 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(du_cmd, id_ev, net_ev)),
            (
                make_report("threat_intelligence", evidence_items=(du_cmd,), findings=(threat_claim("threat_intelligence", "t3a", du_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du3"),), status=ReportStatus.COMPLETED),
                full_risk,
                make_report("context_analysis", evidence_items=(id_ev, net_ev), findings=(threat_claim("context_analysis", "t3b", net_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du3"),), status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        adv3 = [c for c in r3["independent_challenges"] if c["category"] == "plausible_benign_alternative"]
        self.assertEqual(len(adv3), 1)
        self.assertEqual(adv3[0]["materiality"], "advisory")
        self.assertEqual(r3["confidence_assessment"]["level"], "high")

        # 4. Dual-use utility with explicit unavailable context -> MATERIAL
        r4 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(du_cmd,), provenance={"network_flow": {"availability": "unavailable", "source": {"status": "unavailable", "value": "not_supplied"}}}),
            (
                make_report("threat_intelligence", evidence_items=(du_cmd,), findings=(threat_claim("threat_intelligence", "t4", du_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du4"),), status=ReportStatus.PARTIAL, missing_information=("missing_category:network_flow",)),
                full_risk,
                make_report("context_analysis", status=ReportStatus.PARTIAL, missing_information=("missing_category:network_flow",)),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertTrue(any(c["category"] == "plausible_benign_alternative" and c["materiality"] == "material" for c in r4["independent_challenges"]))

        # 5. Dual-use utility with observed authorized context -> MATERIAL even when identity & network present
        r5 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(du_cmd, auth_ev, net_ev)),
            (
                make_report("threat_intelligence", evidence_items=(du_cmd,), findings=(threat_claim("threat_intelligence", "t5a", du_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du5"),), status=ReportStatus.COMPLETED),
                full_risk,
                make_report("context_analysis", evidence_items=(auth_ev, net_ev), findings=(threat_claim("context_analysis", "t5b", net_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-du5"),), status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertTrue(any(c["category"] == "plausible_benign_alternative" and c["materiality"] == "material" and auth_ev.evidence_id in c["supporting_evidence_ids"] for c in r5["independent_challenges"]))
        self.assertEqual(r5["confidence_assessment"]["level"], "low")

        # 6. Ordinary endpoint telemetry without dual-use indicator -> zero plausible_benign_alternative challenges
        r6 = self.agent.decide(
            InvestigationContext(investigation_id="ALERT-1", evidence=(ord_cmd, id_ev, net_ev)),
            (
                make_report("threat_intelligence", evidence_items=(ord_cmd,), findings=(threat_claim("threat_intelligence", "t6a", ord_cmd.evidence_id, FindingStatus.SUPPORTED, claim_id="c-ord"),), status=ReportStatus.COMPLETED),
                full_risk,
                make_report("context_analysis", evidence_items=(id_ev, net_ev), findings=(threat_claim("context_analysis", "t6b", net_ev.evidence_id, FindingStatus.SUPPORTED, claim_id="c-ord"),), status=ReportStatus.COMPLETED),
            ),
            timestamp=NOW,
        ).metadata["decision"]
        self.assertFalse(any(c["category"] == "plausible_benign_alternative" for c in r6["independent_challenges"]))
        self.assertEqual(r6["confidence_assessment"]["level"], "high")


if __name__ == "__main__":
    unittest.main(verbosity=2)
