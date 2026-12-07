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


def threat_claim(agent_id, finding_id, evidence_id, status, claim_id="claim-1"):
    return AgentFinding(
        finding_id=finding_id,
        statement="A synthetic threat-activity claim for testing.",
        status=status,
        evidence_ids=(evidence_id,),
        attributes={
            "decision_target": "threat_activity",
            "claim_id": claim_id,
        },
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

    def test_conflicts_are_preserved_without_voting_or_averaging(self):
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

    def test_reliability_profiles_remain_separate_and_affect_explanation(self):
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
        profiles = {
            "threat_intelligence": AgentReliabilityProfile(
                agent_id="threat_intelligence",
                tier=ReliabilityTier.LIMITED,
                basis="Small number of analyst-reviewed examples.",
                sample_count=3,
                profile_version="profile-1",
            ),
            "context_analysis": AgentReliabilityProfile(
                agent_id="context_analysis",
                tier=ReliabilityTier.ESTABLISHED,
                basis="Repeated agreement with independent analyst review.",
                sample_count=20,
                profile_version="profile-2",
            ),
        }

        result = self.agent.decide(
            self.context, reports, profiles, NOW
        )
        decision = result.metadata["decision"]

        self.assertEqual(
            decision["confidence_assessment"]["level"],
            "low",
        )
        self.assertEqual(
            decision["agent_reliability"]["threat_intelligence"]["tier"],
            "limited",
        )
        self.assertEqual(
            decision["investigation_priority"]["priority"],
            "unassessed",
        )
        self.assertIn(
            "supporting_agent_reliability_is_unrated_or_limited",
            decision["human_review"]["reasons"],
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
