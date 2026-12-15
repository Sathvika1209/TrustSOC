"""Tests for the standalone deterministic Risk Assessment Agent."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)


NOW = datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc)


def evidence(
    evidence_id,
    kind=EvidenceKind.OBSERVED,
    value=443,
    provenance_source_status=None,
):
    source_status = provenance_source_status or kind.value
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,
        value=value,
        source_id=f"source:{evidence_id}",
        source_name="Analyst supplied assessment input",
        provenance={
            "category": "security_event_context",
            "field_path": "event_type",
            "source": {
                "status": source_status,
                "value": f"source:{evidence_id}",
            },
        },
        relevance="Source-backed evidence used to justify the rating input.",
    )


def rating_report(
    dimensions,
    evidence_items,
    *,
    status=FindingStatus.SUPPORTED,
    investigation_id="ALERT-1",
):
    ids = tuple(item.evidence_id for item in evidence_items)
    if status is FindingStatus.CANDIDATE:
        evidence_items = tuple(
            evidence(
                item.evidence_id,
                EvidenceKind.RETRIEVED_REFERENCE,
                item.value,
            )
            for item in evidence_items
        )
    return AgentReport(
        investigation_id=investigation_id,
        agent_id="threat_intelligence",
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.PARTIAL,
        findings=(AgentFinding(
            finding_id="risk-input",
            statement="Explicit risk dimension ratings supplied with evidence.",
            status=status,
            evidence_ids=ids,
            attributes={"risk_dimensions": dimensions},
        ),),
        evidence=evidence_items,
        missing_information=("endpoint telemetry",),
        conflicts=("upstream observation conflict",),
        limitations=("upstream limitation",),
    )


class RiskAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.agent = RiskAssessmentAgent()
        self.context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(evidence("context-flow"),),
            missing_information=("asset context",),
            conflicts=("context conflict",),
            limitations=("context limitation",),
        )

    def test_explicit_supported_ratings_produce_ordinal_index_and_priority(self):
        source_evidence = tuple(evidence(f"rating-{name}") for name in (
            "severity", "likelihood", "impact"
        ))
        report = rating_report(
            {"severity": 4, "likelihood": 4, "impact": 5},
            source_evidence,
        )

        result = self.agent.assess(self.context, (report,), timestamp=NOW)
        assessment = result.metadata["risk_assessment"]

        self.assertEqual(result.agent_id, "risk_assessment")
        self.assertEqual(result.status, ReportStatus.COMPLETED)
        self.assertEqual(assessment["risk_index"], 80)
        self.assertEqual(assessment["priority"], "critical")
        self.assertEqual(assessment["risk_index_method"],
                         "severity * likelihood * impact")
        self.assertEqual(assessment["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(
            next(
                finding for finding in result.findings
                if finding.finding_id == "risk-overall"
            ).status,
            FindingStatus.SUPPORTED,
        )

    def test_incomplete_ratings_are_unassessed_not_low_risk(self):
        report = rating_report(
            {"severity": 1, "likelihood": 1},
            (evidence("severity"),),
        )

        result = self.agent.assess(self.context, (report,), timestamp=NOW)
        assessment = result.metadata["risk_assessment"]

        self.assertEqual(result.status, ReportStatus.PARTIAL)
        self.assertIsNone(assessment["risk_index"])
        self.assertEqual(assessment["priority"], "unassessed")
        self.assertEqual(assessment["dimensions"]["impact"]["status"],
                         "unassessed")
        self.assertFalse(any(
            finding.finding_id == "risk-overall"
            for finding in result.findings
        ))

    def test_rejects_report_for_a_different_investigation(self):
        report = rating_report(
            {"severity": 5},
            (evidence("wrong-investigation"),),
            investigation_id="ALERT-OTHER",
        )

        with self.assertRaisesRegex(ValueError, "investigation_id"):
            self.agent.assess(self.context, (report,), timestamp=NOW)

    def test_provenance_mismatch_excludes_rating_and_is_preserved(self):
        mismatched = evidence(
            "mismatched-observation",
            provenance_source_status="inferred",
        )
        report = rating_report(
            {"severity": 5, "likelihood": 5, "impact": 5},
            (mismatched,),
        )

        result = self.agent.assess(self.context, (report,), timestamp=NOW)
        assessment = result.metadata["risk_assessment"]

        self.assertEqual(assessment["priority"], "unassessed")
        self.assertIsNone(assessment["risk_index"])
        self.assertTrue(all(
            dimension["status"] == "unassessed"
            for dimension in assessment["dimensions"].values()
        ))
        self.assertIn(mismatched, result.evidence)
        self.assertEqual(
            next(
                item for item in result.evidence
                if item.evidence_id == mismatched.evidence_id
            ).kind,
            EvidenceKind.OBSERVED,
        )
        self.assertTrue(any(
            mismatched.evidence_id in limitation
            and "evidence_kind_provenance_mismatch" in limitation
            for limitation in result.limitations
        ))

    def test_analyst_supplied_evidence_can_support_explicit_ratings(self):
        source_evidence = tuple(
            evidence(f"analyst-{name}", EvidenceKind.ANALYST_SUPPLIED)
            for name in ("severity", "likelihood", "impact")
        )
        report = rating_report(
            {"severity": 2, "likelihood": 2, "impact": 5},
            source_evidence,
        )

        result = self.agent.assess(self.context, (report,), timestamp=NOW)

        self.assertEqual(
            result.metadata["risk_assessment"]["risk_index"], 20
        )
        self.assertEqual(
            result.metadata["risk_assessment"]["priority"], "moderate"
        )
        self.assertTrue(all(
            item.kind is EvidenceKind.ANALYST_SUPPLIED
            for item in result.evidence
            if item.evidence_id.startswith("analyst-")
        ))

    def test_priority_bands_cover_documented_boundaries(self):
        examples = (
            ((1, 1, 1), 1, "low"),
            ((2, 2, 5), 20, "moderate"),
            ((2, 5, 5), 50, "high"),
            ((4, 4, 5), 80, "critical"),
            ((5, 5, 5), 125, "critical"),
        )
        for index, (ratings, expected_score, expected_priority) in enumerate(
            examples
        ):
            with self.subTest(expected_score=expected_score):
                source_evidence = tuple(
                    evidence(f"boundary-{index}-{dimension}")
                    for dimension in ("severity", "likelihood", "impact")
                )
                report = rating_report(
                    dict(zip(("severity", "likelihood", "impact"), ratings)),
                    source_evidence,
                )
                result = self.agent.assess(
                    self.context, (report,), timestamp=NOW
                )
                assessment = result.metadata["risk_assessment"]
                self.assertEqual(assessment["risk_index"], expected_score)
                self.assertEqual(assessment["priority"], expected_priority)

    def test_retrieved_candidate_and_inferred_evidence_cannot_support_ratings(self):
        report = rating_report(
            {"severity": 5, "likelihood": 5, "impact": 5},
            (evidence("reference", EvidenceKind.RETRIEVED_REFERENCE),),
            status=FindingStatus.CANDIDATE,
        )
        inferred = evidence("inferred", EvidenceKind.INFERRED)
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(inferred,),
        )

        result = self.agent.assess(context, (report,), timestamp=NOW)

        self.assertEqual(
            result.metadata["risk_assessment"]["priority"], "unassessed"
        )
        self.assertEqual(
            result.metadata["risk_assessment"]["risk_index"], None
        )
        self.assertIn(inferred, result.evidence)
        self.assertTrue(any("Inferred evidence" in item
                            for item in result.limitations))
        self.assertTrue(any("Retrieved references" in item
                            for item in result.limitations))

    def test_conflicting_dimension_ratings_block_overall_priority(self):
        first = rating_report(
            {"severity": 3},
            (evidence("severity-a"),),
        )
        second = AgentReport(
            investigation_id="ALERT-1",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id="severity-other",
                statement="A different source-backed severity rating.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("severity-b",),
                attributes={"risk_dimensions": {"severity": 4}},
            ),),
            evidence=(evidence("severity-b"),),
        )

        result = self.agent.assess(self.context, (first, second), timestamp=NOW)
        assessment = result.metadata["risk_assessment"]

        self.assertEqual(assessment["dimensions"]["severity"]["status"],
                         "conflicted")
        self.assertIsNone(assessment["risk_index"])
        self.assertEqual(assessment["priority"], "unassessed")
        self.assertTrue(any("Conflicting supported severity" in item
                            for item in result.conflicts))

    def test_preserves_context_report_evidence_and_provenance(self):
        shared = evidence("shared", value={"event": "observed"})
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(shared,),
            missing_information=("context gap",),
            conflicts=("context conflict",),
            limitations=("context limitation",),
        )
        report = rating_report(
            {"severity": 3, "likelihood": 3, "impact": 3},
            (shared,),
        )

        result = self.agent.assess(context, (report,), timestamp=NOW)

        self.assertEqual(
            [item.evidence_id for item in result.evidence].count("shared"), 1
        )
        self.assertEqual(
            next(item for item in result.evidence if item.evidence_id == "shared")
            .provenance,
            shared.provenance,
        )
        self.assertIn("context gap", result.missing_information)
        self.assertIn("endpoint telemetry", result.missing_information)
        self.assertIn("context conflict", result.conflicts)
        self.assertIn("upstream observation conflict", result.conflicts)
        self.assertIn("context limitation", result.limitations)
        self.assertIn("upstream limitation", result.limitations)

    def test_invalid_ratings_are_ignored_and_explained(self):
        report = rating_report(
            {"severity": True, "likelihood": 6, "impact": 3.0},
            (evidence("rating-input"),),
        )

        result = self.agent.assess(self.context, (report,), timestamp=NOW)

        self.assertEqual(
            result.metadata["risk_assessment"]["priority"], "unassessed"
        )
        self.assertTrue(any("Invalid severity rating" in item
                            for item in result.limitations))
        self.assertTrue(any("Invalid likelihood rating" in item
                            for item in result.limitations))
        self.assertTrue(any("Invalid impact rating" in item
                            for item in result.limitations))

    def test_ratings_from_failed_reports_are_ignored(self):
        report = rating_report(
            {"severity": 5, "likelihood": 5, "impact": 5},
            (evidence("failed-rating"),),
        )
        failed_report = AgentReport(
            investigation_id=report.investigation_id,
            agent_id=report.agent_id,
            agent_version=report.agent_version,
            timestamp=report.timestamp,
            status=ReportStatus.FAILED,
            findings=report.findings,
            evidence=report.evidence,
        )

        result = self.agent.assess(self.context, (failed_report,), timestamp=NOW)

        self.assertEqual(
            result.metadata["risk_assessment"]["priority"], "unassessed"
        )
        self.assertTrue(any("failed report" in item
                            for item in result.limitations))

    def test_evidence_id_collisions_preserve_both_provenance_records(self):
        context_evidence = evidence("collision", value={"origin": "context"})
        report_evidence = evidence("collision", value={"origin": "report"})
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(context_evidence,),
        )
        report = rating_report(
            {"severity": 2},
            (report_evidence,),
        )

        result = self.agent.assess(context, (report,), timestamp=NOW)

        self.assertEqual(len(result.evidence), 2)
        self.assertEqual(
            {item.value["origin"] for item in result.evidence},
            {"context", "report"},
        )
        self.assertTrue(any("had different content" in item
                            for item in result.conflicts))

    def test_rejects_non_contract_inputs(self):
        with self.assertRaises(TypeError):
            self.agent.assess({}, timestamp=NOW)
        with self.assertRaises(TypeError):
            self.agent.assess(self.context, {}, timestamp=NOW)
        with self.assertRaises(TypeError):
            self.agent.assess(self.context, (object(),), timestamp=NOW)

    def test_fix5_observed_severity_scale_and_partial_dimension_combinations(self):
        # 1. Severity alone across all documented ordinal levels
        for sev_label, expected_rating in (
            ("informational", 1),
            ("low", 2),
            ("medium", 3),
            ("high", 4),
            ("critical", 5),
        ):
            with self.subTest(severity=sev_label):
                sev_item = EvidenceItem(
                    evidence_id=f"sec-sev-{sev_label}",
                    kind=EvidenceKind.OBSERVED,
                    value=sev_label,
                    source_id="sensor-1",
                    source_name="SIEM",
                    provenance={
                        "category": "security_event_context",
                        "field_path": "security_event_context.severity",
                        "source": {"status": "observed", "value": "sensor-1"},
                    },
                    relevance="Observed alert severity.",
                )
                ctx = InvestigationContext(investigation_id="ALERT-1", evidence=(sev_item,))
                res = self.agent.assess(ctx, (), timestamp=NOW)
                assessment = res.metadata["risk_assessment"]
                self.assertEqual(res.status, ReportStatus.PARTIAL)
                self.assertEqual(assessment["dimensions"]["severity"]["status"], "assessed")
                self.assertEqual(assessment["dimensions"]["severity"]["rating"], expected_rating)
                self.assertEqual(assessment["dimensions"]["severity"]["evidence_ids"], [sev_item.evidence_id])
                self.assertEqual(assessment["dimensions"]["likelihood"]["status"], "unassessed")
                self.assertEqual(assessment["dimensions"]["impact"]["status"], "unassessed")
                self.assertIsNone(assessment["risk_index"])
                self.assertEqual(assessment["priority"], "unassessed")

        # 2 & 5. Severity + supported likelihood (missing impact)
        sev_high = EvidenceItem(
            evidence_id="sec-sev-high",
            kind=EvidenceKind.OBSERVED,
            value="high",
            source_id="sensor-1",
            source_name="SIEM",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "observed", "value": "sensor-1"},
            },
            relevance="Observed alert severity.",
        )
        ctx_high = InvestigationContext(investigation_id="ALERT-1", evidence=(sev_high,))
        lik_rep = rating_report({"likelihood": 4}, (evidence("lik-ev"),))
        res_no_impact = self.agent.assess(ctx_high, (lik_rep,), timestamp=NOW)
        self.assertEqual(res_no_impact.status, ReportStatus.PARTIAL)
        self.assertEqual(res_no_impact.metadata["risk_assessment"]["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(res_no_impact.metadata["risk_assessment"]["dimensions"]["likelihood"]["rating"], 4)
        self.assertEqual(res_no_impact.metadata["risk_assessment"]["dimensions"]["impact"]["status"], "unassessed")
        self.assertEqual(res_no_impact.metadata["risk_assessment"]["priority"], "unassessed")

        # 4. Severity + supported impact (missing likelihood)
        imp_rep = rating_report({"impact": 5}, (evidence("imp-ev"),))
        res_no_lik = self.agent.assess(ctx_high, (imp_rep,), timestamp=NOW)
        self.assertEqual(res_no_lik.status, ReportStatus.PARTIAL)
        self.assertEqual(res_no_lik.metadata["risk_assessment"]["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(res_no_lik.metadata["risk_assessment"]["dimensions"]["impact"]["rating"], 5)
        self.assertEqual(res_no_lik.metadata["risk_assessment"]["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(res_no_lik.metadata["risk_assessment"]["priority"], "unassessed")

        # 3. All three supported dimensions (observed severity + likelihood + impact)
        res_all = self.agent.assess(ctx_high, (lik_rep, imp_rep), timestamp=NOW)
        self.assertEqual(res_all.status, ReportStatus.COMPLETED)
        self.assertEqual(res_all.metadata["risk_assessment"]["risk_index"], 80)
        self.assertEqual(res_all.metadata["risk_assessment"]["priority"], "critical")

    def test_fix5_conflicting_invalid_and_ineligible_severity(self):
        # 6. Conflicting severity evidence
        sev_low = EvidenceItem(
            evidence_id="sev-low",
            kind=EvidenceKind.OBSERVED,
            value="low",
            source_id="sensor-a",
            source_name="Sensor A",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "observed", "value": "sensor-a"},
            },
            relevance="Low severity.",
        )
        sev_crit = EvidenceItem(
            evidence_id="sev-crit",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="critical",
            source_id="analyst-b",
            source_name="Analyst B",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "analyst_supplied", "value": "analyst-b"},
            },
            relevance="Critical severity.",
        )
        res_conflict = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-1", evidence=(sev_low, sev_crit)),
            (),
            timestamp=NOW,
        )
        self.assertEqual(res_conflict.metadata["risk_assessment"]["dimensions"]["severity"]["status"], "conflicted")
        self.assertEqual(res_conflict.metadata["risk_assessment"]["dimensions"]["severity"]["competing_ratings"], [2, 5])
        self.assertEqual(res_conflict.metadata["risk_assessment"]["priority"], "unassessed")

        # 7. Invalid and provenance-ineligible severity
        sev_bad = EvidenceItem(
            evidence_id="sev-bad",
            kind=EvidenceKind.OBSERVED,
            value="catastrophic",
            source_id="sensor-a",
            source_name="Sensor A",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "observed", "value": "sensor-a"},
            },
            relevance="Invalid severity value.",
        )
        sev_mismatched = EvidenceItem(
            evidence_id="sev-mismatch",
            kind=EvidenceKind.OBSERVED,
            value="critical",
            source_id="sensor-a",
            source_name="Sensor A",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "inferred", "value": "sensor-a"},
            },
            relevance="Mismatched provenance severity.",
        )
        res_bad = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-1", evidence=(sev_bad, sev_mismatched)),
            (),
            timestamp=NOW,
        )
        self.assertEqual(res_bad.status, ReportStatus.INSUFFICIENT_INFORMATION)
        self.assertEqual(res_bad.metadata["risk_assessment"]["dimensions"]["severity"]["status"], "unassessed")
        self.assertEqual(res_bad.metadata["risk_assessment"]["priority"], "unassessed")
        self.assertTrue(any("evidence_kind_provenance_mismatch" in item for item in res_bad.limitations))


if __name__ == "__main__":
    unittest.main(verbosity=2)
