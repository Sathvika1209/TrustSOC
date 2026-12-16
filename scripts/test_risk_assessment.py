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

    def test_phase2_evidence_backed_likelihood_and_impact_full_assessment(self):
        sev = EvidenceItem(
            evidence_id="sec-sev",
            kind=EvidenceKind.OBSERVED,
            value="high",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Observed alert severity.",
        )
        crit = EvidenceItem(
            evidence_id="asset-crit",
            kind=EvidenceKind.OBSERVED,
            value="critical",
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.criticality",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="Asset criticality from CMDB.",
        )
        ti_ev = EvidenceItem(
            evidence_id="ti-proc",
            kind=EvidenceKind.OBSERVED,
            value="powershell.exe -enc ...",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "process.command_line",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Process telemetry.",
        )
        ctx_ev = EvidenceItem(
            evidence_id="zeek-flow",
            kind=EvidenceKind.OBSERVED,
            value=443,
            source_id="zeek-2",
            source_name="Zeek",
            provenance={
                "category": "network_flow",
                "field_path": "network_flow.destination_port",
                "source": {"status": "observed", "value": "zeek-2"},
            },
            relevance="Independent flow evidence.",
        )
        ti_report = AgentReport(
            investigation_id="ALERT-P2",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="ti-claim",
                statement="Supported threat claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("ti-proc",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1059.001"},
            ),),
            evidence=(ti_ev,),
        )
        ctx_report = AgentReport(
            investigation_id="ALERT-P2",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="ctx-claim",
                statement="Corroborating network observation.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("zeek-flow",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1059.001"},
            ),),
            evidence=(ctx_ev,),
        )
        ctx = InvestigationContext(
            investigation_id="ALERT-P2",
            evidence=(sev, crit, ti_ev, ctx_ev),
        )
        res = self.agent.assess(ctx, (ti_report, ctx_report), timestamp=NOW)
        ra = res.metadata["risk_assessment"]
        self.assertEqual(res.status, ReportStatus.COMPLETED)
        self.assertEqual(ra["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(ra["dimensions"]["likelihood"]["rating"], 4)
        self.assertEqual(ra["dimensions"]["impact"]["rating"], 5)
        self.assertEqual(ra["risk_index"], 80)
        self.assertEqual(ra["priority"], "critical")
        self.assertEqual(ra["assessed_dimensions"], ["severity", "likelihood", "impact"])
        self.assertEqual(ra["missing_dimensions"], [])
        self.assertIn("multi_source_corroborated_threat_claim", ra["dimensions"]["likelihood"]["rules"])
        self.assertIn("explicit_impact_or_asset_criticality", ra["dimensions"]["impact"]["rules"])
        self.assertEqual(set(ra["dimensions"]["likelihood"]["evidence_ids"]), {"ti-proc", "zeek-flow"})
        self.assertEqual(ra["dimensions"]["impact"]["evidence_ids"], ["asset-crit"])
        self.assertTrue(ra["dimensions"]["likelihood"]["rationale"])
        self.assertTrue(ra["dimensions"]["impact"]["rationale"])

        # Deterministic reproducibility across invocations
        res_again = self.agent.assess(ctx, (ti_report, ctx_report), timestamp=NOW)
        self.assertEqual(res.metadata["risk_assessment"], res_again.metadata["risk_assessment"])

    def test_phase2_likelihood_and_impact_rule_variants(self):
        # 1. Explicit likelihood + documented critical asset role + confirmed impact event
        like_ev = EvidenceItem(
            evidence_id="ctx-like",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value="very_likely",
            source_id="analyst-1",
            source_name="Analyst",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.likelihood",
                "source": {"status": "analyst_supplied", "value": "analyst-1"},
            },
            relevance="Analyst likelihood rating.",
        )
        role_ev = EvidenceItem(
            evidence_id="asset-role",
            kind=EvidenceKind.OBSERVED,
            value="domain_controller",
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.role",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="Domain controller role.",
        )
        res = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-P2B", evidence=(like_ev, role_ev)),
            (),
            timestamp=NOW,
        )
        ra = res.metadata["risk_assessment"]
        self.assertEqual(ra["dimensions"]["severity"]["status"], "unassessed")
        self.assertEqual(ra["dimensions"]["likelihood"]["rating"], 5)
        self.assertEqual(ra["dimensions"]["impact"]["rating"], 5)
        self.assertEqual(ra["priority"], "unassessed")
        self.assertEqual(ra["missing_dimensions"], ["severity"])

        # 2. Confirmed exploitation -> likelihood 5; confirmed exfiltration -> impact 5
        exploit_ev = EvidenceItem(
            evidence_id="exp-1",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.exploitation_confirmed",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Confirmed exploitation.",
        )
        exfil_ev = EvidenceItem(
            evidence_id="exf-1",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="dlp-1",
            source_name="DLP",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.data_exfiltration_confirmed",
                "source": {"status": "observed", "value": "dlp-1"},
            },
            relevance="Confirmed exfiltration.",
        )
        res2 = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-P2C", evidence=(exploit_ev, exfil_ev)),
            (),
            timestamp=NOW,
        )
        self.assertEqual(res2.metadata["risk_assessment"]["dimensions"]["likelihood"]["rating"], 5)
        self.assertEqual(res2.metadata["risk_assessment"]["dimensions"]["impact"]["rating"], 5)

        # 3. Single-source supported claim + internet_facing -> likelihood 3
        internet_ev = EvidenceItem(
            evidence_id="net-exposed",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="asset-inv",
            source_name="Inventory",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.internet_facing",
                "source": {"status": "observed", "value": "asset-inv"},
            },
            relevance="Asset is internet facing.",
        )
        proc_ev = EvidenceItem(
            evidence_id="proc-1",
            kind=EvidenceKind.OBSERVED,
            value="cmd.exe /c whoami",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "process.command_line",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Observed command.",
        )
        single_report = AgentReport(
            investigation_id="ALERT-P2D",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id="single-sup",
                statement="Supported claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("proc-1",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1033"},
            ),),
            evidence=(proc_ev,),
        )
        res3 = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-P2D", evidence=(internet_ev, proc_ev)),
            (single_report,),
            timestamp=NOW,
        )
        self.assertEqual(res3.metadata["risk_assessment"]["dimensions"]["likelihood"]["rating"], 3)
        self.assertIn("supported_claim_with_verified_exposure", res3.metadata["risk_assessment"]["dimensions"]["likelihood"]["rules"])

        # 4. Unconflicted REFUTED-only claim -> likelihood 1
        allow_ev = EvidenceItem(
            evidence_id="allow-1",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "identity_telemetry",
                "field_path": "user.authorized_activity",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="Authorized maintenance.",
        )
        refute_report = AgentReport(
            investigation_id="ALERT-P2E",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="refute-1",
                statement="Refuted threat claim.",
                status=FindingStatus.REFUTED,
                evidence_ids=("allow-1",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1033"},
            ),),
            evidence=(allow_ev,),
        )
        res4 = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-P2E", evidence=(allow_ev,)),
            (refute_report,),
            timestamp=NOW,
        )
        self.assertEqual(res4.metadata["risk_assessment"]["dimensions"]["likelihood"]["rating"], 1)
        self.assertIn("unconflicted_threat_refutation", res4.metadata["risk_assessment"]["dimensions"]["likelihood"]["rules"])

    def test_phase2_conflicts_and_ineligible_evidence_never_fabricate_dimensions(self):
        # Plain hostname + retrieved CVE reference + inferred likelihood cannot assess likelihood or impact
        host_ev = EvidenceItem(
            evidence_id="host-plain",
            kind=EvidenceKind.OBSERVED,
            value="wkstn-42",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "host.hostname",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Generic workstation hostname.",
        )
        cve_ref = EvidenceItem(
            evidence_id="retrieved-cve",
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value={"cve_id": "CVE-2024-0001", "cvss": {"base_score": 9.8, "severity": "critical"}},
            source_id="nvd-corpus",
            source_name="NVD",
            provenance={
                "category": "retrieved_cve_reference",
                "field_path": "cve_candidates",
                "source": {"status": "retrieved_reference", "value": "nvd-corpus"},
            },
            relevance="Retrieved CVE candidate.",
        )
        inferred_crit = EvidenceItem(
            evidence_id="inf-crit",
            kind=EvidenceKind.INFERRED,
            value="critical",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.criticality",
                "source": {"status": "inferred", "value": "edr-1"},
            },
            relevance="Inferred criticality must be rejected.",
        )
        res_inelig = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-P2F", evidence=(host_ev, cve_ref, inferred_crit)),
            (),
            timestamp=NOW,
        )
        ra_inelig = res_inelig.metadata["risk_assessment"]
        self.assertEqual(ra_inelig["dimensions"]["severity"]["status"], "unassessed")
        self.assertEqual(ra_inelig["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(ra_inelig["dimensions"]["impact"]["status"], "unassessed")
        self.assertTrue(any("Inferred evidence was retained" in item for item in res_inelig.limitations))
        self.assertTrue(any("Retrieved references" in item for item in res_inelig.limitations))

        # Conflicting SUPPORTED vs REFUTED claims leave likelihood unassessed; conflicting criticality conflicts impact
        sev = EvidenceItem(
            evidence_id="sev-hi",
            kind=EvidenceKind.OBSERVED,
            value="high",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.severity",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Observed severity.",
        )
        crit_hi = EvidenceItem(
            evidence_id="crit-1",
            kind=EvidenceKind.OBSERVED,
            value="critical",
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.criticality",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="CMDB says critical.",
        )
        crit_lo = EvidenceItem(
            evidence_id="crit-2",
            kind=EvidenceKind.OBSERVED,
            value="low",
            source_id="netbox-1",
            source_name="NetBox",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.criticality",
                "source": {"status": "observed", "value": "netbox-1"},
            },
            relevance="NetBox says low.",
        )
        sup_ev = evidence("sup-ev", value="ipconfig /all")
        ref_ev = evidence("ref-ev", value=True)
        ti_sup = AgentReport(
            investigation_id="ALERT-P2G",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id="f-sup",
                statement="Supported threat claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("sup-ev",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1016"},
            ),),
            evidence=(sup_ev,),
        )
        ctx_ref = AgentReport(
            investigation_id="ALERT-P2G",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id="f-ref",
                statement="Refuted threat claim.",
                status=FindingStatus.REFUTED,
                evidence_ids=("ref-ev",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1016"},
            ),),
            evidence=(ref_ev,),
        )
        res_conf = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-P2G", evidence=(sev, crit_hi, crit_lo, sup_ev, ref_ev)),
            (ti_sup, ctx_ref),
            timestamp=NOW,
        )
        ra_conf = res_conf.metadata["risk_assessment"]
        self.assertEqual(ra_conf["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(ra_conf["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(ra_conf["dimensions"]["impact"]["status"], "conflicted")
        self.assertEqual(ra_conf["priority"], "unassessed")
        self.assertIn("impact", ra_conf["conflicted_dimensions"])

    def test_audit_finding1_unrelated_claims_cannot_corroborate_likelihood(self):
        ti_ev = EvidenceItem(
            evidence_id="ti-ev",
            kind=EvidenceKind.OBSERVED,
            value="powershell -enc ...",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "endpoint_telemetry",
                "field_path": "process.command_line",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Process telemetry.",
        )
        ctx_ev = EvidenceItem(
            evidence_id="idp-ev",
            kind=EvidenceKind.OBSERVED,
            value="alice",
            source_id="idp-2",
            source_name="IdP",
            provenance={
                "category": "identity_telemetry",
                "field_path": "user.username",
                "source": {"status": "observed", "value": "idp-2"},
            },
            relevance="User telemetry.",
        )
        # Unrelated claims across disjoint sources -> cannot trigger multi_source_corroborated_threat_claim
        r_ti = AgentReport(
            investigation_id="ALERT-F1",
            agent_id="threat_intelligence",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="f-ti",
                statement="PowerShell execution claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("ti-ev",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1059.001"},
            ),),
            evidence=(ti_ev,),
        )
        r_ctx = AgentReport(
            investigation_id="ALERT-F1",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="f-ctx",
                statement="Different unrelated identity claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("idp-ev",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1078"},
            ),),
            evidence=(ctx_ev,),
        )
        res = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F1", evidence=(ti_ev, ctx_ev)),
            (r_ti, r_ctx),
            timestamp=NOW,
        )
        self.assertEqual(res.metadata["risk_assessment"]["dimensions"]["likelihood"]["status"], "unassessed")

        # Same source shared across comparable claims also cannot corroborate
        ctx_same_src = EvidenceItem(
            evidence_id="idp-same",
            kind=EvidenceKind.OBSERVED,
            value="alice",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "identity_telemetry",
                "field_path": "user.username",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Same source.",
        )
        r_ctx_same = AgentReport(
            investigation_id="ALERT-F1",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.COMPLETED,
            findings=(AgentFinding(
                finding_id="f-ctx-same",
                statement="Comparable threat claim.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("idp-same",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1059.001"},
            ),),
            evidence=(ctx_same_src,),
        )
        res_same = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F1", evidence=(ti_ev, ctx_same_src)),
            (r_ti, r_ctx_same),
            timestamp=NOW,
        )
        self.assertEqual(res_same.metadata["risk_assessment"]["dimensions"]["likelihood"]["status"], "unassessed")

    def test_audit_finding5_conflicted_threat_claim_blocks_exploitation_likelihood_bypass(self):
        exp = EvidenceItem(
            evidence_id="exp-1",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.exploitation_confirmed",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Exploitation flag.",
        )
        ctx_ev = evidence("ctx-conf", value="alice")
        r_conflicted = AgentReport(
            investigation_id="ALERT-F5",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id="f-conf",
                statement="Conflicted threat claim.",
                status=FindingStatus.CONFLICTED,
                evidence_ids=("ctx-conf",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1059.001"},
            ),),
            evidence=(ctx_ev,),
        )
        res = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F5", evidence=(exp, ctx_ev)),
            (r_conflicted,),
            timestamp=NOW,
        )
        lik = res.metadata["risk_assessment"]["dimensions"]["likelihood"]
        self.assertEqual(lik["status"], "unassessed")
        self.assertIsNone(lik["rating"])
        self.assertTrue(any("conflicted" in c.lower() for c in res.conflicts))

        # Exploitation confirmation + REFUTED threat claim must also remain unassessed (not drop to 1)
        r_refuted = AgentReport(
            investigation_id="ALERT-F5B",
            agent_id="context_analysis",
            agent_version="1.0.0",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            findings=(AgentFinding(
                finding_id="f-ref",
                statement="Refuted threat claim.",
                status=FindingStatus.REFUTED,
                evidence_ids=("ctx-conf",),
                attributes={"decision_target": "threat_activity", "claim_subject": "T1059.001"},
            ),),
            evidence=(ctx_ev,),
        )
        res_ref = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F5B", evidence=(exp, ctx_ev)),
            (r_refuted,),
            timestamp=NOW,
        )
        self.assertEqual(res_ref.metadata["risk_assessment"]["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertTrue(any("conflicts with upstream threat refutation" in c for c in res_ref.conflicts))

    def test_audit_finding6_baseline_asset_criticality_vs_realized_event_impact(self):
        low_asset = EvidenceItem(
            evidence_id="asset-low",
            kind=EvidenceKind.OBSERVED,
            value="low",
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.criticality",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="Low asset tier.",
        )
        exfil = EvidenceItem(
            evidence_id="ev-exfil",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="dlp-1",
            source_name="DLP",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.data_exfiltration_confirmed",
                "source": {"status": "observed", "value": "dlp-1"},
            },
            relevance="Confirmed exfiltration.",
        )
        # Confirmed exfiltration (5) supersedes baseline low asset criticality (2)
        res = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F6A", evidence=(low_asset, exfil)),
            (),
            timestamp=NOW,
        )
        imp = res.metadata["risk_assessment"]["dimensions"]["impact"]
        self.assertEqual(imp["status"], "assessed")
        self.assertEqual(imp["rating"], 5)
        self.assertEqual(set(imp["evidence_ids"]), {"asset-low", "ev-exfil"})
        self.assertIn("superseded baseline asset criticality", imp["rationale"])

        # Critical asset (5) + priv-esc (4) retains critical asset impact 5 without conflict
        crit_asset = EvidenceItem(
            evidence_id="asset-crit",
            kind=EvidenceKind.OBSERVED,
            value="critical",
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.criticality",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="Critical asset.",
        )
        priv_esc = EvidenceItem(
            evidence_id="ev-pe",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.privilege_escalation_confirmed",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Confirmed privilege escalation.",
        )
        res2 = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F6B", evidence=(crit_asset, priv_esc)),
            (),
            timestamp=NOW,
        )
        self.assertEqual(res2.metadata["risk_assessment"]["dimensions"]["impact"]["rating"], 5)

        # Genuine contradiction within baseline asset criticality + exfiltration STILL conflicts
        res3 = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F6C", evidence=(low_asset, crit_asset, exfil)),
            (),
            timestamp=NOW,
        )
        self.assertEqual(res3.metadata["risk_assessment"]["dimensions"]["impact"]["status"], "conflicted")

    def test_audit_finding8_exploitation_exposure_category_guards_false_and_invalid_types(self):
        wrong_cat_exp = EvidenceItem(
            evidence_id="bad-exp-cat",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "network_flow",
                "field_path": "security_event_context.exploitation_confirmed",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Wrong category.",
        )
        wrong_cat_exposed = EvidenceItem(
            evidence_id="bad-exp-net",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="net-1",
            source_name="Scanner",
            provenance={
                "category": "security_event_context",
                "field_path": "asset.internet_facing",
                "source": {"status": "observed", "value": "net-1"},
            },
            relevance="Wrong category.",
        )
        non_bool_exp = EvidenceItem(
            evidence_id="non-bool",
            kind=EvidenceKind.OBSERVED,
            value="yes",
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.intrusion_confirmed",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="Non-boolean string.",
        )
        false_exfil = EvidenceItem(
            evidence_id="false-exfil",
            kind=EvidenceKind.OBSERVED,
            value=False,
            source_id="dlp-1",
            source_name="DLP",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.data_exfiltration_confirmed",
                "source": {"status": "observed", "value": "dlp-1"},
            },
            relevance="Explicit false does not elevate.",
        )
        non_str_role = EvidenceItem(
            evidence_id="int-role",
            kind=EvidenceKind.OBSERVED,
            value=42,
            source_id="cmdb-1",
            source_name="CMDB",
            provenance={
                "category": "asset_and_vulnerability_context",
                "field_path": "asset.role",
                "source": {"status": "observed", "value": "cmdb-1"},
            },
            relevance="Non-string role.",
        )
        res = self.agent.assess(
            InvestigationContext(
                investigation_id="ALERT-F8",
                evidence=(wrong_cat_exp, wrong_cat_exposed, non_bool_exp, false_exfil, non_str_role),
            ),
            (),
            timestamp=NOW,
        )
        ra = res.metadata["risk_assessment"]
        self.assertEqual(ra["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(ra["dimensions"]["impact"]["status"], "unassessed")
        self.assertTrue(any("unexpected category" in item for item in res.limitations))
        self.assertTrue(any("non-boolean value" in item for item in res.limitations))
        self.assertTrue(any("not a string" in item for item in res.limitations))

        # True vs False on same boolean signal records conflict and blocks elevation
        exp_true = EvidenceItem(
            evidence_id="exp-t",
            kind=EvidenceKind.OBSERVED,
            value=True,
            source_id="edr-1",
            source_name="EDR",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.exploitation_confirmed",
                "source": {"status": "observed", "value": "edr-1"},
            },
            relevance="True flag.",
        )
        exp_false = EvidenceItem(
            evidence_id="exp-f",
            kind=EvidenceKind.OBSERVED,
            value=False,
            source_id="edr-2",
            source_name="EDR2",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.exploitation_confirmed",
                "source": {"status": "observed", "value": "edr-2"},
            },
            relevance="False flag.",
        )
        res_bool_conf = self.agent.assess(
            InvestigationContext(investigation_id="ALERT-F8B", evidence=(exp_true, exp_false)),
            (),
            timestamp=NOW,
        )
        self.assertEqual(res_bool_conf.metadata["risk_assessment"]["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertTrue(any("Conflicting boolean observations" in c for c in res_bool_conf.conflicts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
