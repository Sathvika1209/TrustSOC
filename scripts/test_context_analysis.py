"""Focused tests for the standalone Context Analysis Agent."""

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    AgentReport,
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
)


NOW = datetime(2026, 12, 7, 9, 30, tzinfo=timezone.utc)


def item(
    evidence_id,
    *,
    kind=EvidenceKind.OBSERVED,
    category="network_flow",
    field_path="flow.forward_packets",
    value=7,
    source_id=None,
    provenance_source_status=None,
):
    source_id = source_id or f"source:{evidence_id}"
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=kind,
        value=value,
        source_id=source_id,
        source_name="TrustSOC test source",
        provenance={
            "category": category,
            "field_path": field_path,
            "source": {
                "id": source_id,
                "status": provenance_source_status or kind.value,
                "value": source_id,
            },
        },
        relevance="Supplied context for the investigation.",
    )


def upstream_report(
    evidence_items,
    *,
    agent_id="threat_intelligence",
    investigation_id="ALERT-1",
    missing_information=("endpoint_telemetry",),
    conflicts=("upstream conflict",),
    limitations=("upstream limitation",),
):
    return AgentReport(
        investigation_id=investigation_id,
        agent_id=agent_id,
        agent_version="1.0.0",
        timestamp=NOW,
        status=ReportStatus.PARTIAL,
        evidence=tuple(evidence_items),
        missing_information=missing_information,
        conflicts=conflicts,
        limitations=limitations,
    )


class ContextAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.agent = ContextAnalysisAgent()

    def test_available_context_is_grouped_and_source_links_are_preserved(self):
        evidence_items = (
            item("net-1"),
            item(
                "endpoint-1",
                category="endpoint_telemetry",
                field_path="process.name",
                value="worker.exe",
            ),
            item(
                "identity-1",
                category="identity_telemetry",
                field_path="user.account_name",
                value="analyst-supplied-account",
            ),
            item(
                "asset-1",
                category="asset_and_vulnerability_context",
                field_path="asset.hostname",
                value="host-01",
            ),
            item(
                "software-1",
                category="asset_and_vulnerability_context",
                field_path="software.name",
                value="product-a",
            ),
            item(
                "vulnerability-1",
                category="asset_and_vulnerability_context",
                field_path="cve_id",
                value="CVE-2026-1234",
            ),
            item(
                "event-1",
                category="security_event_context",
                field_path="event_type",
                value="alert",
            ),
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=evidence_items,
        )

        report = self.agent.analyze(context, timestamp=NOW)

        by_id = {finding.finding_id: finding for finding in report.findings}
        self.assertEqual(report.agent_id, "context_analysis")
        self.assertEqual(
            by_id["context-network_flow"].status,
            FindingStatus.SUPPORTED,
        )
        self.assertEqual(
            by_id["context-network_flow"].evidence_ids,
            ("net-1",),
        )
        self.assertEqual(
            by_id["context-endpoint"].evidence_ids,
            ("endpoint-1",),
        )
        self.assertEqual(by_id["context-identity"].evidence_ids, ("identity-1",))
        self.assertEqual(by_id["context-asset"].evidence_ids, ("asset-1",))
        self.assertEqual(by_id["context-software"].evidence_ids, ("software-1",))
        self.assertEqual(
            by_id["context-vulnerability"].evidence_ids,
            ("vulnerability-1",),
        )
        self.assertEqual(
            by_id["context-security_event_context"].evidence_ids,
            ("event-1",),
        )
        network = next(
            evidence for evidence in report.evidence
            if evidence.evidence_id == "net-1"
        )
        self.assertEqual(network.source_id, "source:net-1")
        self.assertEqual(
            network.provenance["field_path"],
            "flow.forward_packets",
        )

    def test_analyst_supplied_context_remains_distinct_from_observed(self):
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(
                item(
                    "asset-observed",
                    category="asset_and_vulnerability_context",
                    field_path="asset.hostname",
                    value="host-01",
                ),
                item(
                    "asset-analyst",
                    kind=EvidenceKind.ANALYST_SUPPLIED,
                    category="asset_and_vulnerability_context",
                    field_path="asset.owner",
                    value="team-blue",
                ),
            ),
        )

        report = self.agent.analyze(context, timestamp=NOW)

        finding = next(
            finding for finding in report.findings
            if finding.finding_id == "context-asset"
        )
        self.assertEqual(
            finding.evidence_ids,
            ("asset-observed", "asset-analyst"),
        )
        self.assertEqual(
            finding.attributes["evidence_kinds"],
            ["observed", "analyst_supplied"],
        )
        self.assertEqual(
            next(
                value for value in report.evidence
                if value.evidence_id == "asset-analyst"
            ).kind,
            EvidenceKind.ANALYST_SUPPLIED,
        )

    def test_rejects_report_for_a_different_investigation(self):
        context = InvestigationContext(investigation_id="ALERT-1")
        report = upstream_report(
            (item("upstream"),),
            investigation_id="ALERT-OTHER",
        )

        with self.assertRaisesRegex(ValueError, "investigation_id"):
            self.agent.analyze(context, (report,), timestamp=NOW)

    def test_provenance_mismatch_is_not_observed_context(self):
        mismatched = item(
            "mismatched-observation",
            provenance_source_status="inferred",
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(mismatched,),
        )

        report = self.agent.analyze(context, timestamp=NOW)
        network_finding = next(
            finding for finding in report.findings
            if finding.finding_id == "context-network_flow-gap"
        )
        category = report.metadata["context_categories"]["network_flow"]

        self.assertEqual(
            network_finding.status,
            FindingStatus.INSUFFICIENT_INFORMATION,
        )
        self.assertNotIn(mismatched.evidence_id, network_finding.evidence_ids)
        self.assertIn(mismatched, report.evidence)
        self.assertEqual(
            next(
                item for item in report.evidence
                if item.evidence_id == mismatched.evidence_id
            ).kind,
            EvidenceKind.OBSERVED,
        )
        self.assertIn(mismatched.evidence_id, category["ineligible_evidence_ids"])
        self.assertTrue(any(
            mismatched.evidence_id in limitation
            and "evidence_kind_provenance_mismatch" in limitation
            for limitation in report.limitations
        ))

    def test_inferred_context_is_unverified_and_not_supported(self):
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(
                item(
                    "inferred-user",
                    kind=EvidenceKind.INFERRED,
                    category="identity_telemetry",
                    field_path="user.account_name",
                    value="svc-example",
                ),
            ),
        )

        report = self.agent.analyze(context, timestamp=NOW)

        finding = next(
            finding for finding in report.findings
            if finding.finding_id == "context-identity-inferred"
        )
        self.assertEqual(
            finding.status,
            FindingStatus.INSUFFICIENT_INFORMATION,
        )
        self.assertEqual(finding.evidence_ids, ("inferred-user",))
        self.assertIn("unverified", finding.statement)
        self.assertNotIn(
            FindingStatus.SUPPORTED,
            [
                value.status for value in report.findings
                if value.finding_id.startswith("context-identity")
            ],
        )
        self.assertIn("identity_telemetry", report.missing_information)

    def test_unavailable_and_not_supplied_context_create_explicit_gaps(self):
        context = InvestigationContext(
            investigation_id="ALERT-1",
            provenance={
                "endpoint_telemetry": {
                    "availability": "unavailable",
                    "source": {"status": "not_supplied", "value": None},
                },
                "identity_telemetry": {
                    "availability": "not_supplied",
                    "source": {"status": "not_supplied", "value": None},
                },
            },
        )

        report = self.agent.analyze(context, timestamp=NOW)

        self.assertIn("endpoint_telemetry", report.missing_information)
        self.assertIn("identity_telemetry", report.missing_information)
        for finding_id in ("context-endpoint-gap", "context-identity-gap"):
            finding = next(
                finding for finding in report.findings
                if finding.finding_id == finding_id
            )
            self.assertEqual(
                finding.status,
                FindingStatus.INSUFFICIENT_INFORMATION,
            )
            self.assertIn("not evidence", finding.statement)

    def test_retrieved_mitre_reference_is_retained_but_not_a_context_fact(self):
        reference = EvidenceItem(
            evidence_id="mitre:T1021",
            kind=EvidenceKind.RETRIEVED_REFERENCE,
            value={
                "technique_id": "T1021",
                "technique_name": "Remote Services",
            },
            source_id="T1021",
            source_name="MITRE ATT&CK",
            provenance={
                "retrieval_status": "candidate_retrieved",
                "reference_type": "MITRE ATT&CK candidate",
            },
            relevance="Retrieved reference only.",
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(reference,),
        )

        report = self.agent.analyze(context, timestamp=NOW)

        self.assertIn(reference, report.evidence)
        self.assertFalse(any(
            finding.status is FindingStatus.SUPPORTED
            and reference.evidence_id in finding.evidence_ids
            for finding in report.findings
        ))
        self.assertFalse(any(
            reference.evidence_id in details["evidence_ids"]
            for details in report.metadata["context_categories"].values()
        ))
        self.assertTrue(any("not used as environmental" in value
                            for value in report.limitations))

    def test_missing_evidence_does_not_invent_environment_facts(self):
        context = InvestigationContext(
            investigation_id="ALERT-1",
            missing_information=("asset_and_vulnerability_context",),
        )

        report = self.agent.analyze(context, timestamp=NOW)

        self.assertFalse(any(
            finding.status is FindingStatus.SUPPORTED
            for finding in report.findings
        ))
        self.assertEqual(report.evidence, ())
        self.assertEqual(
            report.metadata["context_categories"]["asset"]["state"],
            "no_evidence",
        )
        self.assertTrue(all(
            finding.status is FindingStatus.INSUFFICIENT_INFORMATION
            for finding in report.findings
        ))

    def test_upstream_context_and_distinct_id_collisions_are_preserved(self):
        context_item = item(
            "shared",
            category="network_flow",
            field_path="flow.forward_packets",
            value=7,
            source_id="source:context",
        )
        report_item = item(
            "shared",
            category="network_flow",
            field_path="flow.forward_packets",
            value=9,
            source_id="source:upstream",
        )
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(context_item,),
            missing_information=("asset_and_vulnerability_context",),
            conflicts=("context conflict",),
            limitations=("context limitation",),
        )
        identical_upstream = upstream_report((context_item,))
        conflicting_upstream = upstream_report(
            (report_item,),
            agent_id="risk_assessment",
        )

        result = self.agent.analyze(
            context,
            (identical_upstream, conflicting_upstream),
            NOW,
        )

        self.assertEqual(len(result.evidence), 2)
        remapped = next(
            value for value in result.evidence
            if value.evidence_id != "shared"
        )
        remapping = remapped.provenance[
            "context_analysis_id_remappings"
        ][0]
        self.assertEqual(remapping["original_evidence_id"], "shared")
        self.assertEqual(
            remapping["remapped_evidence_id"],
            remapped.evidence_id,
        )
        self.assertEqual(
            {value.source_id for value in result.evidence},
            {"source:context", "source:upstream"},
        )
        self.assertIn("endpoint_telemetry", result.missing_information)
        self.assertIn("context conflict", result.conflicts)
        self.assertIn("upstream conflict", result.conflicts)
        self.assertIn("context limitation", result.limitations)
        self.assertIn("upstream limitation", result.limitations)
        network_finding = next(
            finding for finding in result.findings
            if finding.finding_id == "context-network_flow"
        )
        self.assertEqual(
            set(network_finding.evidence_ids),
            {value.evidence_id for value in result.evidence},
        )

    def test_fixed_inputs_are_deterministic_and_report_is_valid(self):
        context = InvestigationContext(
            investigation_id="ALERT-1",
            evidence=(
                item("net-1"),
                item(
                    "asset-1",
                    category="asset_and_vulnerability_context",
                    field_path="asset.hostname",
                    value="host-01",
                ),
            ),
        )
        upstream = upstream_report((
            item(
                "identity-1",
                category="identity_telemetry",
                field_path="user.account_name",
                value="user-1",
            ),
        ))

        first = self.agent.analyze(context, (upstream,), NOW)
        second = self.agent.analyze(context, (upstream,), NOW)

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.agent_id, "context_analysis")
        self.assertEqual(first.investigation_id, context.investigation_id)
        self.assertEqual(AgentReport.from_dict(first.to_dict()), first)
        with self.assertRaises(ValueError):
            self.agent.analyze(
                context,
                (
                    upstream_report(
                        (),
                        investigation_id="ALERT-OTHER",
                    ),
                ),
                NOW,
            )

    def test_fix1_all_valid_categories_have_no_unclassified_context_gap(self):
        evidence_items = (
            item("net-1"),
            item("endpoint-1", category="endpoint_telemetry", field_path="process.name", value="worker.exe"),
            item("identity-1", category="identity_telemetry", field_path="user.account_name", value="alice"),
            item("asset-1", category="asset_and_vulnerability_context", field_path="asset.hostname", value="host-01"),
            item("software-1", category="asset_and_vulnerability_context", field_path="software.name", value="product-a"),
            item("vulnerability-1", category="asset_and_vulnerability_context", field_path="cve_id", value="CVE-2026-1234"),
            item("event-1", category="security_event_context", field_path="event_type", value="alert"),
        )
        context = InvestigationContext(investigation_id="ALERT-FULL", evidence=evidence_items)
        report = self.agent.analyze(context, timestamp=NOW)

        self.assertEqual(report.status, ReportStatus.COMPLETED)
        self.assertEqual(report.missing_information, ())
        self.assertNotIn("unclassified_context", report.metadata["context_categories"])
        self.assertFalse(any(f.finding_id == "context-unclassified_context-gap" for f in report.findings))

    def test_fix1_actual_and_mixed_unclassified_evidence_are_reported(self):
        unclassified_only = InvestigationContext(
            investigation_id="ALERT-UNC",
            evidence=(item("unc-1", category="asset_and_vulnerability_context", field_path="custom.tag", value="x"),),
        )
        unc_report = self.agent.analyze(unclassified_only, timestamp=NOW)
        self.assertIn("unclassified_context", unc_report.metadata["context_categories"])
        self.assertEqual(unc_report.metadata["context_categories"]["unclassified_context"]["state"], "available")
        self.assertTrue(any("kept unclassified" in msg for msg in unc_report.limitations))

        mixed = InvestigationContext(
            investigation_id="ALERT-MIXED",
            evidence=(
                item("net-1"),
                item("unc-1", category="asset_and_vulnerability_context", field_path="custom.tag", value="x"),
            ),
        )
        mixed_report = self.agent.analyze(mixed, timestamp=NOW)
        self.assertEqual(mixed_report.metadata["context_categories"]["network_flow"]["state"], "available")
        self.assertEqual(mixed_report.metadata["context_categories"]["unclassified_context"]["state"], "available")
        self.assertNotIn("unclassified context", mixed_report.missing_information)

    def test_fix1_provenance_ineligible_unclassified_and_empty_context(self):
        ineligible_ctx = InvestigationContext(
            investigation_id="ALERT-INELIG",
            evidence=(
                item(
                    "unc-bad",
                    category="asset_and_vulnerability_context",
                    field_path="custom.tag",
                    value="x",
                    provenance_source_status="inferred",
                ),
            ),
        )
        inelig_report = self.agent.analyze(ineligible_ctx, timestamp=NOW)
        self.assertEqual(
            inelig_report.metadata["context_categories"]["unclassified_context"]["state"],
            "evidence_excluded",
        )
        self.assertIn("unclassified context", inelig_report.missing_information)

        empty_report = self.agent.analyze(InvestigationContext(investigation_id="ALERT-EMPTY"), timestamp=NOW)
        self.assertEqual(empty_report.status, ReportStatus.INSUFFICIENT_INFORMATION)
        self.assertNotIn("unclassified_context", empty_report.metadata["context_categories"])
        self.assertNotIn("unclassified context", empty_report.missing_information)


if __name__ == "__main__":
    unittest.main(verbosity=2)
