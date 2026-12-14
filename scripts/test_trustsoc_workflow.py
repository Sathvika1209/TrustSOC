"""Focused tests for the four-agent TrustSOC orchestration."""

import importlib
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from decision.contracts import (  # noqa: E402
    AgentReport,
    EvidenceKind,
    FindingStatus,
    ReportStatus,
)
from decision.provenance import build_sample_provenance  # noqa: E402
from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from agents.decision_intelligence import (  # noqa: E402
    DecisionIntelligenceAgent,
)


NOW = datetime(2026, 12, 8, 5, 0, tzinfo=timezone.utc)


def load_orchestrators():
    """Import the orchestration module without importing ML dependencies."""
    fake_agents = types.ModuleType("agents.threat_intel")
    fake_agents.ThreatIntelAgent = object
    original = sys.modules.get("agents.threat_intel")
    sys.modules["agents.threat_intel"] = fake_agents
    try:
        sys.modules.pop("run_trustsoc", None)
        module = importlib.import_module("run_trustsoc")
    finally:
        if original is None:
            sys.modules.pop("agents.threat_intel", None)
        else:
            sys.modules["agents.threat_intel"] = original
    return module.run_full_workflow, module.run_pipeline


run_full_workflow, run_pipeline = load_orchestrators()


def make_alert(alert_id="ALERT-PHASE6"):
    return {
        "alert_id": alert_id,
        "evidence_provenance": build_sample_provenance({
            "Destination Port": 443,
            "Total Fwd Packets": 10,
        }),
        "service": {"destination_port": 443},
        "flow": {"forward_packets": 10},
    }


def make_legacy_report(alert):
    return {
        "alert_id": alert["alert_id"],
        "agent": "Threat Intelligence Agent",
        "overall_assessment": "insufficient_information",
        "observed_telemetry": {
            "network_flow": {"destination_port": 443},
        },
        "evidence_provenance": alert["evidence_provenance"],
        "missing_context": [
            "endpoint_telemetry",
            "identity_telemetry",
            "asset_and_vulnerability_context",
            "security_event_context",
        ],
        "limitations": ["Retrieval is reference-only."],
        "mitre_candidates": [
            {
                "technique_id": "T1021",
                "technique_name": "Remote Services",
                "source": "MITRE ATT&CK",
                "retrieval_status": "candidate_retrieved",
                "retrieval_distance": 0.2,
            }
        ],
    }


class FakeThreatIntelAgent:
    def __init__(self, events=None, alert=None, legacy_report=None):
        self.events = events if events is not None else []
        self.alert = alert or make_alert()
        self.legacy_report = legacy_report
        self.analyzed_alert = None

    def load_alert(self, sample_number, data_path=None):
        self.events.append(("load_alert", sample_number, data_path))
        return self.alert

    def analyze_alert(self, alert, top_k=5):
        self.events.append(("analyze_alert", top_k))
        self.analyzed_alert = alert
        return self.legacy_report or make_legacy_report(alert)


class FakeContextAgent:
    def __init__(self, events):
        self.events = events
        self.context = None
        self.reports = None

    def analyze(self, context, reports=(), timestamp=None):
        self.events.append(("context_analysis",))
        self.context = context
        self.reports = reports
        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id="context_analysis",
            agent_version="test",
            timestamp=timestamp or NOW,
            status=ReportStatus.PARTIAL,
            evidence=reports[0].evidence,
            missing_information=("endpoint_telemetry",),
            limitations=("Context report test limitation.",),
        )


class FakeRiskAgent:
    def __init__(self, events):
        self.events = events
        self.context = None
        self.reports = None

    def assess(self, context, reports=(), *, timestamp=None):
        self.events.append(("risk_assessment",))
        self.context = context
        self.reports = reports
        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id="risk_assessment",
            agent_version="test",
            timestamp=timestamp or NOW,
            status=ReportStatus.INSUFFICIENT_INFORMATION,
            missing_information=("risk_dimensions",),
            metadata={
                "risk_assessment": {
                    "dimensions": {
                        name: {"status": "unassessed", "rating": None}
                        for name in ("severity", "likelihood", "impact")
                    },
                    "risk_index": None,
                    "priority": "unassessed",
                }
            },
        )


class FakeDecisionAgent:
    def __init__(self, events):
        self.events = events
        self.context = None
        self.reports = None

    def decide(self, context, reports=(), reliability_profiles=None, timestamp=None):
        self.events.append(("decision_intelligence",))
        self.context = context
        self.reports = reports
        return AgentReport(
            investigation_id=context.investigation_id,
            agent_id="decision_intelligence",
            agent_version="test",
            timestamp=timestamp or NOW,
            status=ReportStatus.INSUFFICIENT_INFORMATION,
        )


class FakeLegacyAgent(FakeThreatIntelAgent):
    pass


class TrustSOCWorkflowTests(unittest.TestCase):
    def make_fake_agents(self, *, alert=None, legacy_report=None):
        events = []
        threat = FakeThreatIntelAgent(
            events, alert=alert, legacy_report=legacy_report
        )
        context = FakeContextAgent(events)
        risk = FakeRiskAgent(events)
        decision = FakeDecisionAgent(events)
        return events, threat, context, risk, decision

    def run_with_fakes(self, sample_number=1, **kwargs):
        events, threat, context, risk, decision = self.make_fake_agents(**kwargs)
        result = run_full_workflow(
            sample_number,
            top_k=3,
            threat_agent=threat,
            context_agent=context,
            risk_agent=risk,
            decision_agent=decision,
            timestamp=NOW,
        )
        return result, events, threat, context, risk, decision

    def test_agents_execute_in_required_order(self):
        _, events, _, _, _, _ = self.run_with_fakes(sample_number=4)

        self.assertEqual(
            events,
            [
                ("load_alert", 4, None),
                ("analyze_alert", 3),
                ("context_analysis",),
                ("risk_assessment",),
                ("decision_intelligence",),
            ],
        )

    def test_reports_are_handed_to_the_next_agent_with_expected_ids(self):
        result, _, _, context_agent, risk_agent, decision_agent = (
            self.run_with_fakes()
        )
        reports = result["specialist_reports"]

        self.assertEqual(
            tuple(reports),
            ("threat_intelligence", "context_analysis", "risk_assessment"),
        )
        self.assertEqual(context_agent.reports, (reports["threat_intelligence"],))
        self.assertEqual(
            risk_agent.reports,
            (reports["threat_intelligence"], reports["context_analysis"]),
        )
        self.assertEqual(
            decision_agent.reports,
            (
                reports["threat_intelligence"],
                reports["context_analysis"],
                reports["risk_assessment"],
            ),
        )

    def test_all_reports_share_the_context_investigation_id(self):
        result, _, _, _, _, _ = self.run_with_fakes()
        investigation_id = result["context"].investigation_id

        self.assertEqual(result["alert"]["alert_id"], investigation_id)
        self.assertTrue(all(
            report.investigation_id == investigation_id
            for report in result["specialist_reports"].values()
        ))
        self.assertEqual(
            result["decision_report"].investigation_id,
            investigation_id,
        )

    def test_decision_agent_receives_exactly_three_specialist_reports(self):
        result, _, _, _, _, decision_agent = self.run_with_fakes()

        self.assertEqual(len(decision_agent.reports), 3)
        self.assertEqual(
            {report.agent_id for report in decision_agent.reports},
            {
                "threat_intelligence",
                "context_analysis",
                "risk_assessment",
            },
        )
        self.assertEqual(
            result["decision_report"].agent_id,
            "decision_intelligence",
        )

    def test_missing_risk_dimensions_remain_unassessed(self):
        threat = FakeThreatIntelAgent()
        result = run_full_workflow(
            1,
            threat_agent=threat,
            context_agent=ContextAnalysisAgent(),
            risk_agent=RiskAssessmentAgent(),
            decision_agent=DecisionIntelligenceAgent(),
            timestamp=NOW,
        )
        risk = result["specialist_reports"]["risk_assessment"]
        details = risk.metadata["risk_assessment"]

        self.assertEqual(details["priority"], "unassessed")
        self.assertIsNone(details["risk_index"])
        self.assertTrue(all(
            dimension["status"] == "unassessed"
            for dimension in details["dimensions"].values()
        ))

    def test_retrieved_candidates_are_not_supported_threat_claims(self):
        result = run_full_workflow(
            1,
            threat_agent=FakeThreatIntelAgent(),
            context_agent=ContextAnalysisAgent(),
            risk_agent=RiskAssessmentAgent(),
            decision_agent=DecisionIntelligenceAgent(),
            timestamp=NOW,
        )
        threat = result["specialist_reports"]["threat_intelligence"]
        decision = result["decision_report"]
        candidate = next(
            finding for finding in threat.findings
            if finding.status is FindingStatus.CANDIDATE
        )
        evidence_by_id = {item.evidence_id: item for item in threat.evidence}

        self.assertTrue(all(
            evidence_by_id[evidence_id].kind is EvidenceKind.RETRIEVED_REFERENCE
            for evidence_id in candidate.evidence_ids
        ))
        self.assertFalse(any(
            finding.status is FindingStatus.SUPPORTED
            and finding.attributes.get("decision_target") == "threat_activity"
            for finding in decision.findings
        ))

    def test_gaps_and_evidence_limitations_are_preserved(self):
        legacy = make_legacy_report(make_alert())
        legacy["limitations"].append("Test-specific retrieval limitation.")
        result = run_full_workflow(
            1,
            threat_agent=FakeThreatIntelAgent(legacy_report=legacy),
            context_agent=ContextAnalysisAgent(),
            risk_agent=RiskAssessmentAgent(),
            decision_agent=DecisionIntelligenceAgent(),
            timestamp=NOW,
        )

        self.assertIn(
            "endpoint_telemetry",
            result["context"].missing_information,
        )
        self.assertIn(
            "Test-specific retrieval limitation.",
            result["specialist_reports"]["threat_intelligence"].limitations,
        )
        self.assertIn(
            "Test-specific retrieval limitation.",
            result["specialist_reports"]["context_analysis"].limitations,
        )
        self.assertIn(
            "endpoint_telemetry",
            result["decision_report"].missing_information,
        )

    def test_legacy_run_pipeline_behavior_is_unchanged(self):
        alert = make_alert()
        threat = FakeLegacyAgent(alert=alert)

        pipeline_alert, raw_report, decision = run_pipeline(
            threat, 1, top_k=5
        )

        self.assertIs(pipeline_alert, alert)
        self.assertIsInstance(raw_report, dict)
        self.assertEqual(decision["decision_status"], "insufficient_information")
        self.assertEqual(decision["priority"], "unassessed")
        self.assertEqual(decision["confidence"], "not_computed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
