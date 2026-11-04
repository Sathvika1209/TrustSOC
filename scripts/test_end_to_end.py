"""Dependency-independent end-to-end tests using deterministic agent doubles."""

import importlib
import json
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from decision.decision_layer import make_decision, render_decision_text
from decision.provenance import build_sample_provenance


def _fake_report(alert, candidates=None, destination_port=443, agent="Fake Agent"):
    candidates = candidates or []
    return {
        "alert_id": alert["alert_id"],
        "agent": agent,
        "overall_assessment": "insufficient_information",
        "observed_telemetry": {
            "network_flow": {
                "destination_port": destination_port,
            }
        },
        "evidence_provenance": alert["evidence_provenance"],
        "missing_context": [
            "endpoint_telemetry",
            "identity_telemetry",
            "asset_and_vulnerability_context",
            "security_event_context",
        ],
        "mitre_candidates": candidates,
    }


class FakeAgent:
    def __init__(self, reports=None):
        self.reports = reports or {}

    def load_alert(self, sample_number, data_path=None):
        return {
            "alert_id": f"ALERT_FAKE_{sample_number:04d}",
            "evidence_provenance": build_sample_provenance({
                "Source IP": "192.0.2.10",
                "Destination IP": "198.51.100.20",
                "Label": "BENIGN",
            }),
            "service": {"destination_port": 443},
            "flow": {"forward_packets": 10},
        }

    def analyze_alert(self, alert, top_k=5):
        return self.reports.get(
            top_k,
            _fake_report(alert),
        )


def load_run_pipeline():
    """Load the real orchestration function without importing ML dependencies."""
    fake_agents = types.ModuleType("agents.threat_intel")
    fake_agents.ThreatIntelAgent = FakeAgent
    original = sys.modules.get("agents.threat_intel")
    sys.modules["agents.threat_intel"] = fake_agents
    try:
        sys.modules.pop("run_trustsoc", None)
        return importlib.import_module("run_trustsoc").run_pipeline
    finally:
        if original is None:
            sys.modules.pop("agents.threat_intel", None)
        else:
            sys.modules["agents.threat_intel"] = original


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.run_pipeline = staticmethod(load_run_pipeline())

    def run_fake_pipeline(self, reports=None, top_k=5):
        return self.run_pipeline(FakeAgent(reports), 1, top_k=top_k)

    def test_network_flow_only_alert_is_cautious_and_has_gaps(self):
        alert, report, decision = self.run_fake_pipeline()

        self.assertEqual(report["overall_assessment"], "insufficient_information")
        self.assertEqual(decision["decision_status"], "insufficient_information")
        self.assertEqual(decision["priority"], "unassessed")
        self.assertEqual(decision["confidence"], "not_computed")
        self.assertEqual(
            {gap["category"] for gap in decision["evidence_gaps"]},
            {
                "endpoint_telemetry",
                "identity_telemetry",
                "asset_and_vulnerability_context",
                "security_event_context",
            },
        )
        self.assertEqual(alert["alert_id"], decision["alert_id"])

    def test_candidates_remain_hypotheses(self):
        candidate = {
            "technique_id": "T1021",
            "technique_name": "Remote Services",
            "retrieval_status": "candidate_retrieved",
            "applicability": "insufficient_information",
            "investigation_hint": "Collect supporting evidence.",
            "detection_guidance": {
                "metadata_available": False,
                "strategy_names": [],
                "analytics": [],
            },
            "retrieval_distance": 0.1,
        }
        _, _, decision = self.run_fake_pipeline({5: _fake_report(
            {"alert_id": "ALERT_FAKE_0001",
             "evidence_provenance": build_sample_provenance({})},
            [candidate],
        )})

        self.assertEqual(decision["retrieved_candidates"][0]["technique_id"], "T1021")
        self.assertEqual(
            decision["retrieved_candidates"][0]["applicability"],
            "insufficient_information",
        )
        self.assertNotIn("retrieval_distance", json.dumps(decision))
        self.assertIn("NOT confirmed", render_decision_text(decision))

    def test_provenance_reaches_final_decision_and_missing_fields_stay_missing(self):
        _, report, decision = self.run_fake_pipeline()
        provenance = decision["evidence_provenance"]["network_flow"]

        self.assertEqual(
            provenance["source_host"]["value"],
            "192.0.2.10",
        )
        self.assertEqual(
            provenance["destination_host"]["value"],
            "198.51.100.20",
        )
        self.assertEqual(provenance["time_window"]["status"], "not_supplied")
        self.assertEqual(
            report["evidence_provenance"]["endpoint_telemetry"]["availability"],
            "unavailable",
        )

    def test_conflicting_reports_are_preserved(self):
        alert = {
            "alert_id": "ALERT_FAKE_0001",
            "evidence_provenance": build_sample_provenance({}),
        }
        reports = {
            2: _fake_report(alert, destination_port=443, agent="Flow Agent"),
            3: _fake_report(alert, destination_port=8443, agent="Context Agent"),
        }
        _, _, decision = self.run_fake_pipeline(reports, top_k=2)
        second_report = reports[3]
        decision = make_decision([reports[2], second_report])

        conflict = decision["evidence_conflicts"][0]
        self.assertEqual(conflict["field"], "network_flow.destination_port")
        self.assertEqual(
            [item["value"] for item in conflict["observations"]],
            [443, 8443],
        )
        self.assertEqual(decision["decision_status"], "insufficient_information")

    def test_label_isolated_from_alert_and_decision(self):
        alert = self.run_fake_pipeline()[0]
        decision = self.run_fake_pipeline()[2]

        serialized = json.dumps({"alert": alert, "decision": decision}).lower()
        self.assertNotIn('"label"', serialized)
        self.assertNotIn("BENIGN", json.dumps({"alert": alert, "decision": decision}))


if __name__ == "__main__":
    unittest.main()
