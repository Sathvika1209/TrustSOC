"""Real four-agent end-to-end integration tests using run_full_workflow()."""

import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for path in (str(ROOT), str(SCRIPTS_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)


def _import_four_agent_modules():
    stubs = {}
    for name in ("numpy", "pandas", "faiss", "sentence_transformers"):
        if name in sys.modules:
            continue
        try:
            __import__(name)
        except ImportError:
            if name == "numpy":
                module = types.SimpleNamespace(bool_=bool, asarray=lambda v, dtype=None: v)
            elif name == "pandas":
                module = types.SimpleNamespace(isna=lambda _v: False)
            elif name == "sentence_transformers":
                module = types.SimpleNamespace(SentenceTransformer=object)
            else:
                module = types.ModuleType(name)
            stubs[name] = module
            sys.modules[name] = module
    try:
        import demo_threat_intel as demo_mod  # noqa: E402
        from agents import threat_intel as threat_intel_mod  # noqa: E402
        from scripts.run_trustsoc import run_full_workflow as workflow_fn  # noqa: E402
        return demo_mod, threat_intel_mod, workflow_fn
    finally:
        for name in stubs:
            sys.modules.pop(name, None)


demo, threat_intel_mod, run_full_workflow = _import_four_agent_modules()
from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from agents.decision_intelligence import (  # noqa: E402
    AgentReliabilityProfile,
    DecisionIntelligenceAgent,
    ReliabilityTier,
)
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from agents.threat_intel import ThreatIntelAgent  # noqa: E402
from decision.contracts import FindingStatus, ReportStatus  # noqa: E402
from feedback.service import FeedbackService  # noqa: E402
from feedback.store import FeedbackStore  # noqa: E402


NOW = datetime(2026, 12, 15, 7, 0, tzinfo=timezone.utc)


def _make_threat_agent():
    """Instantiate real ThreatIntelAgent without requiring FAISS/SentenceTransformer locally."""
    agent = ThreatIntelAgent.__new__(ThreatIntelAgent)
    agent.documents = demo.load_mitre_documents()
    agent.model = None
    agent.index = None
    agent.detection_evidence = demo.load_detection_evidence()
    return agent


def _lexical_mitre_retrieve(query, documents, model, index, top_k=5):
    """Deterministic local retrieval adapter over real MITRE ATT&CK documents."""
    query_lower = (query or "").lower()
    if any(tok in query_lower for tok in ("ipconfig", "discovery", "network configuration", "ifconfig")):
        preferred = ("T1016", "T1059.001")
    elif "powershell" in query_lower:
        preferred = ("T1059.001", "T1016")
    else:
        preferred = ("T1021", "T1016")
    by_tid = {doc.get("technique_id"): doc for doc in documents if doc.get("technique_id")}
    hits = []
    for idx, tid in enumerate(preferred[:top_k]):
        doc = by_tid.get(tid)
        if doc is not None:
            hits.append({
                "source": "MITRE ATT&CK",
                "technique_id": doc["technique_id"],
                "name": doc.get("name", ""),
                "distance": 0.25 + (idx * 0.15),
            })
    return hits


def _base_full_context_payload(event_id, *, evidence_provenance=None):
    payload = {
        "source_type": "generic_siem_json",
        "event_id": event_id,
        "timestamp": "2026-12-15T06:30:00Z",
        "source_system": "corp-edr-siem",
        "severity": "high",
        "detection_name": "System Network Configuration Discovery",
        "rule_id": "RULE-DISCOVERY-1016",
        "src_ip": "10.10.1.15",
        "dst_ip": "10.10.1.50",
        "src_port": 51234,
        "dst_port": 445,
        "protocol": "tcp",
        "host": {"hostname": "wkstn-09"},
        "endpoint": {"device_id": "dev-09", "os": "Windows 11"},
        "endpoint_telemetry": {
            "process": {"name": "ipconfig.exe", "pid": 4112},
            "command_line": "ipconfig /all",
        },
        "user": {"username": "alice", "domain": "CORP"},
        "cve_id": "CVE-2026-1234",
        "affected_product": "OpenSSL",
        "software_version": "3.0.12",
    }
    if evidence_provenance is not None:
        payload["evidence_provenance"] = evidence_provenance
    return payload


class RealFourAgentIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.threat_agent = _make_threat_agent()
        self.context_agent = ContextAnalysisAgent()
        self.risk_agent = RiskAssessmentAgent()
        self.decision_agent = DecisionIntelligenceAgent()

    def _run_workflow(self, alert_payload, *, reliability_profiles=None, db_path=None):
        with patch.object(
            threat_intel_mod.demo,
            "retrieve_mitre_evidence",
            side_effect=_lexical_mitre_retrieve,
        ):
            if reliability_profiles is None:
                return run_full_workflow(
                    alert=alert_payload,
                    top_k=2,
                    feedback_database_path=db_path,
                    threat_agent=self.threat_agent,
                    context_agent=self.context_agent,
                    risk_agent=self.risk_agent,
                    decision_agent=self.decision_agent,
                    timestamp=NOW,
                )
            with patch.object(
                FeedbackService,
                "get_reliability_profiles",
                return_value=reliability_profiles,
            ):
                return run_full_workflow(
                    alert=alert_payload,
                    top_k=2,
                    feedback_database_path=db_path,
                    threat_agent=self.threat_agent,
                    context_agent=self.context_agent,
                    risk_agent=self.risk_agent,
                    decision_agent=self.decision_agent,
                    timestamp=NOW,
                )

    def test_scenario_a_insufficient_evidence_remains_conservative(self):
        sparse_alert = {
            "source_type": "generic_siem_json",
            "event_id": "e2e-sparse-1",
            "timestamp": "2026-12-15T06:30:00Z",
            "dst_port": 443,
            "protocol": "tcp",
        }
        result = self._run_workflow(sparse_alert)
        threat_report = result["specialist_reports"]["threat_intelligence"]
        context_report = result["specialist_reports"]["context_analysis"]
        risk_report = result["specialist_reports"]["risk_assessment"]
        decision = result["decision_report"].metadata["decision"]

        self.assertEqual(threat_report.status, ReportStatus.INSUFFICIENT_INFORMATION)
        self.assertFalse(any(
            finding.attributes.get("decision_target") == "threat_activity"
            for finding in threat_report.findings
        ))
        self.assertEqual(risk_report.status, ReportStatus.INSUFFICIENT_INFORMATION)
        self.assertEqual(decision["trust_weighted_consensus"]["claims"], [])
        for contrib in decision["trust_weighted_consensus"]["agent_contributions"].values():
            self.assertEqual(contrib["eligible_claim_count"], 0)
        self.assertEqual(decision["investigation_priority"]["priority"], "unassessed")
        self.assertIsNone(decision["investigation_priority"]["risk_index"])
        for dim in ("severity", "likelihood", "impact"):
            self.assertEqual(
                decision["investigation_priority"]["dimensions"][dim]["status"],
                "unassessed",
            )
        self.assertEqual(decision["confidence_assessment"]["level"], "insufficient_evidence")
        self.assertEqual(decision["decision_status"], "insufficient_information")
        self.assertEqual(decision["recommended_action"]["action"], "collect_missing_context")
        self.assertTrue(decision["human_review"]["required"])
        self.assertIn("endpoint_telemetry", context_report.missing_information)
        self.assertEqual(
            decision["evidence_sufficiency"]["overall"]["status"],
            "insufficient",
        )
        self.assertTrue(any(
            c["category"] == "missing_critical_context"
            and c["materiality"] == "material"
            for c in decision["independent_challenges"]
        ))

    def test_scenario_b_evidence_rich_single_source_activates_consensus_without_inflation(self):
        alert = _base_full_context_payload("e2e-single-rich-1")
        result = self._run_workflow(alert)
        threat_report = result["specialist_reports"]["threat_intelligence"]
        context_report = result["specialist_reports"]["context_analysis"]
        risk_report = result["specialist_reports"]["risk_assessment"]
        decision = result["decision_report"].metadata["decision"]

        # Context categories classified without false unclassified_context gap; scalars preserved
        self.assertFalse(any(
            "unclassified_context" in gap for gap in context_report.missing_information
        ))
        self.assertEqual(context_report.missing_information, ())
        categories = context_report.metadata["context_categories"]
        self.assertEqual(categories["vulnerability"]["state"], "available")
        self.assertEqual(categories["software"]["state"], "available")
        vuln_values = [
            item.value for item in context_report.evidence
            if item.provenance.get("field_path") == "cve_id"
        ]
        self.assertEqual(vuln_values, ["CVE-2026-1234"])

        # Supported threat claim emitted and consensus activated
        ti_claims = [
            f for f in threat_report.findings
            if f.attributes.get("decision_target") == "threat_activity"
        ]
        self.assertEqual(len(ti_claims), 1)
        self.assertEqual(ti_claims[0].status, FindingStatus.SUPPORTED)

        # Partial risk dimensions (severity=4/high) retained cleanly without inventing priority
        self.assertEqual(risk_report.status, ReportStatus.PARTIAL)
        inv_priority = decision["investigation_priority"]
        self.assertEqual(inv_priority["priority"], "unassessed")
        self.assertIsNone(inv_priority["risk_index"])
        self.assertEqual(inv_priority["dimensions"]["severity"]["status"], "assessed")
        self.assertEqual(inv_priority["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(inv_priority["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(inv_priority["dimensions"]["impact"]["status"], "unassessed")

        # Consensus activates with both eligible specialists, yet single source caps confidence to low
        consensus = decision["trust_weighted_consensus"]
        self.assertEqual(len(consensus["claims"]), 1)
        self.assertEqual(consensus["claims"][0]["consensus_status"], "support_only")
        self.assertEqual(
            consensus["agent_contributions"]["threat_intelligence"]["eligible_claim_count"],
            1,
        )
        self.assertEqual(
            consensus["agent_contributions"]["context_analysis"]["eligible_claim_count"],
            1,
        )
        self.assertEqual(decision["confidence_assessment"]["independent_source_count"], 1)
        self.assertEqual(decision["confidence_assessment"]["level"], "low")
        self.assertEqual(
            decision["evidence_sufficiency"]["claims"][0]["status"],
            "sufficient",
        )
        self.assertEqual(
            decision["evidence_sufficiency"]["overall"]["status"],
            "insufficient",
        )
        self.assertTrue(any(
            c["category"] == "shared_source_dependence"
            and c["materiality"] == "material"
            for c in decision["independent_challenges"]
        ))

    def test_scenario_c_independent_corroboration_uses_real_source_provenance(self):
        # Source 1 (edr-sensor-1): security detection + endpoint telemetry
        # Source 2 (idp-cmdb-2): identity + asset/vulnerability context + network telemetry
        alert = _base_full_context_payload(
            "e2e-two-sources-1",
            evidence_provenance={
                "security_event_context": {
                    "category": "security_event_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "edr-sensor-1"},
                },
                "endpoint_telemetry": {
                    "category": "endpoint_telemetry",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "edr-sensor-1"},
                },
                "identity_telemetry": {
                    "category": "identity_telemetry",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "idp-sensor-2"},
                },
                "asset_and_vulnerability_context": {
                    "category": "asset_and_vulnerability_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "cmdb-sensor-2"},
                },
                "network_flow": {
                    "category": "network_flow",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "zeek-sensor-2"},
                },
            },
        )
        profiles = {
            "threat_intelligence": AgentReliabilityProfile(
                agent_id="threat_intelligence",
                tier=ReliabilityTier.ESTABLISHED,
                basis="Evaluation history",
                sample_count=15,
                profile_version="v1",
                reliability_index=80,
            ),
            "context_analysis": AgentReliabilityProfile(
                agent_id="context_analysis",
                tier=ReliabilityTier.MODERATE,
                basis="Evaluation history",
                sample_count=8,
                profile_version="v1",
                reliability_index=60,
            ),
        }
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "feedback.sqlite3"
            store = FeedbackStore(db_path)
            store.close()
            result = self._run_workflow(
                alert, reliability_profiles=profiles, db_path=db_path,
            )

        decision = result["decision_report"].metadata["decision"]
        consensus = decision["trust_weighted_consensus"]
        self.assertEqual(len(consensus["claims"]), 1)
        self.assertEqual(consensus["claims"][0]["consensus_status"], "support_only")
        self.assertEqual(
            consensus["agent_contributions"]["threat_intelligence"]["weight"],
            1.6,
        )
        self.assertEqual(
            consensus["agent_contributions"]["context_analysis"]["weight"],
            1.2,
        )
        confidence = decision["confidence_assessment"]
        self.assertGreaterEqual(confidence["independent_source_count"], 2)
        self.assertEqual(confidence["level"], "high")
        self.assertEqual(
            sorted(confidence["supporting_agents"]),
            ["context_analysis", "threat_intelligence"],
        )
        self.assertEqual(confidence["unresolved_material_challenge_count"], 0)
        self.assertEqual(
            decision["evidence_sufficiency"]["claims"][0]["status"],
            "sufficient",
        )
        self.assertEqual(
            decision["evidence_sufficiency"]["risk_dimensions"]["impact"]["status"],
            "insufficient",
        )
        self.assertEqual(
            decision["evidence_sufficiency"]["overall"]["status"],
            "insufficient",
        )
        self.assertIn(
            "unassessed_risk_dimension:impact",
            decision["evidence_sufficiency"]["overall"]["missing_requirements"],
        )
        self.assertTrue(all(
            c["materiality"] == "advisory"
            for c in decision["independent_challenges"]
        ))

    def test_scenario_d_conflicting_evidence_preserves_disagreement_and_human_review(self):
        # edr-sensor-1 supports detection + T1016; cmdb-change-control (disjoint source) asserts allowlisted maintenance.
        alert = _base_full_context_payload(
            "e2e-conflict-1",
            evidence_provenance={
                "security_event_context": {
                    "category": "security_event_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "edr-sensor-1"},
                },
                "endpoint_telemetry": {
                    "category": "endpoint_telemetry",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "edr-sensor-1"},
                },
                "identity_telemetry": {
                    "category": "identity_telemetry",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "cmdb-change-control"},
                },
                "asset_and_vulnerability_context": {
                    "category": "asset_and_vulnerability_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "cmdb-change-control"},
                },
                "network_flow": {
                    "category": "network_flow",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "zeek-sensor-2"},
                },
            },
        )
        alert["user"] = {"username": "alice", "authorized_activity": True}
        profiles = {
            "threat_intelligence": AgentReliabilityProfile(
                agent_id="threat_intelligence",
                tier=ReliabilityTier.LIMITED,
                basis="Seeded conflict test",
                sample_count=5,
                profile_version="v1",
                reliability_index=25,
            ),
            "context_analysis": AgentReliabilityProfile(
                agent_id="context_analysis",
                tier=ReliabilityTier.ESTABLISHED,
                basis="Seeded conflict test",
                sample_count=12,
                profile_version="v1",
                reliability_index=75,
            ),
        }
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "feedback_conflict.sqlite3"
            store = FeedbackStore(db_path)
            store.close()
            result = self._run_workflow(
                alert, reliability_profiles=profiles, db_path=db_path,
            )

        threat_report = result["specialist_reports"]["threat_intelligence"]
        context_report = result["specialist_reports"]["context_analysis"]
        decision = result["decision_report"].metadata["decision"]

        self.assertTrue(any(
            f.attributes.get("decision_target") == "threat_activity"
            and f.status is FindingStatus.SUPPORTED
            for f in threat_report.findings
        ))
        self.assertTrue(any(
            f.attributes.get("decision_target") == "threat_activity"
            and f.status is FindingStatus.REFUTED
            for f in context_report.findings
        ))
        claim = decision["trust_weighted_consensus"]["claims"][0]
        self.assertEqual(claim["consensus_status"], "unresolved_conflict")
        self.assertEqual(claim["weighted_preference"], "refute")
        self.assertGreater(claim["refute_weight"], claim["support_weight"])
        self.assertEqual(decision["decision_status"], "evidence_conflicted")
        self.assertEqual(decision["confidence_assessment"]["level"], "insufficient_evidence")
        self.assertTrue(decision["human_review"]["required"])
        self.assertEqual(decision["recommended_action"]["action"], "review_conflicting_evidence")
        self.assertEqual(
            decision["evidence_sufficiency"]["claims"][0]["status"],
            "conflicting",
        )
        self.assertEqual(
            decision["evidence_sufficiency"]["overall"]["status"],
            "conflicting",
        )
        self.assertTrue(any(
            c["category"] == "contradictory_evidence"
            and c["materiality"] == "material"
            for c in decision["independent_challenges"]
        ))

    def test_scenario_e_complete_evidence_backed_risk_assessment_and_rationale_traceability(self):
        alert = _base_full_context_payload(
            "e2e-complete-risk-1",
            evidence_provenance={
                "security_event_context": {
                    "category": "security_event_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "edr-sensor-1"},
                },
                "endpoint_telemetry": {
                    "category": "endpoint_telemetry",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "edr-sensor-1"},
                },
                "identity_telemetry": {
                    "category": "identity_telemetry",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "idp-sensor-2"},
                },
                "asset_and_vulnerability_context": {
                    "category": "asset_and_vulnerability_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "cmdb-sensor-2"},
                },
                "network_flow": {
                    "category": "network_flow",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "zeek-sensor-2"},
                },
            },
        )
        alert["host"] = {"hostname": "db-01", "criticality": "critical"}
        profiles = {
            "threat_intelligence": AgentReliabilityProfile(
                agent_id="threat_intelligence",
                tier=ReliabilityTier.ESTABLISHED,
                basis="Evaluation history",
                sample_count=15,
                profile_version="v1",
                reliability_index=80,
            ),
            "context_analysis": AgentReliabilityProfile(
                agent_id="context_analysis",
                tier=ReliabilityTier.MODERATE,
                basis="Evaluation history",
                sample_count=8,
                profile_version="v1",
                reliability_index=60,
            ),
        }
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "feedback_complete_risk.sqlite3"
            store = FeedbackStore(db_path)
            store.close()
            result = self._run_workflow(
                alert, reliability_profiles=profiles, db_path=db_path,
            )

        risk_report = result["specialist_reports"]["risk_assessment"]
        ra = risk_report.metadata["risk_assessment"]
        self.assertEqual(risk_report.status, ReportStatus.COMPLETED)
        self.assertEqual(ra["dimensions"]["severity"]["rating"], 4)
        self.assertEqual(ra["dimensions"]["likelihood"]["rating"], 4)
        self.assertEqual(ra["dimensions"]["impact"]["rating"], 5)
        self.assertEqual(ra["risk_index"], 80)
        self.assertEqual(ra["priority"], "critical")
        self.assertEqual(ra["assessed_dimensions"], ["severity", "likelihood", "impact"])
        self.assertEqual(ra["missing_dimensions"], [])
        self.assertIn("multi_source_corroborated_threat_claim", ra["dimensions"]["likelihood"]["rules"])
        self.assertIn("explicit_impact_or_asset_criticality", ra["dimensions"]["impact"]["rules"])
        self.assertTrue(ra["dimensions"]["likelihood"]["rationale"])
        self.assertTrue(ra["dimensions"]["impact"]["rationale"])

        decision = result["decision_report"].metadata["decision"]
        self.assertEqual(decision["investigation_priority"]["priority"], "critical")
        self.assertEqual(decision["investigation_priority"]["risk_index"], 80)
        self.assertEqual(decision["confidence_assessment"]["level"], "high")
        self.assertTrue(decision["investigation_priority"]["dimensions"]["likelihood"]["rationale"])
        self.assertTrue(decision["investigation_priority"]["dimensions"]["impact"]["rationale"])
        for dim in ("severity", "likelihood", "impact"):
            self.assertEqual(
                decision["evidence_sufficiency"]["risk_dimensions"][dim]["status"],
                "sufficient",
            )
        self.assertEqual(
            decision["evidence_sufficiency"]["overall"]["status"],
            "sufficient",
        )
        self.assertEqual(
            decision["confidence_assessment"]["unresolved_material_challenge_count"],
            0,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
