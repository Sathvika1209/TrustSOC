"""Dependency-independent tests for cross-source Threat Intel normalization."""

import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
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
    adapt_legacy_threat_intel_report,
    investigation_context_from_alert,
)
from decision.provenance import build_sample_provenance  # noqa: E402
from ingestion.adapters import normalize_event  # noqa: E402


def _load_demo_module():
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
        spec = importlib.util.spec_from_file_location(
            "demo_threat_intel_normalization_test",
            ROOT / "scripts" / "demo_threat_intel.py",
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for name in stubs:
            sys.modules.pop(name, None)


demo = _load_demo_module()


class ThreatIntelNormalizationTests(unittest.TestCase):
    def test_all_five_formats_produce_context_aware_queries_without_verdicts(self):
        cases = (
            (
                "generic_siem_json",
                {
                    "event_id": "siem-norm-1",
                    "timestamp": "2026-01-02T03:04:05Z",
                    "severity": "High",
                    "source_system": "siem-core",
                    "detection_name": "Suspicious outbound connection",
                    "description": "Repeated outbound connection attempt",
                    "src_ip": "192.0.2.10",
                    "dst_port": 8443,
                    "protocol": "TCP",
                    "user": {"name": "alice"},
                    "host": {"name": "srv-01"},
                    "Label": "SECRET_SIEM_LABEL",
                },
                {"network_flow", "identity_telemetry", "asset_and_vulnerability_context", "security_event_context"},
                ("Suspicious outbound connection", "8443", "alice", "srv-01"),
                "SECRET_SIEM_LABEL",
            ),
            (
                "syslog",
                "<34>1 2026-01-02T03:04:05Z fw-01 sshd 441 ID12 - Failed password for invalid user bob",
                {"asset_and_vulnerability_context", "security_event_context"},
                ("Failed password for invalid user bob", "fw-01", "ID12"),
                None,
            ),
            (
                "generic_edr_json",
                {
                    "event_id": "edr-norm-1",
                    "timestamp": "2026-01-02T03:04:05Z",
                    "severity": "Medium",
                    "hostname": "laptop-19",
                    "device_id": "dev-19",
                    "process_name": "powershell.exe",
                    "command_line": "powershell.exe -EncodedCommand AAA",
                    "username": "jdoe",
                    "detection_name": "Encoded PowerShell invocation",
                    "Label": "SECRET_EDR_LABEL",
                },
                {"endpoint_telemetry", "identity_telemetry", "asset_and_vulnerability_context", "security_event_context"},
                ("powershell.exe", "-EncodedCommand AAA", "dev-19", "jdoe", "Encoded PowerShell invocation"),
                "SECRET_EDR_LABEL",
            ),
            (
                "network_flow_csv",
                "Destination Port,Flow Duration,Total Fwd Packets,Protocol,Label\n443,1200,15,TCP,SECRET_CSV_LABEL\n",
                {"network_flow", "security_event_context"},
                ("443", "1200", "15", "TCP"),
                "SECRET_CSV_LABEL",
            ),
            (
                "cicids2017",
                {
                    "record_id": "cicids-norm-1",
                    "Destination Port": 22,
                    "Flow Duration": 5000,
                    "Total Fwd Packets": 12,
                    "SYN Flag Count": 1,
                    "Init_Win_bytes_forward": 8192,
                    "Label": "SSH-Patator",
                },
                {"network_flow", "security_event_context"},
                ("22", "5000", "12", "8192"),
                "SSH-Patator",
            ),
        )

        for source_type, payload, expected_categories, expected_terms, forbidden_label in cases:
            with self.subTest(source_type=source_type):
                canonical = normalize_event(payload, source_type=source_type)
                alert = canonical.to_workflow_alert()
                inventory = demo.inspect_alert_evidence(alert)
                present_categories = {
                    category for category, details in inventory.items() if details["present"]
                }
                self.assertEqual(present_categories, expected_categories)

                query = demo.build_retrieval_query(alert)
                for term in expected_terms:
                    self.assertIn(term, query)
                if forbidden_label:
                    self.assertNotIn(forbidden_label, query)
                    self.assertNotIn(forbidden_label, json.dumps(alert))

                legacy_report = demo.validate_mitre_evidence(alert, [])
                self.assertEqual(legacy_report["overall_assessment"], "insufficient_information")
                context = investigation_context_from_alert(
                    alert, legacy_report["missing_context"]
                )
                typed_report = adapt_legacy_threat_intel_report(legacy_report, context)
                self.assertFalse(any(
                    finding.status is FindingStatus.SUPPORTED
                    and finding.attributes.get("decision_target") == "threat_activity"
                    for finding in typed_report.findings
                ))
                context_report = ContextAnalysisAgent().analyze(context, (typed_report,))
                self.assertNotEqual(context_report.status, ReportStatus.COMPLETED)

    def test_empty_telemetry_remains_explicitly_uncertain(self):
        alert = {
            "alert_id": "EMPTY-1",
            "source_type": "generic_siem_json",
            "source_system": "siem",
            "service": {},
            "flow": {},
            "security_event_context": {},
        }
        inventory = demo.inspect_alert_evidence(alert)
        self.assertTrue(all(not details["present"] for details in inventory.values()))

        query = demo.build_retrieval_query(alert)
        self.assertIn("No usable telemetry or event context supplied.", query)
        report = demo.validate_mitre_evidence(alert, [])
        self.assertEqual(report["overall_assessment"], "insufficient_information")
        self.assertEqual(set(report["missing_context"]), set(inventory))

    def test_nested_all_none_and_nan_csv_telemetry_are_not_marked_present_while_zero_false_kept(self):
        nan_csv = normalize_event(
            "record_id,Flow Bytes/s\nr-nan,NaN\n",
            source_type="network_flow_csv",
        ).to_workflow_alert()
        nan_inventory = demo.inspect_alert_evidence(nan_csv)
        self.assertEqual(nan_inventory["network_flow"]["present"], [])
        self.assertEqual(nan_inventory["endpoint_telemetry"]["present"], [])
        nan_query = demo.build_retrieval_query(nan_csv)
        self.assertNotIn("bytes_per_second", nan_query)

        nan_cicids = normalize_event(
            {"record_id": "cicids-nan", "Flow Duration": "NaN", "Flow Bytes/s": "NaN"},
            source_type="cicids2017",
        ).to_workflow_alert()
        cicids_inventory = demo.inspect_alert_evidence(nan_cicids)
        self.assertEqual(cicids_inventory["network_flow"]["present"], [])

        nested_empty = {
            "alert_id": "NESTED-NONE-1",
            "flow": {"duration": None, "nested": [None, "  ", {}]},
            "traffic": {"bytes_per_second": None},
            "endpoint": {"host": {"name": None}},
            "user": {"Label": "ATTACK"},
        }
        nested_inventory = demo.inspect_alert_evidence(nested_empty)
        self.assertTrue(all(not details["present"] for details in nested_inventory.values()))
        self.assertIn(
            "No usable telemetry or event context supplied.",
            demo.build_retrieval_query(nested_empty),
        )

        zero_false = {
            "alert_id": "ZERO-FALSE-1",
            "service": {"destination_port": 0},
            "tcp_flags": {"syn": 0},
            "endpoint_events": {"blocked": False},
        }
        zf_inventory = demo.inspect_alert_evidence(zero_false)
        self.assertEqual(zf_inventory["network_flow"]["present"], ["service", "tcp_flags"])
        self.assertEqual(zf_inventory["endpoint_telemetry"]["present"], ["endpoint_events"])
        zf_query = demo.build_retrieval_query(zero_false)
        self.assertIn("Destination port: 0", zf_query)
        self.assertIn("TCP flags: {'syn': 0}", zf_query)
        self.assertIn("Endpoint events: {'blocked': False}", zf_query)

    def test_fix3_provenance_eligibility_is_unified_across_threat_intel_and_context_analysis(self):
        alert = {
            "alert_id": "PROV-SYNC-1",
            "source_type": "generic_siem_json",
            "source_system": "siem",
            "service": {"destination_port": 443},
            "process": {"name": "powershell.exe"},
            "user": {"name": "alice"},
            "evidence_provenance": {
                **build_sample_provenance({"Destination Port": 443}),
                "endpoint_telemetry": {
                    "category": "endpoint_telemetry",
                    "availability": "inferred",
                    "source": {"status": "inferred", "value": "heuristic-model"},
                },
                "identity_telemetry": {
                    "category": "identity_telemetry",
                    "availability": "observed",
                    "source": {"status": "inferred", "value": "mismatched-source"},
                },
            },
        }
        inventory = demo.inspect_alert_evidence(alert)
        self.assertEqual(inventory["network_flow"]["present"], ["service"])
        self.assertEqual(inventory["endpoint_telemetry"]["present"], [])
        self.assertEqual(inventory["identity_telemetry"]["present"], [])

        query = demo.build_retrieval_query(alert)
        self.assertIn("Destination port: 443", query)
        self.assertNotIn("powershell.exe", query)
        self.assertNotIn("alice", query)

        legacy_report = demo.validate_mitre_evidence(
            alert,
            [{"technique_id": "T1059.001", "name": "PowerShell", "distance": 0.1}],
        )
        context = investigation_context_from_alert(alert, legacy_report["missing_context"])
        threat_report = adapt_legacy_threat_intel_report(legacy_report, context)
        context_report = ContextAnalysisAgent().analyze(context, (threat_report,))
        cats = context_report.metadata["context_categories"]

        self.assertEqual(cats["network_flow"]["state"], "available")
        self.assertEqual(cats["endpoint"]["state"], "inferred_only")
        self.assertEqual(cats["identity"]["state"], "no_evidence")
        self.assertFalse(any(
            finding.status is FindingStatus.SUPPORTED
            and finding.attributes.get("decision_target") == "threat_activity"
            for finding in threat_report.findings
        ))

        mismatched_item = EvidenceItem(
            evidence_id="bad-identity",
            kind=EvidenceKind.OBSERVED,
            value="alice",
            source_id="src-bad",
            source_name="Bad source",
            provenance={
                "category": "identity_telemetry",
                "field_path": "user.name",
                "source": {"status": "inferred", "value": "src-bad"},
            },
            relevance="Mismatched provenance item.",
        )
        ctx_with_bad = InvestigationContext(
            investigation_id="PROV-SYNC-2",
            alert_id="PROV-SYNC-2",
            evidence=(mismatched_item,),
        )
        inv_bad = demo.inspect_alert_evidence(alert, context=ctx_with_bad)
        ctx_bad_report = ContextAnalysisAgent().analyze(ctx_with_bad)
        self.assertEqual(inv_bad["identity_telemetry"]["present"], [])
        self.assertEqual(
            ctx_bad_report.metadata["context_categories"]["identity"]["state"],
            "evidence_excluded",
        )

    def test_fix4_bounded_threat_claims_refutation_and_consensus_activation(self):
        detection_evidence = demo.load_detection_evidence()
        t1016_hit = [{"technique_id": "T1016", "name": "System Network Configuration Discovery", "distance": 0.2}]

        # 1 & 2. Flow/port/severity-only and retrieval-only alerts produce zero eligible claims.
        flow_alert = normalize_event({
            "record_id": "fix4-flow-only",
            "Destination Port": 22,
            "Flow Duration": 500,
            "Total Fwd Packets": 8,
        }, source_type="cicids2017").to_workflow_alert()
        flow_legacy = demo.validate_mitre_evidence(flow_alert, t1016_hit, detection_evidence)
        self.assertEqual(flow_legacy["threat_claims"], [])
        self.assertEqual(flow_legacy["mitre_candidates"][0]["applicability"], "insufficient_information")

        severity_only_alert = normalize_event({
            "event_id": "fix4-sev-only",
            "timestamp": "2026-12-15T05:00:00Z",
            "severity": "High",
            "software": "PowerShell",
            "dst_port": 443,
        }, source_type="generic_siem_json").to_workflow_alert()
        sev_legacy = demo.validate_mitre_evidence(severity_only_alert, t1016_hit, detection_evidence)
        self.assertEqual(sev_legacy["threat_claims"], [])

        # Incomplete analytic telemetry (T1059.001 needs Module Load) does not claim match.
        t1059_hit = [{"technique_id": "T1059.001", "name": "PowerShell", "distance": 0.2}]
        edr_partial = normalize_event({
            "event_id": "fix4-partial-analytic",
            "timestamp": "2026-12-15T05:00:00Z",
            "severity": "High",
            "detection_name": "Encoded PowerShell",
            "rule_id": "R-1",
            "process_name": "powershell.exe",
            "command_line": "powershell -enc AAAA",
            "hostname": "ws-1",
            "username": "alice",
        }, source_type="generic_edr_json").to_workflow_alert()
        partial_legacy = demo.validate_mitre_evidence(edr_partial, t1059_hit, detection_evidence)
        self.assertEqual(partial_legacy["threat_claims"], [])

        # 3 & 7. Satisfied analytic requirements + detection signal emits supported claim and activates consensus.
        valid_alert = normalize_event({
            "event_id": "fix4-valid",
            "timestamp": "2026-12-15T05:00:00Z",
            "severity": "High",
            "detection_name": "Discovery command observed",
            "rule_id": "R-2",
            "process_name": "ipconfig.exe",
            "command_line": "ipconfig /all",
            "hostname": "ws-1",
            "username": "alice",
        }, source_type="generic_edr_json").to_workflow_alert()
        valid_legacy = demo.validate_mitre_evidence(valid_alert, t1016_hit, detection_evidence)
        self.assertEqual(len(valid_legacy["threat_claims"]), 1)
        self.assertEqual(valid_legacy["threat_claims"][0]["status"], "supported")
        self.assertEqual(valid_legacy["threat_claims"][0]["claim_id"], "threat_activity:detection")
        self.assertTrue(valid_legacy["mitre_candidates"][0]["detection_guidance"]["telemetry_requirements_satisfied"])

        ctx = investigation_context_from_alert(valid_alert, valid_legacy["missing_context"])
        threat_rep = adapt_legacy_threat_intel_report(valid_legacy, ctx)
        ctx_rep = ContextAnalysisAgent().analyze(ctx, (threat_rep,))
        dec_rep = DecisionIntelligenceAgent().decide(ctx, (threat_rep, ctx_rep))
        consensus = dec_rep.metadata["decision"]["trust_weighted_consensus"]
        self.assertEqual(len(consensus["claims"]), 1)
        self.assertEqual(
            consensus["agent_contributions"]["threat_intelligence"]["eligible_claim_count"],
            1,
        )
        self.assertEqual(
            consensus["agent_contributions"]["context_analysis"]["eligible_claim_count"],
            1,
        )
        self.assertEqual(dec_rep.metadata["decision"]["confidence_assessment"]["level"], "insufficient_evidence")
        self.assertEqual(dec_rep.metadata["decision"]["confidence_assessment"]["independent_source_count"], 1)

        # 4 & 8. Contradictory evidence emits REFUTED on same claim; reliability shifts balance without erasing conflict.
        contradict_ev = EvidenceItem(
            evidence_id="analyst-refute-1",
            kind=EvidenceKind.ANALYST_SUPPLIED,
            value=True,
            source_id="analyst-console",
            source_name="SOC Analyst",
            provenance={
                "category": "security_event_context",
                "field_path": "security_event_context.allowlisted",
                "source": {"status": "analyst_supplied", "value": "analyst-console"},
            },
            relevance="Verified maintenance activity.",
        )
        ctx_conflict = InvestigationContext(
            investigation_id=ctx.investigation_id,
            alert_id=ctx.alert_id,
            evidence=(*ctx.evidence, contradict_ev),
            provenance=ctx.provenance,
        )
        ctx_refute_rep = ContextAnalysisAgent().analyze(ctx_conflict, (threat_rep,))
        profiles = {
            "threat_intelligence": AgentReliabilityProfile(
                agent_id="threat_intelligence",
                tier=ReliabilityTier.LIMITED,
                basis="Seeded test profile",
                sample_count=5,
                profile_version="v1",
                reliability_index=25,
            ),
            "context_analysis": AgentReliabilityProfile(
                agent_id="context_analysis",
                tier=ReliabilityTier.ESTABLISHED,
                basis="Seeded test profile",
                sample_count=10,
                profile_version="v1",
                reliability_index=75,
            ),
        }
        conflict_dec = DecisionIntelligenceAgent().decide(
            ctx_conflict, (threat_rep, ctx_refute_rep), reliability_profiles=profiles,
        ).metadata["decision"]
        self.assertEqual(conflict_dec["decision_status"], "evidence_conflicted")
        self.assertEqual(conflict_dec["trust_weighted_consensus"]["claims"][0]["consensus_status"], "unresolved_conflict")
        self.assertEqual(conflict_dec["trust_weighted_consensus"]["claims"][0]["weighted_preference"], "refute")
        self.assertTrue(conflict_dec["human_review"]["required"])

        # 5. Unsupported claim citing inferred/reference IDs is rejected cleanly by adapt_legacy_threat_intel_report.
        tampered = {
            **flow_legacy,
            "threat_claims": [{
                "finding_id": "bad-claim",
                "claim_id": "threat_activity:detection",
                "status": "supported",
                "statement": "Bad claim",
                "evidence_ids": ["retrieved-reference:0:T1016"],
            }],
        }
        tampered_ctx = investigation_context_from_alert(flow_alert)
        tampered_rep = adapt_legacy_threat_intel_report(tampered, tampered_ctx)
        self.assertFalse(any(
            f.attributes.get("decision_target") == "threat_activity"
            for f in tampered_rep.findings
        ))
        self.assertTrue(any("ineligible" in lim for lim in tampered_rep.limitations))


if __name__ == "__main__":
    unittest.main(verbosity=2)
