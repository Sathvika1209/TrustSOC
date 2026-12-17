"""Tests for the shared, dependency-free TrustSOC agent contracts."""

import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from decision.contracts import (  # noqa: E402
    AgentFinding,
    AgentReport,
    ChallengeCategory,
    ChallengeMateriality,
    ChallengeRecord,
    EvidenceItem,
    EvidenceKind,
    EvidenceSufficiencyStatus,
    FindingStatus,
    InvestigationContext,
    ReportStatus,
    SufficiencyAssessment,
    TRUSTSOC_AGENT_IDS,
    adapt_legacy_threat_intel_report,
    build_challenge_id,
    investigation_context_from_alert,
)
from decision.decision_layer import make_decision  # noqa: E402
from decision.provenance import build_sample_provenance  # noqa: E402


NOW = datetime(2026, 12, 7, 8, 0, tzinfo=timezone.utc)


def observed_evidence(evidence_id="flow-port", value=443):
    return EvidenceItem(
        evidence_id=evidence_id,
        kind=EvidenceKind.OBSERVED,
        value=value,
        source_id="alert:ALERT-1",
        source_name="TrustSOC alert payload",
        provenance={
            "category": "network_flow",
            "field_path": "service.destination_port",
            "alert_id": "ALERT-1",
        },
        relevance="Directly supplied network-flow telemetry.",
    )


def reference_evidence():
    return EvidenceItem(
        evidence_id="mitre:T1021",
        kind=EvidenceKind.RETRIEVED_REFERENCE,
        value={
            "technique_id": "T1021",
            "technique_name": "Remote Services",
            "retrieval_status": "candidate_retrieved",
            "applicability": "insufficient_information",
            "detection_guidance": {
                "metadata_available": False,
                "strategy_names": [],
                "analytics": [],
            },
        },
        source_id="T1021",
        source_name="MITRE ATT&CK",
        provenance={
            "retrieval_status": "candidate_retrieved",
            "reference_type": "MITRE ATT&CK candidate",
        },
        relevance="Semantically retrieved as an investigation reference.",
    )


def valid_report(**overrides):
    evidence = (observed_evidence(), reference_evidence())
    values = {
        "investigation_id": "ALERT-1",
        "agent_id": "threat_intelligence",
        "agent_version": "1.0.0",
        "timestamp": NOW,
        "status": ReportStatus.INSUFFICIENT_INFORMATION,
        "findings": (
            AgentFinding(
                finding_id="flow-observation",
                statement="The alert supplied destination port 443.",
                status=FindingStatus.SUPPORTED,
                evidence_ids=("flow-port",),
            ),
            AgentFinding(
                finding_id="mitre-candidate",
                statement="T1021 is a retrieved reference, not a confirmed event.",
                status=FindingStatus.CANDIDATE,
                evidence_ids=("mitre:T1021",),
            ),
        ),
        "evidence": evidence,
        "missing_information": ("endpoint telemetry",),
        "conflicts": (),
        "limitations": ("No endpoint data was supplied.",),
    }
    values.update(overrides)
    return AgentReport(**values)


class AgentContractTests(unittest.TestCase):
    def test_valid_report_supports_all_required_fields(self):
        report = valid_report()

        self.assertEqual(report.investigation_id, "ALERT-1")
        self.assertEqual(report.agent_id, "threat_intelligence")
        self.assertEqual(report.agent_version, "1.0.0")
        self.assertEqual(report.status, ReportStatus.INSUFFICIENT_INFORMATION)
        self.assertEqual(len(report.findings), 2)
        self.assertEqual(len(report.evidence), 2)
        self.assertEqual(report.missing_information, ("endpoint telemetry",))
        self.assertEqual(report.conflicts, ())
        self.assertEqual(len(report.limitations), 1)

    def test_invalid_report_fields_are_rejected(self):
        for field, value in (
            ("investigation_id", ""),
            ("agent_id", ""),
            ("agent_version", " "),
            ("status", "malicious"),
            ("timestamp", datetime(2026, 12, 7)),
        ):
            with self.subTest(field=field):
                with self.assertRaises((TypeError, ValueError)):
                    valid_report(**{field: value})

    def test_evidence_requires_provenance_source_and_relevance(self):
        base = {
            "evidence_id": "e-1",
            "kind": EvidenceKind.OBSERVED,
            "value": "value",
            "source_id": "source-1",
            "source_name": "source",
            "provenance": {"field": "network_flow.port"},
            "relevance": "Relevant to the alert.",
        }
        for field, value in (
            ("source_id", ""),
            ("source_name", ""),
            ("provenance", {}),
            ("provenance", None),
            ("relevance", ""),
        ):
            with self.subTest(field=field, value=value):
                with self.assertRaises((TypeError, ValueError)):
                    EvidenceItem(**{**base, field: value})

    def test_evidence_kinds_are_explicit_and_validated(self):
        self.assertEqual({kind.value for kind in EvidenceKind}, {
            "observed",
            "retrieved_reference",
            "inferred",
            "analyst_supplied",
        })
        for kind in EvidenceKind:
            with self.subTest(kind=kind):
                item = EvidenceItem(
                    evidence_id=f"evidence-{kind.value}",
                    kind=kind,
                    value={"description": "present"},
                    source_id="source",
                    source_name="test source",
                    provenance={"record_id": "record-1"},
                    relevance="Relevant to the investigation.",
                )
                self.assertEqual(item.kind, kind)
        with self.assertRaisesRegex(ValueError, "kind"):
            EvidenceItem(
                evidence_id="bad",
                kind="missing",
                value="x",
                source_id="source",
                source_name="source",
                provenance={"location": "test"},
                relevance="test",
            )

    def test_contract_identifies_all_four_agent_roles(self):
        self.assertEqual(
            TRUSTSOC_AGENT_IDS,
            {
                "threat_intelligence",
                "risk_assessment",
                "context_analysis",
                "decision_intelligence",
            },
        )

    def test_mitre_technique_cannot_be_typed_as_an_observation(self):
        with self.assertRaisesRegex(ValueError, "must be references"):
            EvidenceItem(
                evidence_id="mitre-as-observation",
                kind=EvidenceKind.OBSERVED,
                value={"technique_id": "T1021"},
                source_id="T1021",
                source_name="MITRE ATT&CK",
                provenance={"retrieval": "semantic similarity"},
                relevance="A retrieved reference.",
            )

    def test_missing_values_cannot_be_represented_as_evidence(self):
        with self.assertRaisesRegex(ValueError, "must not be missing"):
            EvidenceItem(
                evidence_id="missing",
                kind=EvidenceKind.OBSERVED,
                value=None,
                source_id="source",
                source_name="source",
                provenance={"field": "network_flow.port"},
                relevance="No observation was supplied.",
            )

    def test_findings_must_reference_report_evidence(self):
        finding = AgentFinding(
            finding_id="orphan",
            statement="Unsupported claim.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=("unknown-evidence",),
        )
        with self.assertRaisesRegex(ValueError, "unknown evidence"):
            AgentReport(
                investigation_id="ALERT-1",
                agent_id="risk_assessment",
                agent_version="1",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
                findings=(finding,),
            )

    def test_retrieved_references_alone_cannot_support_a_finding(self):
        reference = reference_evidence()
        finding = AgentFinding(
            finding_id="unsupported-confirmation",
            statement="T1021 was confirmed.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=(reference.evidence_id,),
        )
        with self.assertRaisesRegex(ValueError, "references alone"):
            AgentReport(
                investigation_id="ALERT-1",
                agent_id="threat_intelligence",
                agent_version="1",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
                findings=(finding,),
                evidence=(reference,),
            )

    def test_supported_finding_requires_observed_or_analyst_supplied_evidence(self):
        inferred = EvidenceItem(
            evidence_id="inferred-context",
            kind=EvidenceKind.INFERRED,
            value={"account": "service"},
            source_id="inference:context",
            source_name="Context inference",
            provenance={"method": "test"},
            relevance="Derived context only.",
        )
        finding = AgentFinding(
            finding_id="unsupported",
            statement="A supported assertion.",
            status=FindingStatus.SUPPORTED,
            evidence_ids=(inferred.evidence_id,),
        )
        with self.assertRaisesRegex(ValueError, "require observed"):
            AgentReport(
                investigation_id="ALERT-1",
                agent_id="context_analysis",
                agent_version="1",
                timestamp=NOW,
                status=ReportStatus.COMPLETED,
                findings=(finding,),
                evidence=(inferred,),
            )

    def test_observed_alert_fields_require_explicit_observed_provenance(self):
        alert = {
            "alert_id": "ALERT-1",
            "service": {"destination_port": 443},
            "evidence_provenance": {
                "network_flow": {
                    "availability": "observed",
                    "source": {
                        "status": "observed",
                        "value": "offline/sample network-flow input",
                    },
                }
            },
        }

        context = investigation_context_from_alert(alert)

        self.assertEqual(len(context.evidence), 1)
        self.assertEqual(context.evidence[0].kind, EvidenceKind.OBSERVED)
        self.assertEqual(context.evidence[0].value, 443)
        self.assertEqual(
            context.evidence[0].source_id,
            "offline/sample network-flow input",
        )
        self.assertEqual(
            context.evidence[0].provenance["category_provenance"],
            alert["evidence_provenance"]["network_flow"],
        )

    def test_current_cicids_sample_provenance_remains_observed(self):
        alert = {
            "alert_id": "ALERT-CICIDS",
            "service": {"destination_port": 443},
            "flow": {"forward_packets": 4},
            "evidence_provenance": build_sample_provenance({
                "Source IP": "192.0.2.10",
                "Destination IP": "198.51.100.20",
            }),
        }

        context = investigation_context_from_alert(alert)

        self.assertTrue(context.evidence)
        self.assertTrue(all(
            item.kind is EvidenceKind.OBSERVED
            for item in context.evidence
        ))
        self.assertEqual(
            context.evidence[0].source_id,
            "offline/sample network-flow input",
        )

    def test_unavailable_endpoint_telemetry_is_not_observed(self):
        alert = {
            "alert_id": "ALERT-1",
            "process": {"name": "example.exe"},
            "evidence_provenance": {
                "endpoint_telemetry": {
                    "availability": "unavailable",
                    "source": {
                        "status": "not_supplied",
                        "value": None,
                    },
                }
            },
        }

        context = investigation_context_from_alert(alert)

        self.assertEqual(context.evidence, ())
        self.assertIn("endpoint_telemetry", context.missing_information)
        self.assertTrue(context.limitations)

    def test_inferred_telemetry_is_never_observed(self):
        alert = {
            "alert_id": "ALERT-1",
            "user": {"account_name": "svc-example"},
            "evidence_provenance": {
                "identity_telemetry": {
                    "availability": "inferred",
                    "source": {
                        "status": "inferred",
                        "value": "correlation rule 12",
                    },
                }
            },
        }

        context = investigation_context_from_alert(alert)

        self.assertEqual(len(context.evidence), 1)
        self.assertEqual(context.evidence[0].kind, EvidenceKind.INFERRED)
        self.assertTrue(context.limitations)

    def test_unknown_or_unknown_source_provenance_is_excluded(self):
        alerts = (
            {
                "alert_id": "ALERT-1",
                "service": {"destination_port": 443},
            },
            {
                "alert_id": "ALERT-2",
                "service": {"destination_port": 443},
                "evidence_provenance": {
                    "network_flow": {
                        "availability": "observed",
                        "source": {
                            "status": "unknown",
                            "value": "unverified source",
                        },
                    }
                },
            },
        )
        for alert in alerts:
            with self.subTest(alert=alert["alert_id"]):
                context = investigation_context_from_alert(alert)
                self.assertEqual(context.evidence, ())
                self.assertIn("network_flow", context.missing_information)
                self.assertTrue(context.limitations)

    def test_missing_information_does_not_create_negative_findings(self):
        report = AgentReport(
            investigation_id="ALERT-1",
            agent_id="context_analysis",
            agent_version="1",
            timestamp=NOW,
            status=ReportStatus.PARTIAL,
            missing_information=("identity telemetry",),
        )

        self.assertEqual(report.findings, ())
        self.assertEqual(report.missing_information, ("identity telemetry",))

    def test_report_and_context_round_trip_json(self):
        report = valid_report(metadata={"run_id": "run-17"})
        decoded = AgentReport.from_json(report.to_json())
        self.assertEqual(decoded, report)
        self.assertEqual(decoded.metadata["run_id"], "run-17")
        self.assertTrue(decoded.timestamp.tzinfo)

        context = InvestigationContext(
            investigation_id="ALERT-1",
            alert_id="ALERT-1",
            evidence=(observed_evidence(),),
            missing_information=("endpoint telemetry",),
            provenance={
                "network_flow": {
                    "availability": "observed",
                    "source": {"status": "observed", "value": "sample input"},
                }
            },
        )
        restored = InvestigationContext.from_dict(
            json.loads(json.dumps(context.to_dict()))
        )
        self.assertEqual(restored, context)

    def test_report_serialization_rejects_bad_json_and_missing_fields(self):
        with self.assertRaisesRegex(ValueError, "JSON is invalid"):
            AgentReport.from_json("{")
        with self.assertRaisesRegex(ValueError, "missing fields"):
            AgentReport.from_dict({"investigation_id": "ALERT-1"})

    def test_legacy_threat_report_adapts_without_promoting_candidates(self):
        alert = {
            "alert_id": "ALERT-1",
            "service": {"destination_port": 443},
            "flow": {"forward_packets": 4},
            "Label": "BENIGN",
            "evidence_provenance": {
                "network_flow": {
                    "availability": "observed",
                    "source": {
                        "status": "observed",
                        "value": "offline/sample network-flow input",
                    },
                },
                "endpoint_telemetry": {
                    "availability": "unavailable",
                },
            },
        }
        candidate = {
            "source": "MITRE ATT&CK",
            "technique_id": "T1021",
            "technique_name": "Remote Services",
            "retrieval_status": "candidate_retrieved",
            "applicability": "insufficient_information",
            "retrieval_distance": 0.1,
            "detection_guidance": {
                "metadata_available": False,
                "strategy_names": [],
                "analytics": [],
            },
            "reason": "Retrieved for investigation only.",
        }
        legacy = {
            "alert_id": "ALERT-1",
            "agent": "Threat Intelligence Agent",
            "overall_assessment": "insufficient_information",
            "observed_telemetry": {"network_flow": ["service", "flow"]},
            "missing_context": ["endpoint_telemetry"],
            "mitre_candidates": [candidate],
        }
        context = investigation_context_from_alert(
            alert, legacy["missing_context"]
        )
        report = adapt_legacy_threat_intel_report(
            legacy, context, timestamp=NOW
        )

        reference = next(
            item for item in report.evidence
            if item.kind is EvidenceKind.RETRIEVED_REFERENCE
        )
        self.assertEqual(reference.value["technique_id"], "T1021")
        self.assertEqual(
            next(
                finding for finding in report.findings
                if finding.finding_id == "mitre-candidate-0"
            ).status,
            FindingStatus.CANDIDATE,
        )
        self.assertTrue(all(
            finding.status is not FindingStatus.SUPPORTED
            for finding in report.findings
        ))
        self.assertNotIn("Label", json.dumps(report.to_dict()))
        self.assertEqual(
            context.evidence[0].provenance["category"],
            "network_flow",
        )

        decision = make_decision([report], context=context)
        self.assertEqual(decision["alert_id"], "ALERT-1")
        self.assertEqual(
            decision["retrieved_candidates"][0]["technique_id"], "T1021"
        )
        self.assertEqual(
            decision["evidence_gaps"][0]["category"], "endpoint_telemetry"
        )
        self.assertEqual(decision["confidence"], "not_computed")
        self.assertNotIn("retrieval_distance", json.dumps(decision))

    def test_label_like_provenance_is_removed_from_context_evidence_and_reports(self):
        alert = {
            "alert_id": "ALERT-LABEL-ISOLATION",
            "service": {"destination_port": 443},
            "evidence_provenance": {
                "Label": "PRIVATE_GROUND_TRUTH_01",
                "network_flow": {
                    "availability": "observed",
                    "source": {
                        "status": "observed",
                        "value": "offline/sample network-flow input",
                        "label": "PRIVATE_SOURCE_LABEL",
                    },
                    "fields": [
                        {
                            "host": "sensor-a",
                            " LABEL ": "PRIVATE_NESTED_LABEL",
                        }
                    ],
                    "source_host": {
                        "status": "observed",
                        "value": "192.0.2.10",
                    },
                },
            },
        }

        context = investigation_context_from_alert(alert)
        report = adapt_legacy_threat_intel_report(
            {
                "alert_id": alert["alert_id"],
                "agent": "Threat Intelligence Agent",
                "overall_assessment": "insufficient_information",
                "observed_telemetry": {"network_flow": ["service"]},
                "evidence_provenance": {
                    "label": "PRIVATE_REPORT_LABEL",
                },
                "Label": "PRIVATE_METADATA_LABEL",
                "extra": [{" Label ": "PRIVATE_EXTRA_LABEL"}],
            },
            context,
            timestamp=NOW,
        )
        decision = make_decision([report], context=context)
        serialized = json.dumps({
            "context": context.to_dict(),
            "report": report.to_dict(),
            "decision": decision,
        }).casefold()

        self.assertEqual(
            context.provenance["network_flow"]["source"]["value"],
            "offline/sample network-flow input",
        )
        self.assertEqual(
            context.provenance["network_flow"]["source_host"]["value"],
            "192.0.2.10",
        )
        self.assertTrue(context.evidence)
        for secret in (
            "PRIVATE_GROUND_TRUTH_01",
            "PRIVATE_SOURCE_LABEL",
            "PRIVATE_NESTED_LABEL",
            "PRIVATE_REPORT_LABEL",
            "PRIVATE_METADATA_LABEL",
            "PRIVATE_EXTRA_LABEL",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret.casefold(), serialized)
        self.assertNotIn('"label"', serialized)

    def test_multiple_candidates_keep_unique_evidence_and_finding_links(self):
        candidates = [
            {
                "source": "MITRE ATT&CK",
                "technique_id": "T1021",
                "technique_name": "Remote Services",
                "retrieval_status": "candidate_retrieved",
                "applicability": "insufficient_information",
            },
            {
                "source": "MITRE ATT&CK",
                "technique_id": "T1021",
                "technique_name": "Remote Services",
                "retrieval_status": "candidate_retrieved",
                "applicability": "insufficient_information",
                "reason": "Duplicate technique from a separate query.",
            },
            {
                "source": "MITRE ATT&CK",
                "technique_id": "T1040",
                "technique_name": "Network Sniffing",
                "retrieval_status": "candidate_retrieved",
                "applicability": "insufficient_information",
            },
        ]
        context = investigation_context_from_alert({"alert_id": "ALERT-MULTI"})
        report = adapt_legacy_threat_intel_report(
            {
                "alert_id": "ALERT-MULTI",
                "overall_assessment": "insufficient_information",
                "missing_context": [],
                "mitre_candidates": candidates,
            },
            context,
            timestamp=NOW,
        )

        candidate_findings = [
            finding for finding in report.findings
            if finding.finding_id.startswith("mitre-candidate-")
        ]
        candidate_evidence = [
            item for item in report.evidence
            if item.kind is EvidenceKind.RETRIEVED_REFERENCE
        ]
        self.assertEqual(len(candidate_findings), len(candidates))
        self.assertEqual(len(candidate_evidence), len(candidates))
        self.assertEqual(
            len({finding.finding_id for finding in candidate_findings}),
            len(candidates),
        )
        self.assertEqual(
            len({item.evidence_id for item in candidate_evidence}),
            len(candidates),
        )

        evidence_by_id = {
            item.evidence_id: item for item in candidate_evidence
        }
        for index, (candidate, finding) in enumerate(
            zip(candidates, candidate_findings)
        ):
            expected_evidence_id = (
                f"retrieved-reference:{index}:{candidate['technique_id']}"
            )
            self.assertEqual(finding.finding_id, f"mitre-candidate-{index}")
            self.assertEqual(finding.status, FindingStatus.CANDIDATE)
            self.assertEqual(finding.evidence_ids, (expected_evidence_id,))
            evidence = evidence_by_id[expected_evidence_id]
            self.assertEqual(evidence.kind, EvidenceKind.RETRIEVED_REFERENCE)
            self.assertEqual(evidence.value, candidate)

    def test_legacy_conflicts_limitations_and_metadata_are_preserved(self):
        alert = {
            "alert_id": "ALERT-1",
            "service": {"destination_port": 443},
            "evidence_provenance": {
                "network_flow": {
                    "availability": "observed",
                    "source": {
                        "status": "observed",
                        "value": "offline/sample network-flow input",
                    },
                }
            },
        }
        legacy = {
            "alert_id": "ALERT-1",
            "agent": "Threat Intelligence Agent",
            "overall_assessment": "insufficient_information",
            "observed_telemetry": {"network_flow": ["service"]},
            "missing_context": ["endpoint_telemetry"],
            "mitre_candidates": [],
            "conflicts": ["two supplied sources disagree"],
            "limitations": ["source coverage is incomplete"],
            "run_id": "run-17",
        }
        context = investigation_context_from_alert(
            alert, legacy["missing_context"]
        )

        report = adapt_legacy_threat_intel_report(
            legacy, context, timestamp=NOW
        )

        self.assertEqual(report.missing_information, ("endpoint_telemetry",))
        self.assertEqual(report.conflicts, ("two supplied sources disagree",))
        self.assertIn("source coverage is incomplete", report.limitations)
        self.assertEqual(report.metadata["run_id"], "run-17")
        self.assertEqual(
            report.metadata["legacy_agent"], "Threat Intelligence Agent"
        )

    def test_string_sequences_are_rejected_before_tuple_conversion(self):
        alert = {"alert_id": "ALERT-1"}
        legacy = {
            "alert_id": "ALERT-1",
            "overall_assessment": "insufficient_information",
            "missing_context": "endpoint_telemetry",
            "conflicts": (),
            "limitations": (),
            "mitre_candidates": [],
        }
        for key in ("missing_context", "conflicts", "limitations"):
            malformed = dict(legacy)
            malformed[key] = "not-a-sequence-of-values"
            context = investigation_context_from_alert(alert)
            with self.subTest(field=key):
                with self.assertRaises(TypeError):
                    adapt_legacy_threat_intel_report(malformed, context)

        with self.assertRaises(TypeError):
            investigation_context_from_alert(
                alert, "endpoint_telemetry"
            )

    def test_malformed_string_sequences_are_rejected(self):
        alert = {"alert_id": "ALERT-1"}
        invalid_values = {
            "missing_context": [1],
            "conflicts": {"source": "conflict"},
            "limitations": b"not strings",
        }
        base = {
            "alert_id": "ALERT-1",
            "overall_assessment": "insufficient_information",
            "missing_context": [],
            "conflicts": [],
            "limitations": [],
            "mitre_candidates": [],
        }
        context = investigation_context_from_alert(alert)
        for key, value in invalid_values.items():
            malformed = {**base, key: value}
            with self.subTest(field=key):
                with self.assertRaises((TypeError, ValueError)):
                    adapt_legacy_threat_intel_report(malformed, context)

    def test_context_requires_alert_identity_and_valid_missing_information(self):
        with self.assertRaisesRegex(ValueError, "investigation_id or alert_id"):
            investigation_context_from_alert({})
        with self.assertRaises(TypeError):
            InvestigationContext(
                investigation_id="ALERT-1",
                missing_information="endpoint telemetry",
            )

    def test_agent_report_rejects_unknown_agent_id(self):
        report = valid_report()
        with self.assertRaises(ValueError):
            AgentReport(
                investigation_id=report.investigation_id,
                agent_id="unknown_agent",
                agent_version=report.agent_version,
                timestamp=report.timestamp,
                status=report.status,
                findings=report.findings,
                evidence=report.evidence,
            )

    def test_phase3a_sufficiency_and_challenge_contracts_validate_and_round_trip(self):
        sufficiency = SufficiencyAssessment(
            target_scope="claim",
            target_id="threat_activity:detection",
            status=EvidenceSufficiencyStatus.SUFFICIENT,
            rationale="Single confirmed direct source covers narrow claim.",
            supporting_evidence_ids=("alert:A1:process.command_line",),
            independent_source_count=1,
        )
        self.assertEqual(
            SufficiencyAssessment.from_dict(sufficiency.to_dict()),
            sufficiency,
        )
        with self.assertRaises(ValueError):
            SufficiencyAssessment(
                target_scope="invalid_scope",
                target_id="x",
                status=EvidenceSufficiencyStatus.SUFFICIENT,
                rationale="Bad scope.",
            )

        record_a = ChallengeRecord(
            category=ChallengeCategory.PLAUSIBLE_BENIGN_ALTERNATIVE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="threat_activity:detection",
            affected_conclusion="Dual-use tool flagged without identity context.",
            challenged_assumption="Presence of ipconfig indicates threat activity.",
            materiality_rationale="Identity telemetry missing to rule out admin use.",
            challenged_finding_refs=("threat_intelligence:f1", "context_analysis:f2"),
            supporting_evidence_ids=("alert:1:command_line", "alert:1:process"),
            missing_context_categories=("identity_telemetry",),
        )
        # Reordered equivalent references yield identical deterministic challenge_id
        record_b = ChallengeRecord(
            category=ChallengeCategory.PLAUSIBLE_BENIGN_ALTERNATIVE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="threat_activity:detection",
            affected_conclusion="Dual-use tool flagged without identity context.",
            challenged_assumption="Presence of ipconfig indicates threat activity.",
            materiality_rationale="Different rationale text does not break ID stability.",
            challenged_finding_refs=("context_analysis:f2", "threat_intelligence:f1"),
            supporting_evidence_ids=("alert:1:process", "alert:1:command_line"),
            missing_context_categories=("identity_telemetry",),
        )
        self.assertEqual(record_a.challenge_id, record_b.challenge_id)
        self.assertEqual(
            ChallengeRecord.from_dict(record_a.to_dict()),
            record_a,
        )

        # Distinct challenges targeting same target_id must not collide
        distinct_same_target = ChallengeRecord(
            category=ChallengeCategory.PLAUSIBLE_BENIGN_ALTERNATIVE,
            materiality=ChallengeMateriality.MATERIAL,
            target_scope="claim",
            target_id="threat_activity:detection",
            affected_conclusion="Dual-use tool flagged without identity context.",
            challenged_assumption="Presence of powershell indicates threat activity.",
            materiality_rationale="Identity telemetry missing.",
            challenged_finding_refs=("threat_intelligence:f1",),
            supporting_evidence_ids=("alert:1:other_cmd",),
            missing_context_categories=("identity_telemetry",),
        )
        self.assertNotEqual(record_a.challenge_id, distinct_same_target.challenge_id)

        # Evidence or missing_context_categories is mandatory
        with self.assertRaisesRegex(ValueError, "supporting_evidence_ids or missing_context_categories"):
            ChallengeRecord(
                category=ChallengeCategory.MISSING_CRITICAL_CONTEXT,
                materiality=ChallengeMateriality.MATERIAL,
                target_scope="investigation",
                target_id="ALERT-1",
                affected_conclusion="Missing evidence claim.",
                challenged_assumption="Complete telemetry present.",
                materiality_rationale="Blocked.",
            )

        explicit_id = build_challenge_id(
            category="contradictory_evidence",
            target_scope="claim",
            target_id="claim-1",
            challenged_assumption="Consistent sensors",
            affected_conclusion="Conflicting observations",
            supporting_evidence_ids=("e1", "e2"),
        )
        self.assertTrue(explicit_id.startswith("ch-contradictory_evidence-claim-"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
