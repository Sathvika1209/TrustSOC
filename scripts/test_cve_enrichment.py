"""Focused tests for NVD/CVE corpus suitability gating and safe CVE enrichment."""

from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from agents.cve_enrichment import (  # noqa: E402
    NVD_PILOT_PATH,
    assess_cve_corpus_suitability,
    load_cve_documents,
    match_cve_candidates,
)
from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
from agents.risk_assessment import RiskAssessmentAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    EvidenceItem,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    RetrievalArtifactError,
    adapt_legacy_threat_intel_report,
)


NOW = datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc)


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
            "demo_threat_intel_cve_test",
            ROOT / "scripts" / "demo_threat_intel.py",
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for name in stubs:
            sys.modules.pop(name, None)


demo = _load_demo_module()


def _curated_cve_corpus():
    return [
        {
            "cve_id": "CVE-2024-1001",
            "source": "NVD",
            "published": "2024-03-01T00:00:00Z",
            "last_modified": "2024-03-05T00:00:00Z",
            "status": "Analyzed",
            "description": "Remote code execution in AcmeGateway before 2.4.0.",
            "cvss": {"version": "3.1", "base_score": 9.8, "severity": "CRITICAL"},
            "weaknesses": ["CWE-94"],
            "affected_products": [
                {
                    "vendor": "acme",
                    "product": "acmegateway",
                    "version_start_including": "2.0.0",
                    "version_end_excluding": "2.4.0",
                }
            ],
        },
        {
            "cve_id": "CVE-2024-1002",
            "source": "NVD",
            "published": "2024-04-01T00:00:00Z",
            "last_modified": "2024-04-02T00:00:00Z",
            "status": "Analyzed",
            "description": "Privilege escalation in AcmeGateway 2.1.x.",
            "cvss": {"version": "3.1", "base_score": 7.8, "severity": "HIGH"},
            "weaknesses": ["CWE-269"],
            "affected_products": [
                {
                    "vendor": "acme",
                    "product": "acmegateway",
                    "version_start_including": "2.1.0",
                    "version_end_including": "2.1.5",
                }
            ],
        },
    ]


class CVEEnrichmentTests(unittest.TestCase):
    def test_pilot_nvd_corpus_fails_suitability_gate_and_blocks_forced_runtime_use(self):
        docs = load_cve_documents(NVD_PILOT_PATH)
        report = assess_cve_corpus_suitability(docs)
        self.assertFalse(report["suitable"])
        self.assertEqual(report["record_count"], 100)
        self.assertEqual(report["valid_product_count"], 0)
        self.assertEqual(report["versioned_product_count"], 0)
        self.assertEqual(report["rejected_count"], 2)
        self.assertTrue(any("named product entries" in b for b in report["blockers"]))
        self.assertTrue(any("version constraints" in b for b in report["blockers"]))
        self.assertTrue(any("legacy CVE years (1999-2000)" in b for b in report["blockers"]))

        # Default match_cve_candidates refuses to force the pilot corpus even when CVE inputs exist.
        result = match_cve_candidates(
            {"cve_id": "CVE-1999-0001", "affected_product": "sendmail"},
            cve_documents=None,
            corpus_path=NVD_PILOT_PATH,
        )
        self.assertEqual(result["status"], "corpus_not_suitable")
        self.assertFalse(result["corpus_suitable"])
        self.assertEqual(result["candidates"], [])

    def test_exact_partial_ambiguous_rejected_and_unmatched_cve_cases(self):
        corpus = _curated_cve_corpus()
        self.assertTrue(assess_cve_corpus_suitability(corpus)["suitable"])

        # Exact CVE ID + matching product + in-range version
        exact = match_cve_candidates(
            {"cve_id": "CVE-2024-1001", "affected_product": "AcmeGateway", "software_version": "2.3.1"},
            cve_documents=corpus,
        )
        self.assertEqual(exact["status"], "matched")
        self.assertEqual(len(exact["candidates"]), 1)
        cand = exact["candidates"][0]
        self.assertEqual(cand["match_classification"], "exact")
        self.assertEqual(cand["applicability"], "candidate_reference_unverified")
        self.assertEqual(cand["source"], "NVD")
        self.assertEqual(cand["cvss"]["base_score"], 9.8)
        self.assertEqual(cand["weaknesses"], ["CWE-94"])

        # Ambiguous product + version matching multiple non-rejected CVEs (no explicit CVE ID)
        ambig = match_cve_candidates(
            {"affected_product": "AcmeGateway", "software_version": "2.1.2"},
            cve_documents=corpus,
        )
        self.assertEqual(ambig["status"], "ambiguous")
        self.assertEqual({c["cve_id"] for c in ambig["candidates"]}, {"CVE-2024-1001", "CVE-2024-1002"})
        self.assertTrue(all(c["match_classification"] == "ambiguous_exact_product_version" for c in ambig["candidates"]))

        # Partial: product matches, version missing from alert
        partial_missing_ver = match_cve_candidates(
            {"cve_id": "CVE-2024-1001", "affected_product": "AcmeGateway"},
            cve_documents=corpus,
        )
        self.assertEqual(partial_missing_ver["status"], "partial")
        self.assertEqual(partial_missing_ver["candidates"][0]["match_classification"], "partial_version_missing")

        # Partial: CVE matches, version out of range
        partial_ver_mismatch = match_cve_candidates(
            {"cve_id": "CVE-2024-1001", "affected_product": "AcmeGateway", "software_version": "2.4.0"},
            cve_documents=corpus,
        )
        self.assertEqual(partial_ver_mismatch["status"], "partial")
        self.assertEqual(partial_ver_mismatch["candidates"][0]["match_classification"], "partial_version_mismatch")

        # Partial: CVE matches, product mismatches
        partial_prod_mismatch = match_cve_candidates(
            {"cve_id": "CVE-2024-1001", "affected_product": "OtherApp", "software_version": "2.3.1"},
            cve_documents=corpus,
        )
        self.assertEqual(partial_prod_mismatch["status"], "partial")
        self.assertEqual(partial_prod_mismatch["candidates"][0]["match_classification"], "partial_product_mismatch")

        # Rejected CVE reference is clearly flagged (and rejected corpus fails suitability gate unless explicitly allowed)
        rejected_corpus = _curated_cve_corpus() + [
            {
                "cve_id": "CVE-2024-9999",
                "source": "NVD",
                "published": "2024-01-01T00:00:00Z",
                "last_modified": "2024-01-02T00:00:00Z",
                "status": "Rejected",
                "description": "Rejected candidate CVE.",
                "cvss": {},
                "weaknesses": [],
                "affected_products": [{"vendor": "acme", "product": "acmegateway", "version": "2.1.2"}],
            }
        ]
        self.assertFalse(assess_cve_corpus_suitability(rejected_corpus)["suitable"])
        rejected = match_cve_candidates(
            {"cve_id": "CVE-2024-9999", "affected_product": "AcmeGateway", "software_version": "2.1.2"},
            cve_documents=rejected_corpus,
            allow_unsuitable=True,
        )
        self.assertEqual(rejected["candidates"][0]["match_classification"], "rejected_cve_reference")

        # Unmatched
        unmatched = match_cve_candidates(
            {"cve_id": "CVE-2025-44444", "affected_product": "UnknownProduct", "software_version": "1.0.0"},
            cve_documents=corpus,
        )
        self.assertEqual(unmatched["status"], "unmatched")
        self.assertEqual(unmatched["candidates"], [])

    def test_retrieved_cve_candidates_remain_non_fact_and_do_not_inflate_decision_or_risk(self):
        corpus = _curated_cve_corpus()
        alert = {
            "event_id": "cve-e2e-1",
            "cve_id": "CVE-2024-1001",
            "affected_product": "AcmeGateway",
            "software_version": "2.3.1",
            "evidence_provenance": {
                "asset_and_vulnerability_context": {
                    "category": "asset_and_vulnerability_context",
                    "availability": "observed",
                    "source": {"status": "observed", "value": "vuln-scanner-1"},
                }
            },
        }
        ctx = InvestigationContext(
            investigation_id="cve-e2e-1",
            evidence=(
                EvidenceItem(
                    evidence_id="asset-cve",
                    kind=EvidenceKind.OBSERVED,
                    value="CVE-2024-1001",
                    source_id="vuln-scanner-1",
                    source_name="Scanner",
                    provenance={
                        "category": "asset_and_vulnerability_context",
                        "field_path": "cve_id",
                        "source": {"status": "observed", "value": "vuln-scanner-1"},
                    },
                    relevance="Reported CVE metadata without active exploit telemetry.",
                ),
                EvidenceItem(
                    evidence_id="asset-product",
                    kind=EvidenceKind.OBSERVED,
                    value="AcmeGateway",
                    source_id="vuln-scanner-1",
                    source_name="Scanner",
                    provenance={
                        "category": "asset_and_vulnerability_context",
                        "field_path": "affected_product",
                        "source": {"status": "observed", "value": "vuln-scanner-1"},
                    },
                    relevance="Reported affected product metadata.",
                ),
                EvidenceItem(
                    evidence_id="asset-version",
                    kind=EvidenceKind.OBSERVED,
                    value="2.3.1",
                    source_id="vuln-scanner-1",
                    source_name="Scanner",
                    provenance={
                        "category": "asset_and_vulnerability_context",
                        "field_path": "software_version",
                        "source": {"status": "observed", "value": "vuln-scanner-1"},
                    },
                    relevance="Reported software version metadata.",
                ),
            ),
        )
        raw_ti = demo.validate_mitre_evidence(
            alert,
            [],
            detection_evidence=demo.load_detection_evidence(),
            context=ctx,
            cve_documents=corpus,
        )
        self.assertEqual(raw_ti["cve_enrichment"]["status"], "matched")
        self.assertEqual(len(raw_ti["cve_candidates"]), 1)

        adapted_ti = adapt_legacy_threat_intel_report(raw_ti, ctx, timestamp=NOW)
        cve_evidence = [e for e in adapted_ti.evidence if e.evidence_id.startswith("retrieved-cve-reference:")]
        self.assertEqual(len(cve_evidence), 1)
        self.assertEqual(cve_evidence[0].kind, EvidenceKind.RETRIEVED_REFERENCE)
        self.assertEqual(cve_evidence[0].provenance.get("reference_type"), "NVD CVE candidate")
        cve_findings = [f for f in adapted_ti.findings if f.finding_id.startswith("cve-candidate-")]
        self.assertEqual(len(cve_findings), 1)
        self.assertEqual(cve_findings[0].status, FindingStatus.CANDIDATE)

        risk = RiskAssessmentAgent().assess(ctx, (adapted_ti,), timestamp=NOW)
        ra = risk.metadata["risk_assessment"]
        self.assertEqual(ra["dimensions"]["severity"]["status"], "unassessed")
        self.assertEqual(ra["dimensions"]["likelihood"]["status"], "unassessed")
        self.assertEqual(ra["dimensions"]["impact"]["status"], "unassessed")

        decision = DecisionIntelligenceAgent().decide(ctx, (adapted_ti, risk), timestamp=NOW).metadata["decision"]
        self.assertEqual(decision["trust_weighted_consensus"]["claims"], [])
        self.assertEqual(decision["confidence_assessment"]["level"], "insufficient_evidence")
        self.assertTrue(decision["human_review"]["required"])

    def test_empty_and_corrupt_cve_corpora_fail_cleanly(self):
        empty_report = assess_cve_corpus_suitability([])
        self.assertFalse(empty_report["suitable"])
        self.assertIn("CVE corpus is empty.", empty_report["blockers"])

        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing.json"
            with self.assertRaises(RetrievalArtifactError):
                load_cve_documents(missing)

            corrupt = Path(tmpdir) / "corrupt.json"
            corrupt.write_text("{not json", encoding="utf-8")
            with self.assertRaises(RetrievalArtifactError):
                load_cve_documents(corrupt)

            non_list = Path(tmpdir) / "dict.json"
            non_list.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
            with self.assertRaises(RetrievalArtifactError):
                load_cve_documents(non_list)

    def test_audit_finding2_suitability_gate_rejects_sparse_vendor_only_and_placeholder_corpora(self):
        sparse_mixed = [
            {
                "cve_id": f"CVE-1999-00{i:02d}",
                "affected_products": [{"vendor": "unknown", "product": "unknown"}],
            }
            for i in range(99)
        ] + [
            {
                "cve_id": "CVE-2024-0001",
                "affected_products": [{"vendor": "acme", "product": "app", "version": "1.0.0"}],
            }
        ]
        sparse_report = assess_cve_corpus_suitability(sparse_mixed)
        self.assertFalse(sparse_report["suitable"])
        self.assertTrue(any("named products" in b for b in sparse_report["blockers"]))
        self.assertTrue(any("valid version constraints" in b for b in sparse_report["blockers"]))

        vendor_only_blank = [
            {
                "cve_id": "CVE-2024-0001",
                "affected_products": [{"vendor": "microsoft", "product": "unknown", "versions": [""]}],
            }
        ]
        vendor_report = assess_cve_corpus_suitability(vendor_only_blank)
        self.assertFalse(vendor_report["suitable"])
        self.assertEqual(vendor_report["valid_product_count"], 0)
        self.assertEqual(vendor_report["versioned_product_count"], 0)

    def test_audit_finding3_version_prerelease_sentinels_and_exact_product_matching(self):
        corpus = [
            {
                "cve_id": "CVE-2024-1111",
                "source": "NVD",
                "status": "Analyzed",
                "affected_products": [
                    {
                        "vendor": "acme",
                        "product": "javascript",
                        "version_start_including": "2.0.0",
                        "version_end_excluding": "2.4.0",
                    }
                ],
            },
            {
                "cve_id": "CVE-2024-2222",
                "source": "NVD",
                "status": "Analyzed",
                "affected_products": [
                    {
                        "vendor": "acme",
                        "product": "openbound",
                        "version_start_including": "2.0.0",
                    }
                ],
            },
        ]
        self.assertTrue(assess_cve_corpus_suitability(corpus)["suitable"])

        # Pre-release 2.4.0-rc1 < 2.4.0 must match [2.0.0, 2.4.0)
        rc_match = match_cve_candidates(
            {"cve_id": "CVE-2024-1111", "affected_product": "javascript", "software_version": "2.4.0-rc1"},
            cve_documents=corpus,
        )
        self.assertEqual(rc_match["candidates"][0]["match_classification"], "exact")
        self.assertEqual(rc_match["candidates"][0]["applicability"], "candidate_reference_unverified")

        # Short substring "java" must NOT match "javascript"
        subj = match_cve_candidates(
            {"cve_id": "CVE-2024-1111", "affected_product": "java", "software_version": "2.2.0"},
            cve_documents=corpus,
        )
        self.assertEqual(subj["status"], "partial")
        self.assertEqual(subj["candidates"][0]["match_classification"], "partial_product_mismatch")

        # Sentinel versions ("unknown", "*", "latest") must remain unverified, never "exact"
        for bad_ver in ("unknown", "*", "latest"):
            res = match_cve_candidates(
                {"cve_id": "CVE-2024-2222", "affected_product": "openbound", "software_version": bad_ver},
                cve_documents=corpus,
            )
            self.assertEqual(res["status"], "partial")
            self.assertEqual(res["candidates"][0]["match_classification"], "partial_version_unverified")

    def test_audit_finding7_disabled_or_missing_cve_corpus_never_reloads_or_crashes(self):
        from unittest.mock import patch

        disabled_status = {
            "suitable": False,
            "blockers": ["Pilot NVD CVE corpus excluded."],
        }
        with patch("agents.cve_enrichment.load_cve_documents") as loader:
            out = demo.validate_mitre_evidence(
                {
                    "event_id": "f7-1",
                    "cve_id": "CVE-2024-1001",
                    "affected_product": "AcmeGateway",
                    "software_version": "2.3.1",
                },
                [],
                detection_evidence=demo.load_detection_evidence(),
                cve_corpus_status=disabled_status,
            )
            loader.assert_not_called()
        self.assertEqual(out["cve_enrichment"]["status"], "corpus_not_suitable")
        self.assertEqual(out["cve_candidates"], [])

        # Missing or corrupt corpus file on disk degrades gracefully instead of crashing TI
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_path = Path(tmpdir) / "missing_cve.json"
            degraded_missing = match_cve_candidates(
                {"cve_id": "CVE-2024-1001", "affected_product": "AcmeGateway", "software_version": "2.3.1"},
                cve_documents=None,
                corpus_path=missing_path,
            )
            self.assertEqual(degraded_missing["status"], "corpus_unavailable")
            self.assertFalse(degraded_missing["corpus_suitable"])
            self.assertEqual(degraded_missing["candidates"], [])

            corrupt_path = Path(tmpdir) / "corrupt_cve.json"
            corrupt_path.write_text("{corrupt", encoding="utf-8")
            degraded_corrupt = match_cve_candidates(
                {"cve_id": "CVE-2024-1001", "affected_product": "AcmeGateway"},
                cve_documents=None,
                corpus_path=corrupt_path,
            )
            self.assertEqual(degraded_corrupt["status"], "corpus_unavailable")
            self.assertFalse(degraded_corrupt["corpus_suitable"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
