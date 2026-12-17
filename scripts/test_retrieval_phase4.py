"""Focused unit tests for Phase 4.2 & 4.3 retrieval quality, validation, and hardening."""

import importlib.util
import json
import math
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for path in (str(ROOT), str(SCRIPTS_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)


def _import_retrieval_modules():
    stubs = {}
    for name in ("numpy", "pandas", "faiss", "sentence_transformers"):
        if name in sys.modules:
            continue
        try:
            __import__(name)
        except ImportError:
            if name == "numpy":
                module = types.SimpleNamespace(
                    bool_=bool,
                    asarray=lambda v, dtype=None: v,
                    isfinite=lambda v: v,
                    all=lambda v: True,
                )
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
            "demo_threat_intel_phase4_test",
            SCRIPTS_DIR / "demo_threat_intel.py",
        )
        demo_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(demo_mod)
        import retrieval_artifacts as artifacts_mod  # noqa: E402
        from agents.decision_intelligence import DecisionIntelligenceAgent  # noqa: E402
        from decision.contracts import (  # noqa: E402
            EvidenceKind,
            FindingStatus,
            InvestigationContext,
            RetrievalArtifactError,
            RetrievalEmbeddingError,
            RetrievalModelError,
            adapt_legacy_threat_intel_report,
            investigation_context_from_alert,
            is_factual_evidence_eligible,
        )
        return (
            demo_mod,
            artifacts_mod,
            DecisionIntelligenceAgent,
            EvidenceKind,
            FindingStatus,
            InvestigationContext,
            RetrievalArtifactError,
            RetrievalEmbeddingError,
            RetrievalModelError,
            adapt_legacy_threat_intel_report,
            investigation_context_from_alert,
            is_factual_evidence_eligible,
        )
    finally:
        for name in stubs:
            sys.modules.pop(name, None)


(
    demo,
    artifacts,
    DecisionIntelligenceAgent,
    EvidenceKind,
    FindingStatus,
    InvestigationContext,
    RetrievalArtifactError,
    RetrievalEmbeddingError,
    RetrievalModelError,
    adapt_legacy_threat_intel_report,
    investigation_context_from_alert,
    is_factual_evidence_eligible,
) = _import_retrieval_modules()


class Array2D:
    """Minimal array-like 2D matrix compatible with fake FAISS test paths."""

    def __init__(self, rows):
        self._rows = [list(r) for r in rows]
        self.ndim = 2
        self.shape = (len(self._rows), len(self._rows[0]) if self._rows else 0)
        self.size = self.shape[0] * self.shape[1]

    def astype(self, _dtype):
        return self

    def tolist(self):
        return [list(r) for r in self._rows]


class Phase4RetrievalTests(unittest.TestCase):
    def test_1_query_construction_drops_instruction_boilerplate_and_extracts_behavior(self):
        alert = {
            "alert_id": "P4-Q-1",
            "source_type": "generic_edr_json",
            "source_system": "edr-prod",
            "process": {"name": "schtasks.exe"},
            "command_line": "schtasks /create /tn Updater /tr powershell.exe -NoP",
            "service": {"destination_port": 22},
            "detection_reason": "SSH login followed by scheduled task creation",
        }
        query = demo.build_retrieval_query(alert)
        self.assertNotIn("Retrieve MITRE ATT&CK reference documents", query)
        self.assertNotIn("Do not infer an attack", query)
        self.assertIn("schtasks.exe", query)
        self.assertIn("scheduled task or recurring job execution", query)
        self.assertIn("remote service connection", query)

        empty_query = demo.build_retrieval_query({"alert_id": "P4-EMPTY", "flow": {}})
        self.assertEqual(empty_query, "No usable telemetry or event context supplied.")

    def test_2_behavior_query_expansion_handles_missed_categories_conservatively(self):
        lat_q = demo.expand_retrieval_query(
            "Find ATT&CK techniques for lateral movement through remote services such as SSH, RDP, or SMB."
        )
        exfil_q = demo.expand_retrieval_query(
            "Find ATT&CK techniques for automatically transferring collected data out of a compromised system."
        )
        disc_q = demo.expand_retrieval_query(
            "Find ATT&CK techniques for discovering other computers and systems on a network."
        )
        neutral_q = demo.expand_retrieval_query("Unrelated generic text phrase.")

        self.assertIn("valid accounts", lat_q)
        self.assertIn("automated processing", exfil_q)
        self.assertIn("remote system discovery", disc_q)
        self.assertEqual(neutral_q, "Unrelated generic text phrase.")
        self.assertNotIn("T1021", lat_q)
        self.assertNotIn("T1020", exfil_q)
        self.assertNotIn("T1018", disc_q)

    def test_3_and_4_embedding_dimension_shape_empty_and_non_finite_validation(self):
        docs = [{"technique_id": "T1016", "name": "System Network Configuration Discovery", "text": "ipconfig"}]

        class IndexDim4:
            d = 4
            ntotal = 1

            def search(self, _emb, _k):
                raise AssertionError("search must not be called for invalid embeddings")

        class BadDimModel:
            def encode(self, _texts, **_kwargs):
                return [[0.5, 0.5]]  # dim=2 != index.d=4

        with self.assertRaises(RetrievalEmbeddingError) as ctx_dim:
            demo.retrieve_mitre_evidence("ipconfig", docs, BadDimModel(), IndexDim4(), top_k=1)
        self.assertEqual(ctx_dim.exception.code, "retrieval_embedding_failed")

        class NaNModel:
            def encode(self, _texts, **_kwargs):
                return [[0.5, float("nan"), 0.5, 0.0]]

        with self.assertRaises(RetrievalEmbeddingError):
            demo.retrieve_mitre_evidence("ipconfig", docs, NaNModel(), IndexDim4(), top_k=1)

        class EmptyModel:
            def encode(self, _texts, **_kwargs):
                return []

        with self.assertRaises(RetrievalEmbeddingError):
            demo.retrieve_mitre_evidence("ipconfig", docs, EmptyModel(), IndexDim4(), top_k=1)

        class BadShapeModel:
            def encode(self, _texts, **_kwargs):
                return [0.1, 0.2, 0.3, 0.4]  # 1D instead of 2D

        with self.assertRaises(RetrievalEmbeddingError):
            demo.retrieve_mitre_evidence("ipconfig", docs, BadShapeModel(), IndexDim4(), top_k=1)

    def test_5_duplicate_technique_ids_and_empty_text_rejected(self):
        dup_docs = [
            {"technique_id": "T1021", "name": "Remote Services", "text": "doc one"},
            {"technique_id": "t1021", "name": "Duplicate Remote Services", "text": "doc two"},
        ]
        with self.assertRaises(artifacts.ArtifactError):
            artifacts.validate_corpus_documents(dup_docs)

        with self.assertRaises(RetrievalArtifactError):
            demo.retrieve_mitre_evidence("ssh", dup_docs, object(), object(), top_k=2)

        with self.assertRaises(artifacts.ArtifactError):
            artifacts.validate_corpus_documents([{"technique_id": "T1021", "text": "   "}])

    def test_6_normalization_config_mismatch_triggers_artifact_rejection(self):
        docs = [{"technique_id": "T1021", "text": "Remote Services"}]

        class DummyIndex:
            d = 2
            ntotal = 1
            metric_type = 1

        DummyIndex.__name__ = "IndexFlatL2"
        dummy = DummyIndex()
        fake_faiss = types.SimpleNamespace(METRIC_L2=1)
        legacy_meta = {
            "schema_version": 1,
            "generation": "a" * 32,
            "corpus_fingerprint": artifacts.corpus_fingerprint(docs),
            "model_name": artifacts.MODEL_NAME,
            "vector_dimension": 2,
            "document_count": 1,
            "index_type": "IndexFlatL2",
            "metric_type": "METRIC_L2",
            # Missing normalize_embeddings=True
        }
        with self.assertRaisesRegex(artifacts.ArtifactError, "normalization"):
            artifacts.validate_index(dummy, docs, legacy_meta, fake_faiss)

    def test_7_pool_and_hybrid_reranking_elevates_exact_behavioral_matches(self):
        real_docs = json.loads(
            (ROOT / "data" / "knowledge_base" / "mitre_attack" / "mitre_attack_documents.json").read_text(
                encoding="utf-8"
            )
        )
        idx_by_tid = {doc["technique_id"]: i for i, doc in enumerate(real_docs)}

        class MockPoolIndex:
            d = 4
            ntotal = len(real_docs)

            def __init__(self, ranked_tids):
                self._ranked = ranked_tids
                self.last_k = None

            def search(self, _emb, k):
                self.last_k = k
                subset = self._ranked[:k]
                dists = [0.60 + (i * 0.01) for i in range(len(subset))]
                idxs = [idx_by_tid[tid] for tid in subset]
                return [dists], [idxs]

        class UnitModel:
            def encode(self, _texts, **_kwargs):
                return [[0.5, 0.5, 0.5, 0.5]]

        # Simulate parent techniques sitting just outside top-5 raw vector results (rank 7-8)
        pool = ["T1021.001", "T1021.002", "T1021.004", "T1021.005", "T1021.006", "T1078", "T1021"]
        index = MockPoolIndex(pool)
        results = demo.retrieve_mitre_evidence(
            "Find ATT&CK techniques for lateral movement through remote services such as SSH, RDP, or SMB.",
            real_docs,
            UnitModel(),
            index,
            top_k=5,
        )
        self.assertGreaterEqual(index.last_k, 7)
        returned_tids = [item["technique_id"] for item in results]
        self.assertIn("T1021", returned_tids)
        self.assertEqual([item["rank"] for item in results], [1, 2, 3, 4, 5])

    def test_8_and_10_metadata_preservation_and_candidate_safeguards(self):
        alert = {
            "alert_id": "META-P4-1",
            "source_type": "generic_siem_json",
            "source_system": "siem",
            "service": {"destination_port": 22},
        }
        evidence = [
            {
                "rank": 1,
                "source": "MITRE ATT&CK",
                "technique_id": "T1021",
                "name": "Remote Services",
                "description": "Adversaries may use Valid Accounts to log into remote services.",
                "tactics": ["lateral-movement"],
                "platforms": ["Linux", "Windows"],
                "is_subtechnique": False,
                "distance": 0.4,
                "similarity_score": 0.8,
            }
        ]
        legacy_report = demo.validate_mitre_evidence(alert, evidence)
        cand = legacy_report["mitre_candidates"][0]
        self.assertEqual(cand["technique_id"], "T1021")
        self.assertIn("Valid Accounts", cand["description"])
        self.assertEqual(cand["tactics"], ["lateral-movement"])
        self.assertEqual(cand["platforms"], ["Linux", "Windows"])
        self.assertEqual(cand["retrieval_rank"], 1)
        self.assertEqual(cand["similarity_score"], 0.8)
        self.assertEqual(cand["retrieval_distance"], 0.4)
        self.assertEqual(cand["retrieval_status"], "candidate_retrieved")
        self.assertEqual(cand["applicability"], "insufficient_information")

        ctx = investigation_context_from_alert(alert, legacy_report["missing_context"])
        typed = adapt_legacy_threat_intel_report(legacy_report, ctx)
        ref_items = [e for e in typed.evidence if e.kind is EvidenceKind.RETRIEVED_REFERENCE]
        self.assertEqual(len(ref_items), 1)
        self.assertFalse(is_factual_evidence_eligible(ref_items[0]))
        self.assertEqual(ref_items[0].provenance["retrieval_rank"], 1)
        self.assertEqual(ref_items[0].provenance["similarity_score"], 0.8)
        self.assertTrue(all(
            f.status is FindingStatus.CANDIDATE
            for f in typed.findings
            if "T1021" in f.statement
        ))

        decision = DecisionIntelligenceAgent().decide(ctx, (typed,))
        dec_meta = decision.metadata["decision"]
        self.assertEqual(dec_meta["trust_weighted_consensus"]["claims"], [])
        self.assertEqual(dec_meta["confidence_assessment"]["level"], "insufficient_evidence")

    def test_9_runtime_model_env_config_and_invalid_dimension_guard(self):
        captured_calls = []

        class ConfiguredModel:
            def __init__(self, model_name, **kwargs):
                captured_calls.append((model_name, kwargs))

            def get_sentence_embedding_dimension(self):
                return 384

        with (
            patch.object(demo, "SentenceTransformer", ConfiguredModel),
            patch.dict(
                os.environ,
                {
                    "TRUSTSOC_EMBEDDING_DEVICE": "cpu",
                    "TRUSTSOC_EMBEDDING_CACHE_DIR": "/tmp/hf-cache",
                    "TRUSTSOC_EMBEDDING_OFFLINE": "true",
                },
                clear=False,
            ),
        ):
            model = demo.create_embedding_model("all-MiniLM-L6-v2")
        self.assertEqual(model.get_sentence_embedding_dimension(), 384)
        self.assertEqual(
            captured_calls[0],
            (
                "all-MiniLM-L6-v2",
                {
                    "device": "cpu",
                    "cache_folder": "/tmp/hf-cache",
                    "local_files_only": True,
                },
            ),
        )

        class BrokenDimModel:
            def __init__(self, _model_name, **_kwargs):
                pass

            def get_sentence_embedding_dimension(self):
                return 0

        with patch.object(demo, "SentenceTransformer", BrokenDimModel):
            with self.assertRaises(RetrievalModelError):
                demo.create_embedding_model("all-MiniLM-L6-v2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
