"""Deterministic unit and workflow tests for retrieval failure handling."""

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


demo, threat_intel_mod, run_full_workflow = _import_retrieval_modules()
from agents.threat_intel import (  # noqa: E402
    RetrievalArtifactError,
    RetrievalEmbeddingError,
    RetrievalIndexError,
    RetrievalModelError,
    RetrievalServiceError,
    ThreatIntelAgent,
)
from decision.contracts import FindingStatus, ReportStatus  # noqa: E402
from feedback.store import FeedbackStore  # noqa: E402


def _agent_with(model=None, index=None):
    agent = ThreatIntelAgent.__new__(ThreatIntelAgent)
    agent.documents = [
        {"technique_id": "T1016", "name": "System Network Configuration Discovery"},
    ]
    agent.detection_evidence = demo.load_detection_evidence()
    agent.model = model
    agent.index = index
    return agent


def _sample_alert():
    return {
        "source_type": "generic_siem_json",
        "event_id": "ret-fail-1",
        "timestamp": "2026-12-15T09:00:00Z",
        "severity": "high",
        "detection_name": "Discovery command",
        "rule_id": "R-1016",
        "endpoint_telemetry": {
            "process": {"name": "ipconfig.exe"},
            "command_line": "ipconfig /all",
        },
        "host": {"hostname": "wkstn-1"},
    }


class RetrievalFailureHandlingTests(unittest.TestCase):
    def test_model_initialization_failure_raises_sanitized_service_error(self):
        with (
            patch.object(
                threat_intel_mod.demo,
                "SentenceTransformer",
                side_effect=OSError("/secret/hf/cache/all-MiniLM-L6-v2 failed"),
            ),
            self.assertLogs(threat_intel_mod.__name__, level="ERROR") as captured,
        ):
            with self.assertRaises(RetrievalModelError) as ctx:
                ThreatIntelAgent()

        err = ctx.exception
        public = err.to_public_dict()
        self.assertEqual(public["code"], "retrieval_model_unavailable")
        self.assertEqual(public["category"], "model_unavailable")
        self.assertEqual(public["retrieval_status"], "unavailable")
        self.assertNotIn("/secret/hf/cache", public["message"])
        self.assertTrue(any("/secret/hf/cache" in line for line in captured.output))

    def test_corrupt_artifact_on_init_raises_retrieval_artifact_error(self):
        class DummyModel:
            def encode(self, texts, **_kwargs):
                return [[0.1, 0.2]]

        with (
            patch.object(threat_intel_mod.demo, "SentenceTransformer", return_value=DummyModel()),
            patch.object(
                threat_intel_mod.demo,
                "build_mitre_index",
                side_effect=demo.ArtifactError("FAISS manifest is malformed: C:\\internal\\mitre.json"),
            ),
            self.assertLogs(threat_intel_mod.__name__, level="ERROR"),
        ):
            with self.assertRaises(RetrievalArtifactError) as ctx:
                ThreatIntelAgent()

        public = ctx.exception.to_public_dict()
        self.assertEqual(public["code"], "retrieval_artifact_invalid")
        self.assertEqual(public["category"], "artifact_error")
        self.assertNotIn("C:\\internal", public["message"])

    def test_embedding_failure_raises_and_blocks_workflow_and_persistence(self):
        class FailingEncoder:
            def encode(self, _queries, **_kwargs):
                raise RuntimeError("cuda device failure /private/path")

        class DummyIndex:
            def search(self, _emb, _k):
                raise AssertionError("search must not be called when encoding fails")

        agent = _agent_with(model=FailingEncoder(), index=DummyIndex())
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "feedback.sqlite3"
            store = FeedbackStore(db_path)
            store.close()
            with self.assertLogs(threat_intel_mod.__name__, level="ERROR"):
                with self.assertRaises(RetrievalEmbeddingError) as ctx:
                    run_full_workflow(
                        alert=_sample_alert(),
                        top_k=3,
                        feedback_database_path=db_path,
                        threat_agent=agent,
                    )
            self.assertEqual(ctx.exception.code, "retrieval_embedding_failed")
            check_store = FeedbackStore(db_path)
            try:
                records, total = check_store.list_decisions()
                self.assertEqual(total, 0)
                self.assertEqual(records, ())
            finally:
                check_store.close()

    def test_faiss_search_failure_and_out_of_range_index_are_distinguished(self):
        class OkEncoder:
            def encode(self, _queries, **_kwargs):
                return [[0.1, 0.2]]

        class FailingIndex:
            def search(self, _emb, _k):
                raise RuntimeError("index corrupted at segment 4")

        bad_search_agent = _agent_with(model=OkEncoder(), index=FailingIndex())
        with self.assertLogs(threat_intel_mod.__name__, level="ERROR"):
            with self.assertRaises(RetrievalIndexError) as ctx:
                bad_search_agent.analyze_alert(_sample_alert(), top_k=2)
        self.assertEqual(ctx.exception.code, "retrieval_index_failed")

        class OutOfRangeIndex:
            def search(self, _emb, _k):
                return [[0.2]], [[99]]

        corrupt_index_agent = _agent_with(model=OkEncoder(), index=OutOfRangeIndex())
        with self.assertLogs(threat_intel_mod.__name__, level="ERROR"):
            with self.assertRaises(RetrievalArtifactError) as ctx2:
                corrupt_index_agent.analyze_alert(_sample_alert(), top_k=2)
        self.assertEqual(ctx2.exception.code, "retrieval_artifact_invalid")

    def test_empty_successful_retrieval_remains_distinct_and_conservative(self):
        class OkEncoder:
            def encode(self, _queries, **_kwargs):
                return [[0.1, 0.2]]

        class EmptyResultsIndex:
            def search(self, _emb, _k):
                return [[-1.0, -1.0]], [[-1, -1]]

        agent = _agent_with(model=OkEncoder(), index=EmptyResultsIndex())
        result = run_full_workflow(alert=_sample_alert(), top_k=2, threat_agent=agent)
        threat_rep = result["specialist_reports"]["threat_intelligence"]
        dec = result["decision_report"].metadata["decision"]

        self.assertEqual(threat_rep.status, ReportStatus.INSUFFICIENT_INFORMATION)
        self.assertFalse(any(
            f.attributes.get("decision_target") == "threat_activity"
            for f in threat_rep.findings
        ))
        self.assertEqual(dec["confidence_assessment"]["level"], "insufficient_evidence")
        self.assertEqual(dec["trust_weighted_consensus"]["claims"], [])
        self.assertTrue(dec["human_review"]["required"])

    def test_unexpected_programming_bug_is_not_masked_as_retrieval_error(self):
        class BuggyAgent(ThreatIntelAgent):
            pass

        agent = _agent_with(model=object(), index=object())
        with patch.object(
            threat_intel_mod.demo,
            "retrieve_mitre_evidence",
            side_effect=KeyError("unexpected_bug_key"),
        ):
            with self.assertRaises(KeyError):
                agent.analyze_alert(_sample_alert(), top_k=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
