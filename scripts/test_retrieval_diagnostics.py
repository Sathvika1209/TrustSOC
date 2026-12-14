import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import diagnose_retrieval_misses as diagnostics


class RetrievalDiagnosticsTests(unittest.TestCase):
    def test_source_lookup_reports_expected_document(self):
        result = diagnostics.inspect_source(
            [{"technique_id": "T1021", "name": "Remote Services", "text": "source"}],
            "T1021",
        )

        self.assertTrue(result["exists"])
        self.assertEqual(result["position"], 0)
        self.assertEqual(result["name"], "Remote Services")

    def test_source_lookup_reports_missing_document(self):
        result = diagnostics.inspect_source([], "T1020")

        self.assertFalse(result["exists"])
        self.assertIsNone(result["position"])

    def test_missing_manifest_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = diagnostics.inspect_artifacts(
                Path(temporary) / "mitre_attack.current.json"
            )

        self.assertFalse(result["available"])
        self.assertIn("FAISS manifest is missing", result["reason"])

    def test_incomplete_generation_is_explicit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "mitre_attack.current.json"
            manifest.write_text('{"generation": "abc"}', encoding="utf-8")
            result = diagnostics.inspect_artifacts(manifest)

        self.assertFalse(result["available"])
        self.assertIn("generation is incomplete", result["reason"])

    def test_blocked_runtime_does_not_invent_results(self):
        result = diagnostics.run_retrieval(
            "query",
            [{"technique_id": "T1021", "text": "source"}],
            {"available": False, "reason": "test artifact block"},
        )

        self.assertEqual(result["status"], "blocked")
        self.assertIn("test artifact block", result["reason"])
        self.assertEqual(result["results"], [])

    def test_blocked_finding_does_not_claim_root_cause(self):
        source = diagnostics.inspect_source(
            [{"technique_id": "T1018", "name": "Remote System Discovery"}],
            "T1018",
        )
        finding = diagnostics.classify_finding(
            source,
            {"status": "blocked", "results": [], "reason": "model unavailable"},
            "T1018",
        )

        self.assertIn("cannot distinguish", finding)
        self.assertIn("present in the source", finding)


if __name__ == "__main__":
    unittest.main()
