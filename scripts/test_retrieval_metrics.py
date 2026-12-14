"""Deterministic tests for retrieval benchmark validation and metrics."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from scripts.retrieval_metrics import (
    BenchmarkValidationError,
    aggregate_metrics,
    build_evaluation_report,
    calculate_case_metrics,
    load_benchmark,
    serialize_report,
    validate_benchmark,
)


class RetrievalMetricTests(unittest.TestCase):
    def setUp(self):
        self.documents = [
            {"technique_id": "R1", "text": "relevant one"},
            {"technique_id": "R2", "text": "relevant two"},
            {"technique_id": "N1", "text": "not relevant"},
            {"technique_id": "U1", "text": "uncertain"},
            {"technique_id": "U2", "text": "uncertain two"},
        ]
        self.case = {
            "case_id": "CASE-1",
            "query": "synthetic query",
            "relevant_technique_ids": ["R1", "R2"],
            "label_status": "provisional_manual_label",
            "judgments": {
                "R1": {"label": "relevant", "rationale": "matches"},
                "R2": {"label": "relevant", "rationale": "also matches"},
                "N1": {"label": "not_relevant", "rationale": "does not match"},
                "U1": {"label": "uncertain", "rationale": "ambiguous"},
                "U2": {"label": "uncertain", "rationale": "also ambiguous"},
            },
        }
        self.benchmark = {
            "benchmark_version": "test-1",
            "purpose": "Synthetic retrieval metrics fixture.",
            "cases": [self.case],
        }

    def test_precision_and_recall_use_explicit_judgments_and_listed_relevant_ids(self):
        metrics = calculate_case_metrics(
            self.case,
            [
                {"technique_id": "R1"},
                {"technique_id": "N1"},
                {"technique_id": "U1"},
                {"technique_id": "UNKNOWN"},
            ],
            4,
        )

        self.assertEqual(metrics["precision_at_k"], 0.5)
        self.assertEqual(metrics["precision_numerator"], 1)
        self.assertEqual(metrics["precision_denominator"], 2)
        self.assertEqual(metrics["recall_at_k"], 0.5)
        self.assertEqual(metrics["recall_numerator"], 1)
        self.assertEqual(metrics["recall_denominator"], 2)

    def test_hit_requires_an_explicit_relevant_result(self):
        negative_metrics = calculate_case_metrics(
            self.case,
            [
                {"technique_id": "U1"},
                {"technique_id": "N1"},
                {"technique_id": "UNKNOWN"},
            ],
            3,
        )
        positive_metrics = calculate_case_metrics(
            self.case,
            [{"technique_id": "R1"}],
            1,
        )

        self.assertEqual(negative_metrics["hit_at_k"], 0)
        self.assertEqual(positive_metrics["hit_at_k"], 1)

    def test_uncertain_counts_for_coverage_but_not_precision(self):
        metrics = calculate_case_metrics(
            self.case,
            [
                {"technique_id": "U1"},
                {"technique_id": "N1"},
            ],
            5,
        )

        self.assertEqual(metrics["precision_at_k"], 0.0)
        self.assertEqual(metrics["precision_denominator"], 1)
        self.assertEqual(metrics["judged_coverage_at_k"], 1.0)
        self.assertEqual(metrics["judged_result_count"], 2)
        self.assertEqual(metrics["uncertain_result_count"], 1)

    def test_unreviewed_results_are_not_negative_judgments(self):
        metrics = calculate_case_metrics(
            self.case,
            [
                {"technique_id": "R1"},
                {"technique_id": "UNKNOWN"},
            ],
            2,
        )

        self.assertEqual(metrics["precision_at_k"], 1.0)
        self.assertEqual(metrics["precision_denominator"], 1)
        self.assertEqual(metrics["judged_coverage_at_k"], 0.5)
        self.assertEqual(metrics["unreviewed_result_count"], 1)

    def test_duplicate_case_ids_are_rejected(self):
        duplicate_case = dict(self.case, case_id="CASE-1")
        benchmark = dict(self.benchmark, cases=[self.case, duplicate_case])

        with self.assertRaisesRegex(BenchmarkValidationError, "duplicate case ID"):
            validate_benchmark(benchmark, self.documents)

    def test_duplicate_relevant_ids_are_rejected(self):
        case = dict(
            self.case,
            relevant_technique_ids=["R1", "R1"],
        )

        with self.assertRaisesRegex(BenchmarkValidationError, "duplicate ID"):
            validate_benchmark(dict(self.benchmark, cases=[case]), self.documents)

    def test_duplicate_corpus_technique_ids_are_rejected(self):
        documents = [*self.documents, dict(self.documents[0])]

        with self.assertRaisesRegex(BenchmarkValidationError, "duplicate technique ID"):
            validate_benchmark(self.benchmark, documents)

    def test_malformed_and_unsupported_judgments_are_rejected(self):
        for malformed in (
            {"label": "maybe", "rationale": "unsupported label"},
            {"label": "relevant"},
            "not an object",
        ):
            with self.subTest(judgment=malformed):
                case = dict(self.case, judgments=dict(self.case["judgments"]))
                case["judgments"]["U1"] = malformed
                with self.assertRaises(BenchmarkValidationError):
                    validate_benchmark(
                        dict(self.benchmark, cases=[case]), self.documents
                    )

    def test_contradictory_relevant_id_and_judgment_are_rejected(self):
        case = dict(self.case, judgments=dict(self.case["judgments"]))
        case["judgments"]["R1"] = {
            "label": "uncertain",
            "rationale": "contradicts relevant list",
        }

        with self.assertRaisesRegex(BenchmarkValidationError, "disagree"):
            validate_benchmark(dict(self.benchmark, cases=[case]), self.documents)

    def test_missing_relevant_ids_are_rejected(self):
        empty_case = dict(self.case, relevant_technique_ids=[])
        with self.assertRaisesRegex(
            BenchmarkValidationError, "relevant_technique_ids must not be empty"
        ):
            validate_benchmark(
                dict(self.benchmark, cases=[empty_case]), self.documents
            )

        absent_case = dict(
            self.case,
            relevant_technique_ids=["MISSING"],
            judgments={
                "MISSING": {
                    "label": "relevant",
                    "rationale": "absent from corpus",
                }
            },
        )
        with self.assertRaisesRegex(BenchmarkValidationError, "absent from the corpus"):
            validate_benchmark(
                dict(self.benchmark, cases=[absent_case]), self.documents
            )

    def test_zero_returned_results_have_explicit_undefined_metrics(self):
        metrics = calculate_case_metrics(self.case, [], 5)

        self.assertIsNone(metrics["precision_at_k"])
        self.assertIsNone(metrics["judged_coverage_at_k"])
        self.assertEqual(metrics["recall_at_k"], 0.0)
        self.assertEqual(metrics["hit_at_k"], 0)
        self.assertEqual(metrics["retrieved_result_count"], 0)

    def test_no_binary_judged_results_keep_precision_undefined(self):
        metrics = calculate_case_metrics(
            self.case,
            [
                {"technique_id": "U1"},
                {"technique_id": "UNKNOWN"},
            ],
            5,
        )

        self.assertIsNone(metrics["precision_at_k"])
        self.assertEqual(metrics["precision_denominator"], 0)
        self.assertEqual(metrics["judged_coverage_at_k"], 0.5)

    def test_aggregate_reports_contributing_and_undefined_case_counts(self):
        aggregates = aggregate_metrics([
            {
                "precision_at_k": None,
                "recall_at_k": 0.0,
                "hit_at_k": 0,
                "judged_coverage_at_k": None,
            },
            {
                "precision_at_k": 0.5,
                "recall_at_k": 1.0,
                "hit_at_k": 1,
                "judged_coverage_at_k": 0.75,
            },
        ])

        self.assertEqual(aggregates["precision_at_k"]["mean"], 0.5)
        self.assertEqual(
            aggregates["precision_at_k"]["cases_contributing"], 1
        )
        self.assertEqual(aggregates["precision_at_k"]["cases_undefined"], 1)
        self.assertEqual(aggregates["precision_at_k"]["cases_total"], 2)
        self.assertEqual(
            aggregates["judged_coverage_at_k"]["cases_contributing"], 1
        )

    def test_report_and_benchmark_hash_are_deterministic(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "benchmark.json"
            source = json.dumps(
                self.benchmark,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            path.write_bytes(source)
            benchmark, benchmark_hash = load_benchmark(path)

        self.assertEqual(
            benchmark_hash, hashlib.sha256(source).hexdigest()
        )
        validate_benchmark(benchmark, self.documents)
        results = {"CASE-1": [{"technique_id": "R1"}]}
        kwargs = {
            "top_k": 5,
            "corpus_fingerprint": "a" * 64,
            "corpus_document_count": len(self.documents),
            "model_metadata": {"name": "synthetic-model"},
            "index_metadata": {
                "generation": "generation-1",
                "metric_type": "METRIC_L2",
            },
        }
        first = build_evaluation_report(
            benchmark, benchmark_hash, results, **kwargs
        )
        second = build_evaluation_report(
            benchmark, benchmark_hash, results, **kwargs
        )

        self.assertEqual(first, second)
        self.assertEqual(serialize_report(first), serialize_report(second))
        self.assertEqual(first["benchmark"]["sha256"], benchmark_hash)
        self.assertIsNone(first["evaluation_timestamp"])
        self.assertIn("not attack detection", " ".join(first["limitations"]))

    def test_duplicate_json_object_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "duplicate.json"
            path.write_text(
                '{"benchmark_version":"1","benchmark_version":"2"}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(BenchmarkValidationError, "duplicate key"):
                load_benchmark(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
