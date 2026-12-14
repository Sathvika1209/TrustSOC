"""Pure validation, metrics, and deterministic reporting for retrieval runs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
from pathlib import Path
from typing import Any


JUDGMENT_LABELS = frozenset({"relevant", "not_relevant", "uncertain"})
_BINARY_JUDGMENT_LABELS = frozenset({"relevant", "not_relevant"})
_SHA256_LENGTH = 64

METRIC_DEFINITIONS = {
    "precision_at_k": (
        "Explicitly relevant retrieved results divided by retrieved results "
        "explicitly judged relevant or not_relevant. Uncertain and "
        "unreviewed results are excluded; undefined when the denominator is zero."
    ),
    "recall_at_k": (
        "Explicitly relevant retrieved IDs divided by the number of unique "
        "benchmark-listed relevant technique IDs."
    ),
    "hit_at_k": (
        "1 if at least one retrieved result has an explicit relevant judgment; "
        "otherwise 0."
    ),
    "judged_coverage_at_k": (
        "Retrieved results with an explicit relevant, not_relevant, or uncertain "
        "judgment divided by the number of results actually returned up to k; "
        "undefined when no results are returned."
    ),
}

LIMITATIONS = (
    "Benchmark judgments are provisional manual retrieval-relevance labels.",
    "These metrics evaluate ATT&CK document retrieval, not attack detection, "
    "classification, technique applicability, risk, or calibrated confidence.",
    "Uncertain judgments are not treated as relevant or not_relevant.",
    "Unreviewed documents are not treated as negative judgments.",
    "Listed relevant document IDs may not be exhaustive.",
    "FAISS squared-L2 distances are retrieval diagnostics, not confidence or risk.",
)


class BenchmarkValidationError(ValueError):
    """Raised when a benchmark or its retrieval corpus violates the contract."""


def _require_nonempty_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BenchmarkValidationError(f"{field} must be a non-empty string.")
    return value


def _unique_text_list(value: Any, field: str, *, nonempty: bool) -> list[str]:
    if not isinstance(value, list):
        raise BenchmarkValidationError(f"{field} must be a list of strings.")
    if nonempty and not value:
        raise BenchmarkValidationError(f"{field} must not be empty.")
    seen: set[str] = set()
    result = []
    for index, item in enumerate(value):
        _require_nonempty_text(item, f"{field}[{index}]")
        if item in seen:
            raise BenchmarkValidationError(
                f"{field} contains duplicate ID {item!r}."
            )
        seen.add(item)
        result.append(item)
    return result


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise BenchmarkValidationError(
                f"JSON object contains duplicate key {key!r}."
            )
        result[key] = value
    return result


def load_benchmark(path: str | Path) -> tuple[dict[str, Any], str]:
    """Load strict UTF-8 JSON and return its exact source-byte SHA-256."""
    source = Path(path).read_bytes()
    try:
        benchmark = json.loads(
            source.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except BenchmarkValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BenchmarkValidationError(
            f"Benchmark JSON could not be decoded: {error}"
        ) from error
    if not isinstance(benchmark, dict):
        raise BenchmarkValidationError(
            "Benchmark root must be a JSON object."
        )
    return benchmark, hashlib.sha256(source).hexdigest()


def validate_benchmark(
    benchmark: Any,
    documents: Sequence[Mapping[str, Any]],
) -> None:
    """Validate benchmark metadata, judgments, and corpus IDs."""
    if not isinstance(benchmark, Mapping):
        raise BenchmarkValidationError(
            "Benchmark root must be a mapping."
        )
    _require_nonempty_text(
        benchmark.get("benchmark_version"), "benchmark_version"
    )
    _require_nonempty_text(benchmark.get("purpose"), "purpose")

    cases = benchmark.get("cases")
    if not isinstance(cases, list) or not cases:
        raise BenchmarkValidationError(
            "cases must be a non-empty list."
        )
    if isinstance(documents, (str, bytes)) or not isinstance(
        documents, Sequence
    ):
        raise BenchmarkValidationError(
            "retrieval corpus must be a sequence of documents."
        )

    corpus_ids: set[str] = set()
    for index, document in enumerate(documents):
        if not isinstance(document, Mapping):
            raise BenchmarkValidationError(
                f"Corpus document at index {index} must be a mapping."
            )
        technique_id = _require_nonempty_text(
            document.get("technique_id"),
            f"corpus document {index} technique_id",
        )
        if technique_id in corpus_ids:
            raise BenchmarkValidationError(
                f"Corpus contains duplicate technique ID {technique_id!r}."
            )
        corpus_ids.add(technique_id)

    case_ids: set[str] = set()
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise BenchmarkValidationError(
                f"Case at index {index} must be a mapping."
            )
        case_id = _require_nonempty_text(
            case.get("case_id"), f"case {index} case_id"
        )
        if case_id in case_ids:
            raise BenchmarkValidationError(
                f"Benchmark contains duplicate case ID {case_id!r}."
            )
        case_ids.add(case_id)
        _require_nonempty_text(case.get("query"), f"case {case_id} query")
        _require_nonempty_text(
            case.get("label_status"), f"case {case_id} label_status"
        )

        relevant_ids = _unique_text_list(
            case.get("relevant_technique_ids"),
            f"case {case_id} relevant_technique_ids",
            nonempty=True,
        )
        missing_from_corpus = sorted(set(relevant_ids) - corpus_ids)
        if missing_from_corpus:
            raise BenchmarkValidationError(
                f"Case {case_id!r} lists relevant IDs absent from the corpus: "
                f"{missing_from_corpus}."
            )

        judgments = case.get("judgments")
        if not isinstance(judgments, Mapping) or not judgments:
            raise BenchmarkValidationError(
                f"Case {case_id!r} judgments must be a non-empty object."
            )
        judged_relevant_ids: set[str] = set()
        for technique_id, judgment in judgments.items():
            _require_nonempty_text(
                technique_id, f"case {case_id} judgment document ID"
            )
            if technique_id not in corpus_ids:
                raise BenchmarkValidationError(
                    f"Case {case_id!r} judgment ID {technique_id!r} is "
                    "absent from the corpus."
                )
            if not isinstance(judgment, Mapping):
                raise BenchmarkValidationError(
                    f"Case {case_id!r} judgment for {technique_id!r} "
                    "must be an object."
                )
            label = judgment.get("label")
            if not isinstance(label, str) or label not in JUDGMENT_LABELS:
                raise BenchmarkValidationError(
                    f"Case {case_id!r} judgment for {technique_id!r} has "
                    f"unsupported label {label!r}."
                )
            _require_nonempty_text(
                judgment.get("rationale"),
                f"case {case_id} judgment {technique_id} rationale",
            )
            if label == "relevant":
                judged_relevant_ids.add(technique_id)

        listed_ids = set(relevant_ids)
        if listed_ids != judged_relevant_ids:
            missing_judgments = sorted(listed_ids - judged_relevant_ids)
            unlisted_judgments = sorted(judged_relevant_ids - listed_ids)
            raise BenchmarkValidationError(
                f"Case {case_id!r} relevant IDs and relevant judgments "
                f"disagree (missing relevant judgments: {missing_judgments}; "
                f"unlisted relevant judgments: {unlisted_judgments})."
            )


def calculate_case_metrics(
    case: Mapping[str, Any],
    ranked_results: Sequence[Mapping[str, Any]],
    k: int,
) -> dict[str, Any]:
    """Calculate retrieval metrics for one validated case and ranked result list."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("k must be a positive integer.")
    if isinstance(ranked_results, (str, bytes)) or not isinstance(
        ranked_results, Sequence
    ):
        raise TypeError("ranked_results must be a sequence.")

    relevant_ids = set(case["relevant_technique_ids"])
    if not relevant_ids:
        raise BenchmarkValidationError(
            f"Case {case.get('case_id')!r} has no relevant technique IDs."
        )
    judgments = case["judgments"]
    top_results = ranked_results[:k]
    seen_result_ids: set[str] = set()
    result_labels: list[str] = []
    for index, result in enumerate(top_results):
        if not isinstance(result, Mapping):
            raise TypeError(f"ranked result {index} must be a mapping.")
        technique_id = _require_nonempty_text(
            result.get("technique_id"),
            f"ranked result {index} technique_id",
        )
        if technique_id in seen_result_ids:
            raise ValueError(
                f"Ranked results contain duplicate technique ID "
                f"{technique_id!r}."
            )
        seen_result_ids.add(technique_id)
        judgment = judgments.get(technique_id)
        result_labels.append(
            judgment["label"] if judgment is not None else "unreviewed"
        )

    binary_judged_count = sum(
        label in _BINARY_JUDGMENT_LABELS for label in result_labels
    )
    explicitly_relevant_count = sum(
        label == "relevant" for label in result_labels
    )
    explicitly_judged_count = sum(
        label in JUDGMENT_LABELS for label in result_labels
    )
    relevant_denominator = len(relevant_ids)
    result_count = len(top_results)

    return {
        "precision_at_k": (
            explicitly_relevant_count / binary_judged_count
            if binary_judged_count
            else None
        ),
        "precision_numerator": explicitly_relevant_count,
        "precision_denominator": binary_judged_count,
        "recall_at_k": explicitly_relevant_count / relevant_denominator,
        "recall_numerator": explicitly_relevant_count,
        "recall_denominator": relevant_denominator,
        "hit_at_k": int(explicitly_relevant_count > 0),
        "judged_coverage_at_k": (
            explicitly_judged_count / result_count
            if result_count
            else None
        ),
        "judged_result_count": explicitly_judged_count,
        "retrieved_result_count": result_count,
        "uncertain_result_count": result_labels.count("uncertain"),
        "unreviewed_result_count": result_labels.count("unreviewed"),
        "binary_judged_result_count": binary_judged_count,
    }


def aggregate_metrics(
    per_case_metrics: Sequence[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Return macro means and explicit per-metric contribution counts."""
    metric_names = (
        "precision_at_k",
        "recall_at_k",
        "hit_at_k",
        "judged_coverage_at_k",
    )
    total_cases = len(per_case_metrics)
    aggregates = {}
    for metric_name in metric_names:
        values = [
            row[metric_name]
            for row in per_case_metrics
            if row[metric_name] is not None
        ]
        aggregates[metric_name] = {
            "mean": sum(values) / len(values) if values else None,
            "cases_contributing": len(values),
            "cases_undefined": total_cases - len(values),
            "cases_total": total_cases,
        }
    return aggregates


def build_evaluation_report(
    benchmark: Mapping[str, Any],
    benchmark_sha256: str,
    ranked_results_by_case: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    top_k: int,
    corpus_fingerprint: str,
    corpus_document_count: int,
    model_metadata: Mapping[str, Any],
    index_metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a deterministic report without loading models or retrieval libraries."""
    if not isinstance(benchmark_sha256, str) or (
        len(benchmark_sha256) != _SHA256_LENGTH
        or any(char not in "0123456789abcdef" for char in benchmark_sha256)
    ):
        raise ValueError("benchmark_sha256 must be a lowercase SHA-256 hex digest.")
    if not isinstance(corpus_fingerprint, str) or (
        len(corpus_fingerprint) != _SHA256_LENGTH
        or any(char not in "0123456789abcdef" for char in corpus_fingerprint)
    ):
        raise ValueError("corpus_fingerprint must be a lowercase SHA-256 hex digest.")
    if (
        isinstance(corpus_document_count, bool)
        or not isinstance(corpus_document_count, int)
        or corpus_document_count < 0
    ):
        raise ValueError("corpus_document_count must be a non-negative integer.")
    if not isinstance(model_metadata, Mapping):
        raise TypeError("model_metadata must be a mapping.")
    if not isinstance(index_metadata, Mapping):
        raise TypeError("index_metadata must be a mapping.")

    expected_case_ids = [case["case_id"] for case in benchmark["cases"]]
    if set(ranked_results_by_case) != set(expected_case_ids):
        raise ValueError(
            "ranked_results_by_case must contain exactly one entry per benchmark case."
        )

    per_case = []
    metric_rows = []
    for case in benchmark["cases"]:
        case_id = case["case_id"]
        ranked_results = ranked_results_by_case[case_id]
        metrics = calculate_case_metrics(case, ranked_results, top_k)
        metric_rows.append(metrics)
        judgment_map = case["judgments"]
        report_results = []
        for rank, result in enumerate(ranked_results[:top_k], start=1):
            technique_id = result["technique_id"]
            judgment = judgment_map.get(technique_id)
            report_results.append({
                "rank": rank,
                "technique_id": technique_id,
                "name": result.get("name", "Unknown"),
                "faiss_squared_l2_distance": result.get(
                    "faiss_squared_l2_distance",
                    result.get("distance"),
                ),
                "judgment": (
                    judgment["label"] if judgment is not None else "unreviewed"
                ),
            })
        per_case.append({
            "case_id": case_id,
            "query": case["query"],
            "relevant_technique_ids": list(
                case["relevant_technique_ids"]
            ),
            "retrieved_results": report_results,
            "metrics": metrics,
        })

    return {
        "report_schema_version": "1",
        "benchmark": {
            "version": benchmark["benchmark_version"],
            "sha256": benchmark_sha256,
        },
        "evaluation_timestamp": None,
        "timestamp_policy": (
            "Intentionally omitted to make the report deterministic for "
            "identical benchmark bytes, ranked results, and artifact metadata."
        ),
        "top_k": top_k,
        "metric_definitions": dict(METRIC_DEFINITIONS),
        "retrieval_artifacts": {
            "corpus_fingerprint": corpus_fingerprint,
            "corpus_document_count": corpus_document_count,
            "model": dict(model_metadata),
            "index": dict(index_metadata),
        },
        "per_case": per_case,
        "aggregate_metrics": aggregate_metrics(metric_rows),
        "limitations": list(LIMITATIONS),
    }


def serialize_report(report: Mapping[str, Any]) -> str:
    """Serialize a report in a stable JSON form, rejecting non-finite numbers."""
    return json.dumps(
        report,
        sort_keys=True,
        indent=2,
        ensure_ascii=False,
        allow_nan=False,
    ) + "\n"


def write_report(path: str | Path, report: Mapping[str, Any]) -> None:
    """Write deterministic JSON report output to the requested path."""
    report_path = Path(path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(serialize_report(report), encoding="utf-8")
