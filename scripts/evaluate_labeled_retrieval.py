"""Evaluate ATT&CK retrieval against provisional manual relevance judgments."""

import argparse
import json
from pathlib import Path

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer
from retrieval_artifacts import (
    DOCS_PATH,
    MODEL_NAME,
    corpus_fingerprint,
    load_validated_index_with_metadata,
)
from retrieval_metrics import (
    build_evaluation_report,
    load_benchmark,
    validate_benchmark,
    write_report,
)


PROJECT_DIR = Path(__file__).resolve().parent.parent
BENCHMARK_PATH = PROJECT_DIR / "evaluation" / "retrieval_benchmark.json"
DEFAULT_REPORT_PATH = PROJECT_DIR / "evaluation" / "retrieval_report.json"
TOP_K = 5


def _format_metric(value):
    return f"{value:.3f}" if value is not None else "N/A"


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate ATT&CK retrieval against provisional manual relevance "
            "judgments."
        )
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=TOP_K,
        help=f"Number of ranked documents to evaluate (default: {TOP_K}).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help=(
            "Structured JSON report destination "
            f"(default: {DEFAULT_REPORT_PATH})."
        ),
    )
    args = parser.parse_args()
    if args.top_k < 1:
        parser.error("--top-k must be at least 1.")

    benchmark, benchmark_sha256 = load_benchmark(BENCHMARK_PATH)
    documents = json.loads(DOCS_PATH.read_text(encoding="utf-8"))
    validate_benchmark(benchmark, documents)

    index, index_metadata = load_validated_index_with_metadata(
        faiss, documents, MODEL_NAME
    )
    model = SentenceTransformer(MODEL_NAME)
    ranked_results_by_case = {}

    for case in benchmark["cases"]:
        embedding = model.encode([case["query"]], convert_to_numpy=True)
        embedding = np.asarray(embedding, dtype="float32")
        distances, indices = index.search(
            embedding, min(args.top_k, len(documents))
        )

        retrieved = []
        for distance, index_number in zip(distances[0], indices[0]):
            if index_number < 0:
                continue
            document = documents[int(index_number)]
            retrieved.append({
                "technique_id": document["technique_id"],
                "name": document.get("name", "Unknown"),
                "faiss_squared_l2_distance": float(distance),
            })
        ranked_results_by_case[case["case_id"]] = retrieved

    report = build_evaluation_report(
        benchmark,
        benchmark_sha256,
        ranked_results_by_case,
        top_k=args.top_k,
        corpus_fingerprint=corpus_fingerprint(documents),
        corpus_document_count=len(documents),
        model_metadata={"name": MODEL_NAME},
        index_metadata=index_metadata,
    )

    for case in report["per_case"]:
        metrics = case["metrics"]
        print("\n" + "=" * 65)
        print(f'{case["case_id"]}: {case["query"]}')
        print(
            "Expected relevant IDs:",
            ", ".join(sorted(case["relevant_technique_ids"])),
        )
        print("Retrieved:")
        for item in case["retrieved_results"]:
            distance = item["faiss_squared_l2_distance"]
            distance_text = (
                f" | squared-L2 distance={distance:.4f}"
                if distance is not None
                else ""
            )
            print(
                f'  {item["rank"]}. {item["technique_id"]} — {item["name"]}'
                f'{distance_text} | {item["judgment"].upper()}'
            )

        print(
            f'Judged Precision@{args.top_k}: '
            f'{_format_metric(metrics["precision_at_k"])}'
        )
        print(f'Recall@{args.top_k}: {_format_metric(metrics["recall_at_k"])}')
        print(f'Hit@{args.top_k}: {metrics["hit_at_k"]}')
        print(
            f'Judged coverage@{args.top_k}: '
            f'{_format_metric(metrics["judged_coverage_at_k"])}'
        )
        print(
            "Uncertain results:",
            metrics["uncertain_result_count"],
        )
        print(
            "Unreviewed results:",
            metrics["unreviewed_result_count"],
        )

    print("\n" + "=" * 65)
    print("MACRO-AVERAGED BENCHMARK")
    print("Cases:", len(report["per_case"]))
    for metric_name, display_name in (
        ("precision_at_k", "Mean judged Precision"),
        ("recall_at_k", "Mean Recall"),
        ("hit_at_k", "Mean Hit"),
        ("judged_coverage_at_k", "Mean judged coverage"),
    ):
        aggregate = report["aggregate_metrics"][metric_name]
        print(
            f'{display_name}@{args.top_k}: '
            f'{_format_metric(aggregate["mean"])} '
            f'({aggregate["cases_contributing"]}/'
            f'{aggregate["cases_total"]} cases)'
        )

    write_report(args.report, report)
    print(f"\nStructured report written to: {args.report}")
    print(
        "\nLimitations: labels are provisional manual retrieval-relevance "
        "judgments. These metrics evaluate document retrieval only, not "
        "attack detection, classification, or technique applicability. "
        "FAISS squared-L2 distances are not confidence or risk."
    )


if __name__ == "__main__":
    main()
