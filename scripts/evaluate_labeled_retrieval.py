"""Evaluate ATT&CK retrieval against provisional manual relevance judgments."""

import argparse
import json
from pathlib import Path

import faiss
from demo_threat_intel import create_embedding_model, retrieve_mitre_evidence
from retrieval_artifacts import (
    ArtifactError,
    DOCS_PATH,
    MODEL_NAME,
    NORMALIZE_EMBEDDINGS,
    build_or_reuse_index,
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
BASELINE_REPORT_PATH = PROJECT_DIR / "evaluation" / "retrieval_report.json"
DEFAULT_REPORT_PATH = PROJECT_DIR / "evaluation" / "retrieval_report_phase_4_2.json"
TOP_K = 5
TRACKED_CASES = ("LAT-001", "EXFIL-002", "DISC-004", "PERS-001")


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
    parser.add_argument(
        "--baseline",
        type=Path,
        default=BASELINE_REPORT_PATH,
        help=(
            "Optional baseline evaluation JSON for comparison "
            f"(default: {BASELINE_REPORT_PATH})."
        ),
    )
    parser.add_argument(
        "--no-expand-query",
        action="store_true",
        help="Disable behavior-oriented query expansion for ablation comparison.",
    )
    parser.add_argument(
        "--no-rerank",
        action="store_true",
        help="Disable hybrid lexical reranking for ablation comparison.",
    )
    parser.add_argument(
        "--rebuild-index",
        action="store_true",
        help="Build or refresh the normalized FAISS index before evaluating.",
    )
    args = parser.parse_args()
    if args.top_k < 1:
        parser.error("--top-k must be at least 1.")

    benchmark, benchmark_sha256 = load_benchmark(BENCHMARK_PATH)
    documents = json.loads(DOCS_PATH.read_text(encoding="utf-8"))
    validate_benchmark(benchmark, documents)

    model = create_embedding_model(MODEL_NAME)
    if args.rebuild_index:
        build_or_reuse_index(
            faiss,
            documents,
            model,
            MODEL_NAME,
            normalize_embeddings=NORMALIZE_EMBEDDINGS,
        )
    else:
        try:
            load_validated_index_with_metadata(faiss, documents, MODEL_NAME)
        except ArtifactError:
            build_or_reuse_index(
                faiss,
                documents,
                model,
                MODEL_NAME,
                normalize_embeddings=NORMALIZE_EMBEDDINGS,
            )

    index, index_metadata = load_validated_index_with_metadata(
        faiss, documents, MODEL_NAME
    )
    ranked_results_by_case = {}

    for case in benchmark["cases"]:
        hits = retrieve_mitre_evidence(
            case["query"],
            documents,
            model,
            index,
            top_k=args.top_k,
            expand_query=not args.no_expand_query,
            rerank=not args.no_rerank,
        )
        ranked_results_by_case[case["case_id"]] = [
            {
                "technique_id": item["technique_id"],
                "name": item.get("name", "Unknown"),
                "faiss_squared_l2_distance": item.get("distance"),
            }
            for item in hits
        ]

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
    if args.baseline and args.baseline.exists():
        try:
            baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
            print("\n" + "=" * 65)
            print(f"COMPARISON AGAINST BASELINE ({args.baseline.name})")
            for metric_name, display_name in (
                ("precision_at_k", "Mean Precision"),
                ("recall_at_k", "Mean Recall"),
                ("hit_at_k", "Mean Hit"),
                ("judged_coverage_at_k", "Mean judged coverage"),
            ):
                b_mean = baseline.get("aggregate_metrics", {}).get(metric_name, {}).get("mean")
                n_mean = report.get("aggregate_metrics", {}).get(metric_name, {}).get("mean")
                delta = (
                    f"{n_mean - b_mean:+.3f}"
                    if b_mean is not None and n_mean is not None
                    else "N/A"
                )
                print(
                    f"  {display_name}@{args.top_k}: "
                    f"{_format_metric(b_mean)} -> {_format_metric(n_mean)} ({delta})"
                )
            base_cases = {c["case_id"]: c for c in baseline.get("per_case", [])}
            new_cases = {c["case_id"]: c for c in report.get("per_case", [])}
            for cid in TRACKED_CASES:
                nc = new_cases.get(cid)
                if nc:
                    top_ids = [r["technique_id"] for r in nc.get("retrieved_results", [])]
                    print(
                        f"  {cid}: hit={nc['metrics'].get('hit_at_k')} "
                        f"recall={_format_metric(nc['metrics'].get('recall_at_k'))} "
                        f"top={top_ids}"
                    )
            regressions = []
            for cid, bc in base_cases.items():
                nc = new_cases.get(cid)
                if nc and (nc["metrics"].get("hit_at_k", 0) < bc["metrics"].get("hit_at_k", 0)):
                    regressions.append(cid)
            print(f"  Regressions in previously hit cases: {regressions or 'None'}")
        except (OSError, json.JSONDecodeError, KeyError, TypeError) as error:
            print(f"\nCould not compare baseline {args.baseline}: {error}")
    print(
        "\nLimitations: labels are provisional manual retrieval-relevance "
        "judgments. These metrics evaluate document retrieval only, not "
        "attack detection, classification, or technique applicability. "
        "FAISS squared-L2 distances and normalized vector scores are not "
        "confidence or risk."
    )


if __name__ == "__main__":
    main()
