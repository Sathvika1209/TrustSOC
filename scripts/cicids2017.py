"""Notebook-free CICIDS2017 preprocess, inspect, and investigation commands."""

from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path
import sys
from typing import Any
from uuid import uuid4

PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))

from ingestion.adapters import normalize_event  # noqa: E402
from ingestion.cicids2017 import process_cicids2017, read_manifest  # noqa: E402
from ingestion.evaluation import join_offline_labels  # noqa: E402


DEFAULT_RAW_DIR = Path(os.environ.get(
    "TRUSTSOC_RAW_DATA_DIR",
    PROJECT_DIR / "data" / "raw" / "cicids2017" / "MachineLearningCVE",
))
DEFAULT_OUTPUT_DIR = Path(os.environ.get(
    "TRUSTSOC_PROCESSED_DATA_DIR",
    PROJECT_DIR / "data" / "processed" / "cicids2017_phase1",
))
DEFAULT_DATABASE = Path(os.environ.get(
    "TRUSTSOC_FEEDBACK_DB",
    PROJECT_DIR / "data" / "trustsoc_feedback.sqlite3",
))
DEFAULT_SAMPLE = "Friday-WorkingHours-Morning.pcap_ISCX.normalized.csv"


def _preprocess(args: argparse.Namespace) -> int:
    result = process_cicids2017(
        args.raw_dir,
        args.output_dir,
        chunk_size=args.chunk_size,
        duplicate_policy=args.duplicate_policy,
    )
    print(json.dumps({
        "output_dir": str(result.output_dir),
        "manifest": str(result.manifest_path),
        "total_rows_written": result.manifest["total_rows_written"],
        "total_rows_quarantined": result.manifest["total_rows_quarantined"],
        "total_duplicate_rows": result.manifest["total_duplicate_rows"],
        "quality": {
            filename: summary["quality_status"]
            for filename, summary in result.manifest["files"].items()
        },
    }, indent=2))
    return 0


def _inspect(args: argparse.Namespace) -> int:
    manifest = read_manifest(args.output_dir)
    quarantine_path = Path(args.output_dir) / manifest["quarantine_file"]
    quarantine_count = 0
    examples = []
    with quarantine_path.open("r", encoding="utf-8", newline="") as source:
        for item in csv.DictReader(source):
            quarantine_count += 1
            if len(examples) < args.limit:
                examples.append({
                    "source_file": item["source_file"],
                    "row_number": int(item["row_number"]),
                    "reason": item["reason"],
                })
    print(json.dumps({
        "dataset": manifest["dataset"],
        "duplicate_policy": manifest["duplicate_policy"],
        "total_rows_written": manifest["total_rows_written"],
        "total_rows_quarantined": manifest["total_rows_quarantined"],
        "total_duplicate_rows": manifest["total_duplicate_rows"],
        "quarantine_records": quarantine_count,
        "quarantine_examples": examples,
        "files": {
            name: {
                "quality_status": detail["quality_status"],
                "rows_seen": detail["rows_seen"],
                "rows_written": detail["rows_written"],
                "rows_quarantined": detail["rows_quarantined"],
                "duplicate_rows": detail["duplicate_rows"],
                "warnings": detail["warnings"],
            }
            for name, detail in manifest["files"].items()
        },
    }, indent=2))
    return 0


def _read_sample(path: Path, sample: int) -> dict[str, Any]:
    if sample < 1:
        raise ValueError("sample must be a positive integer.")
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            for index, row in enumerate(reader, start=1):
                if index == sample:
                    return dict(row)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise ValueError(f"Unable to read processed sample {path}: {error}") from error
    raise ValueError(f"No data row {sample} exists in {path}.")


def _investigate(args: argparse.Namespace) -> int:
    from scripts.run_trustsoc import (
        persist_workflow_decision,
        run_full_workflow,
    )

    row = _read_sample(args.file, args.sample)
    event = normalize_event(row, source_type="cicids2017")
    result = run_full_workflow(
        alert=event,
        top_k=args.top_k,
        feedback_database_path=args.database,
    )
    decision_id = str(uuid4())
    persisted = persist_workflow_decision(
        result,
        args.database,
        decision_id,
    )
    report = result["decision_report"]
    print(json.dumps({
        "decision_id": persisted.decision_id,
        "investigation_id": report.investigation_id,
        "event_id": event.event_id,
        "ingestion_id": event.ingestion_id,
        "source_type": event.source_type,
        "source_system": event.source_system,
        "decision_status": report.status.value,
        "recommendation": report.metadata.get("decision", {}).get(
            "recommended_action", {}
        ).get("action"),
        "database": str(args.database),
    }, indent=2, default=str))
    return 0


def _join_evaluation(args: argparse.Namespace) -> int:
    joined = join_offline_labels(
        args.predictions,
        args.labels,
        args.output,
    )
    print(json.dumps({
        "records_joined": joined,
        "output": str(args.output),
        "evaluation_only": True,
    }, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Operational CICIDS2017 dataset processing and investigation."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    preprocess = commands.add_parser(
        "preprocess", help="Validate and stream-process all configured raw files."
    )
    preprocess.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    preprocess.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    preprocess.add_argument("--chunk-size", type=int, default=4096)
    preprocess.add_argument(
        "--duplicate-policy",
        choices=("retain_and_group", "drop_duplicates"),
        default="retain_and_group",
    )
    preprocess.set_defaults(handler=_preprocess)

    inspect = commands.add_parser(
        "inspect", help="Show per-file summaries and bounded quarantine examples."
    )
    inspect.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    inspect.add_argument("--limit", type=int, default=10)
    inspect.set_defaults(handler=_inspect)

    investigate = commands.add_parser(
        "investigate", help="Run and persist a four-agent dataset-backed decision."
    )
    investigate.add_argument(
        "--file",
        type=Path,
        default=DEFAULT_OUTPUT_DIR / DEFAULT_SAMPLE,
    )
    investigate.add_argument("--sample", type=int, default=1)
    investigate.add_argument("--top-k", type=int, default=5)
    investigate.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    investigate.set_defaults(handler=_investigate)

    evaluation = commands.add_parser(
        "join-evaluation",
        help="Join completed label-free predictions to offline labels.",
    )
    evaluation.add_argument("--predictions", type=Path, required=True)
    evaluation.add_argument(
        "--labels",
        type=Path,
        default=DEFAULT_OUTPUT_DIR / "evaluation_labels.jsonl",
    )
    evaluation.add_argument("--output", type=Path, required=True)
    evaluation.set_defaults(handler=_join_evaluation)

    args = parser.parse_args()
    if getattr(args, "limit", 1) < 0:
        parser.error("--limit cannot be negative.")
    if getattr(args, "top_k", 1) < 1:
        parser.error("--top-k must be positive.")
    try:
        return args.handler(args)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
