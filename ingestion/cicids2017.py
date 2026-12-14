"""Streaming CICIDS2017 preprocessing with separate offline labels."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from itertools import chain
import json
import math
import os
from pathlib import Path
import tempfile
from typing import Any, Iterator, Mapping


CICIDS_COLUMNS = tuple(
    column.strip()
    for column in (
        "Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,"
        "Total Length of Fwd Packets,Total Length of Bwd Packets,"
        "Fwd Packet Length Max,Fwd Packet Length Min,Fwd Packet Length Mean,"
        "Fwd Packet Length Std,Bwd Packet Length Max,Bwd Packet Length Min,"
        "Bwd Packet Length Mean,Bwd Packet Length Std,Flow Bytes/s,Flow Packets/s,"
        "Flow IAT Mean,Flow IAT Std,Flow IAT Max,Flow IAT Min,Fwd IAT Total,"
        "Fwd IAT Mean,Fwd IAT Std,Fwd IAT Max,Fwd IAT Min,Bwd IAT Total,"
        "Bwd IAT Mean,Bwd IAT Std,Bwd IAT Max,Bwd IAT Min,Fwd PSH Flags,"
        "Bwd PSH Flags,Fwd URG Flags,Bwd URG Flags,Fwd Header Length,"
        "Bwd Header Length,Fwd Packets/s,Bwd Packets/s,Min Packet Length,"
        "Max Packet Length,Packet Length Mean,Packet Length Std,"
        "Packet Length Variance,FIN Flag Count,SYN Flag Count,RST Flag Count,"
        "PSH Flag Count,ACK Flag Count,URG Flag Count,CWE Flag Count,"
        "ECE Flag Count,Down/Up Ratio,Average Packet Size,Avg Fwd Segment Size,"
        "Avg Bwd Segment Size,Fwd Header Length,Fwd Avg Bytes/Bulk,"
        "Fwd Avg Packets/Bulk,Fwd Avg Bulk Rate,Bwd Avg Bytes/Bulk,"
        "Bwd Avg Packets/Bulk,Bwd Avg Bulk Rate,Subflow Fwd Packets,"
        "Subflow Fwd Bytes,Subflow Bwd Packets,Subflow Bwd Bytes,"
        "Init_Win_bytes_forward,Init_Win_bytes_backward,act_data_pkt_fwd,"
        "min_seg_size_forward,Active Mean,Active Std,Active Max,Active Min,"
        "Idle Mean,Idle Std,Idle Max,Idle Min,Label"
    ).split(",")
)

HEADERED_FILES = frozenset({
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
})
EXPECTED_FILES = (
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
)


def _unique_headers(headers: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    seen: dict[str, int] = {}
    result = []
    for raw in headers:
        name = raw.strip().lstrip("\ufeff")
        count = seen.get(name, 0)
        seen[name] = count + 1
        result.append(name if count == 0 else f"{name}.{count}")
    return tuple(result)


CANONICAL_COLUMNS = _unique_headers(CICIDS_COLUMNS)
LABEL_COLUMN = "Label"
FEATURE_COLUMNS = tuple(
    name for name in CANONICAL_COLUMNS if name.casefold() != LABEL_COLUMN.casefold()
)
NUMERIC_COLUMNS = frozenset(FEATURE_COLUMNS)


@dataclass(frozen=True)
class DatasetProcessingResult:
    output_dir: Path
    manifest_path: Path
    manifest: dict[str, Any]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _clean_cell(value: str) -> tuple[str | None, str | None]:
    stripped = value.strip()
    if stripped == "":
        return None, None
    if stripped.casefold() in {
        "nan", "+nan", "-nan", "inf", "+inf", "-inf",
        "infinity", "+infinity", "-infinity",
    }:
        return None, "non_finite"
    try:
        number = float(stripped)
    except ValueError:
        return stripped, None
    if not math.isfinite(number):
        return None, "non_finite"
    # Keep the source representation so negative telemetry is not normalized away.
    return stripped, None


def _quarantine_values(values: list[str]) -> list[str]:
    # Exclude the schema label slot, or the final candidate when the row is short.
    label_index = len(CANONICAL_COLUMNS) - 1
    if len(values) > label_index:
        return [value for index, value in enumerate(values) if index != label_index]
    return values[:-1]


def _feature_hash(row: dict[str, str | None]) -> str:
    values = [row.get(name) for name in FEATURE_COLUMNS]
    canonical = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _chunked_rows(
    rows: Iterator[tuple[int, dict[str, str | None], str | None]],
    chunk_size: int,
) -> Iterator[tuple[int, dict[str, str | None], str | None]]:
    chunk: list[tuple[int, dict[str, str | None], str | None]] = []
    for row in rows:
        chunk.append(row)
        if len(chunk) == chunk_size:
            yield from chunk
            chunk.clear()
    yield from chunk


def _file_rows(
    source: Path,
    *,
    expected_headered: bool,
    quarantine_writer: csv.DictWriter,
    summary: dict[str, Any],
) -> Iterator[tuple[int, dict[str, str | None], str | None]]:
    try:
        handle = source.open("r", encoding="utf-8-sig", errors="replace", newline="")
    except OSError:
        raise
    with handle:
        reader = csv.reader(handle, strict=True)
        try:
            first = next(reader)
        except StopIteration:
            summary["quality_status"] = "questionable"
            summary["warnings"].append("empty_file")
            return
        except csv.Error as error:
            summary["quality_status"] = "questionable"
            summary["warnings"].append(f"csv_parse_error:{error}")
            summary["truncated_or_malformed"] = True
            return
        summary["encoding_replacement_characters"] += sum(
            item.count("\ufffd") for item in first
        )
        if expected_headered:
            actual_headers = _unique_headers(first)
            summary["header_matches_schema"] = actual_headers == CANONICAL_COLUMNS
            headers = actual_headers
            if not summary["header_matches_schema"]:
                summary["warnings"].append("header_schema_mismatch")
                summary["quality_status"] = "questionable"
            first_data_row_number = 2
        else:
            headers = CANONICAL_COLUMNS
            first_data_row_number = 1
            if len(first) != len(CANONICAL_COLUMNS):
                summary["rows_seen"] += 1
                summary["rows_quarantined"] += 1
                summary["truncated_or_malformed"] = True
                quarantine_writer.writerow({
                    "source_file": source.name,
                    "row_number": 1,
                    "reason": f"row_width:{len(first)}_expected:{len(CANONICAL_COLUMNS)}",
                    "raw_record": json.dumps(_quarantine_values(first), ensure_ascii=False),
                })
                summary["quality_status"] = "questionable"
                if sum(item.count("\ufffd") for item in first):
                    summary["encoding_replacement_characters"] += sum(
                        item.count("\ufffd") for item in first
                    )
                first = []
                first_data_row_number = 2

        if not headers or len(headers) != len(CANONICAL_COLUMNS):
            summary["truncated_or_malformed"] = True
            summary["quality_status"] = "questionable"
            return
        if expected_headered and not summary["header_matches_schema"]:
            summary["truncated_or_malformed"] = True
            return
        if len(set(headers)) != len(headers):
            summary["warnings"].append("duplicate_headers_disambiguated")
        logical_row = first_data_row_number
        rows = chain((first,), reader) if not expected_headered and first else iter(reader)
        while True:
            try:
                values = next(rows)
            except StopIteration:
                break
            except csv.Error as error:
                summary["truncated_or_malformed"] = True
                summary["quality_status"] = "questionable"
                summary["warnings"].append(f"csv_parse_error:{error}")
                quarantine_writer.writerow({
                    "source_file": source.name,
                    "row_number": reader.line_num,
                    "reason": f"csv_parse_error:{error}",
                    "raw_record": "",
                })
                summary["rows_quarantined"] += 1
                break

            row_number = logical_row
            logical_row += 1
            summary["rows_seen"] += 1
            replacement_count = sum(item.count("\ufffd") for item in values)
            summary["encoding_replacement_characters"] += replacement_count
            if replacement_count:
                summary["encoding_anomalies"] += 1
            if tuple(_unique_headers(values)) == CANONICAL_COLUMNS:
                summary["repeated_headers"] += 1
                summary["rows_quarantined"] += 1
                summary["quality_status"] = "questionable"
                quarantine_writer.writerow({
                    "source_file": source.name,
                    "row_number": row_number,
                    "reason": "repeated_header",
                    "raw_record": json.dumps(values, ensure_ascii=False),
                })
                continue
            if replacement_count:
                summary["rows_quarantined"] += 1
                summary["quality_status"] = "questionable"
                quarantine_writer.writerow({
                    "source_file": source.name,
                    "row_number": row_number,
                    "reason": "unresolved_encoding_replacement_character",
                    "raw_record": json.dumps(
                        _quarantine_values(values),
                        ensure_ascii=False,
                    ),
                })
                continue
            if len(values) != len(headers):
                summary["rows_quarantined"] += 1
                summary["quality_status"] = "questionable"
                summary["truncated_or_malformed"] = True
                quarantine_writer.writerow({
                    "source_file": source.name,
                    "row_number": row_number,
                    "reason": f"row_width:{len(values)}_expected:{len(headers)}",
                    "raw_record": json.dumps(_quarantine_values(values), ensure_ascii=False),
                })
                continue
            cleaned: dict[str, str | None] = {}
            label = None
            invalid_numeric: list[str] = []
            non_finite_count = 0
            for name, raw_value in zip(headers, values):
                if name.casefold() == LABEL_COLUMN.casefold():
                    label = raw_value.strip() or None
                    continue
                cleaned_value, issue = _clean_cell(raw_value)
                cleaned[name] = cleaned_value
                if issue == "non_finite":
                    non_finite_count += 1
                elif cleaned_value is not None and name in NUMERIC_COLUMNS:
                    try:
                        float(cleaned_value)
                    except ValueError:
                        invalid_numeric.append(name)
            if non_finite_count:
                summary["non_finite_values_as_missing"] += non_finite_count
            if invalid_numeric:
                summary["rows_quarantined"] += 1
                summary["quality_status"] = "questionable"
                quarantine_writer.writerow({
                    "source_file": source.name,
                    "row_number": row_number,
                    "reason": "non_numeric_feature:" + ",".join(invalid_numeric),
                    "raw_record": json.dumps(cleaned, ensure_ascii=False),
                })
                continue
            if label is None:
                summary["missing_labels"] += 1
            yield row_number, cleaned, label


def process_cicids2017(
    raw_dir: str | Path,
    output_dir: str | Path,
    *,
    chunk_size: int = 4096,
    duplicate_policy: str = "retain_and_group",
    required_files: tuple[str, ...] = EXPECTED_FILES,
    header_config: Mapping[str, bool] | None = None,
) -> DatasetProcessingResult:
    """Preprocess one configured CICIDS2017 directory without replacing outputs."""
    raw_root = Path(raw_dir).expanduser().resolve()
    destination = Path(output_dir).expanduser().resolve()
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        raise ValueError("chunk_size must be a positive integer.")
    if duplicate_policy not in {"retain_and_group", "drop_duplicates"}:
        raise ValueError(
            "duplicate_policy must be retain_and_group or drop_duplicates."
        )
    if not raw_root.is_dir():
        raise FileNotFoundError(f"CICIDS raw data directory does not exist: {raw_root}")
    if destination == raw_root or raw_root in destination.parents:
        raise ValueError("Processed output must not be inside the raw data directory.")
    if any(Path(name).name != name or name in {"", ".", ".."} for name in required_files):
        raise ValueError("required_files entries must be plain filenames.")
    if destination.exists():
        raise FileExistsError(
            f"Output already exists; refusing to overwrite: {destination}"
        )
    missing = [name for name in required_files if not (raw_root / name).is_file()]
    if missing:
        raise FileNotFoundError(
            "Required CICIDS2017 files are missing: " + ", ".join(missing)
        )
    configured_headers = (
        {filename: filename in HEADERED_FILES for filename in required_files}
        if header_config is None
        else dict(header_config)
    )
    if set(configured_headers) != set(required_files) or any(
        not isinstance(value, bool) for value in configured_headers.values()
    ):
        raise ValueError(
            "header_config must provide an explicit boolean for every required file."
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    seen: dict[str, dict[str, Any]] = {}
    summaries: dict[str, dict[str, Any]] = {}
    total_kept = total_quarantined = total_duplicates = 0
    temp = tempfile.TemporaryDirectory(
        prefix=f".{destination.name}.staging-", dir=destination.parent
    )
    staging = Path(temp.name)
    try:
        quarantine_path = staging / "quarantine.csv"
        labels_path = staging / "evaluation_labels.jsonl"
        duplicates_path = staging / "duplicates.jsonl"
        with (
            quarantine_path.open("w", encoding="utf-8", newline="") as quarantine_file,
            labels_path.open("w", encoding="utf-8") as labels_file,
            duplicates_path.open("w", encoding="utf-8") as duplicates_file,
        ):
            quarantine_writer = csv.DictWriter(
                quarantine_file,
                fieldnames=("source_file", "row_number", "reason", "raw_record"),
            )
            quarantine_writer.writeheader()
            for filename in required_files:
                source = raw_root / filename
                source_hash = _sha256(source)
                summary: dict[str, Any] = {
                    "source_file": filename,
                    "source_sha256": source_hash,
                    "source_size_bytes": source.stat().st_size,
                    "header_present": configured_headers[filename],
                    "header_matches_schema": None,
                    "expected_columns": len(CANONICAL_COLUMNS),
                    "rows_seen": 0,
                    "rows_written": 0,
                    "rows_quarantined": 0,
                    "duplicate_rows": 0,
                    "missing_labels": 0,
                    "non_finite_values_as_missing": 0,
                    "encoding_anomalies": 0,
                    "encoding_replacement_characters": 0,
                    "repeated_headers": 0,
                    "truncated_or_malformed": False,
                    "truncation_suspected": False,
                    "quality_status": "usable",
                    "warnings": [],
                }
                summaries[filename] = summary
                output_path = staging / f"{Path(filename).stem}.normalized.csv"
                fieldnames = (
                    "record_id",
                    "duplicate_group_id",
                    "source_file",
                    "source_row_number",
                    *FEATURE_COLUMNS,
                )
                with output_path.open("w", encoding="utf-8", newline="") as output_file:
                    writer = csv.DictWriter(output_file, fieldnames=fieldnames)
                    writer.writeheader()
                    rows = _file_rows(
                        source,
                        expected_headered=summary["header_present"],
                        quarantine_writer=quarantine_writer,
                        summary=summary,
                    )
                    for row_number, features, label in _chunked_rows(rows, chunk_size):
                        telemetry_hash = _feature_hash(features)
                        group_id = f"dup-{telemetry_hash[:24]}"
                        record_id = hashlib.sha256(
                            f"CICIDS2017:{filename}:{row_number}".encode("utf-8")
                        ).hexdigest()
                        first = seen.get(telemetry_hash)
                        is_duplicate = first is not None
                        if is_duplicate:
                            summary["duplicate_rows"] += 1
                            total_duplicates += 1
                            duplicates_file.write(json.dumps({
                                "record_id": record_id,
                                "duplicate_group_id": group_id,
                                "source_file": filename,
                                "row_number": row_number,
                                "first_record_id": first["record_id"],
                                "first_source_file": first["source_file"],
                                "first_row_number": first["row_number"],
                                "policy": duplicate_policy,
                            }, ensure_ascii=False) + "\n")
                        else:
                            seen[telemetry_hash] = {
                                "record_id": record_id,
                                "source_file": filename,
                                "row_number": row_number,
                            }
                        if is_duplicate and duplicate_policy == "drop_duplicates":
                            continue
                        writer.writerow({
                            "record_id": record_id,
                            "duplicate_group_id": group_id,
                            "source_file": filename,
                            "source_row_number": row_number,
                            **features,
                        })
                        labels_file.write(json.dumps({
                            "record_id": record_id,
                            "duplicate_group_id": group_id,
                            "source_file": filename,
                            "row_number": row_number,
                            "label": label,
                        }, ensure_ascii=False) + "\n")
                        summary["rows_written"] += 1
                        total_kept += 1
                total_quarantined += summary["rows_quarantined"]
                if summary["rows_quarantined"]:
                    summary["warnings"].append(
                        f"rows_quarantined:{summary['rows_quarantined']}"
                    )
                if summary["non_finite_values_as_missing"]:
                    summary["warnings"].append("non_finite_values_as_missing")
                if summary["encoding_replacement_characters"]:
                    summary["quality_status"] = "questionable"
                    summary["warnings"].append("encoding_replacement_characters")
                if summary["source_size_bytes"] < 1024:
                    summary["quality_status"] = "questionable"
                    summary["warnings"].append("source_file_unusually_small")
                if (
                    summary["source_size_bytes"] >= 1024 * 1024
                    and (
                        summary["source_size_bytes"]
                        & (summary["source_size_bytes"] - 1)
                    ) == 0
                ):
                    summary["quality_status"] = "questionable"
                    summary["truncation_suspected"] = True
                    summary["warnings"].append("source_size_exact_power_of_two_boundary")
                if summary["rows_seen"] == 0:
                    summary["quality_status"] = "questionable"
                    summary["warnings"].append("no_data_rows")
            quarantine_file.flush()
            labels_file.flush()
            duplicates_file.flush()

        manifest = {
            "schema_version": 1,
            "dataset": "CICIDS2017",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_directory": str(raw_root),
            "output_directory": str(destination),
            "expected_columns": len(CANONICAL_COLUMNS),
            "columns": list(CANONICAL_COLUMNS),
            "label_column_excluded_from_runtime": LABEL_COLUMN,
            "chunk_size": chunk_size,
            "header_config": configured_headers,
            "duplicate_policy": duplicate_policy,
            "duplicate_hash_scope": "ordered telemetry features only; labels excluded",
            "duplicate_grouping_prevents_split_leakage": True,
            "quarantine_file": "quarantine.csv",
            "offline_labels_file": "evaluation_labels.jsonl",
            "duplicates_file": "duplicates.jsonl",
            "total_rows_written": total_kept,
            "total_rows_quarantined": total_quarantined,
            "total_duplicate_rows": total_duplicates,
            "files": summaries,
        }
        manifest_path = staging / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        # Exclusive mkdir prevents a concurrent or pre-existing output from being replaced.
        destination.mkdir()
        try:
            for item in staging.iterdir():
                item.rename(destination / item.name)
        except OSError:
            # Only remove files published by this call; never touch a pre-existing path.
            for item in destination.iterdir():
                if item.is_file():
                    item.unlink()
            destination.rmdir()
            raise
        return DatasetProcessingResult(
            output_dir=destination,
            manifest_path=destination / "manifest.json",
            manifest=manifest,
        )
    finally:
        temp.cleanup()


def read_manifest(directory: str | Path) -> dict[str, Any]:
    path = Path(directory) / "manifest.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise FileNotFoundError(f"Dataset manifest not found: {path}") from error
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Dataset manifest is unreadable: {path}") from error
    if not isinstance(data, dict) or data.get("dataset") != "CICIDS2017":
        raise ValueError(f"Invalid CICIDS2017 manifest: {path}")
    return data
