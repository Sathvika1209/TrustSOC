"""Explicit offline-only joins between completed decisions and CICIDS labels."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any
from uuid import uuid4

from ingestion.models import remove_ground_truth


def join_offline_labels(
    predictions_path: str | Path,
    labels_path: str | Path,
    output_path: str | Path,
) -> int:
    """Join completed prediction JSONL to labels without exposing labels at runtime."""
    predictions = Path(predictions_path).expanduser().resolve()
    labels = Path(labels_path).expanduser().resolve()
    output = Path(output_path).expanduser().resolve()
    if not predictions.is_file():
        raise FileNotFoundError(f"Predictions file does not exist: {predictions}")
    if not labels.is_file():
        raise FileNotFoundError(f"Offline labels file does not exist: {labels}")
    if output in {predictions, labels}:
        raise ValueError("Output must be separate from predictions and labels.")
    if output.exists():
        raise FileExistsError(f"Refusing to overwrite evaluation output: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(
        prefix=f".{output.name}.evaluation-", dir=output.parent
    ) as temporary:
        temporary_dir = Path(temporary)
        database_path = temporary_dir / "labels.sqlite3"
        staged_output = temporary_dir / "joined.jsonl"
        connection = sqlite3.connect(database_path)
        joined_count = 0
        try:
            connection.execute(
                "CREATE TABLE labels ("
                "record_id TEXT PRIMARY KEY, label_json TEXT NOT NULL, "
                "duplicate_group_id TEXT)"
            )
            with labels.open("r", encoding="utf-8") as source:
                for line_number, line in enumerate(source, start=1):
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise ValueError(
                            f"Invalid label JSONL at line {line_number}."
                        ) from error
                    if not isinstance(item, dict):
                        raise ValueError(
                            f"Label record at line {line_number} must be an object."
                        )
                    record_id = item.get("record_id")
                    if not isinstance(record_id, str) or not record_id:
                        raise ValueError(
                            f"Label record at line {line_number} lacks record_id."
                        )
                    label_json = json.dumps(item.get("label"), allow_nan=False)
                    try:
                        connection.execute(
                            "INSERT INTO labels (record_id, label_json, duplicate_group_id) "
                            "VALUES (?, ?, ?)",
                            (record_id, label_json, item.get("duplicate_group_id")),
                        )
                    except sqlite3.IntegrityError as error:
                        raise ValueError(
                            f"Duplicate offline label record_id: {record_id}."
                        ) from error

            with (
                predictions.open("r", encoding="utf-8") as source,
                staged_output.open("w", encoding="utf-8") as destination,
            ):
                for line_number, line in enumerate(source, start=1):
                    try:
                        prediction = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise ValueError(
                            f"Invalid prediction JSONL at line {line_number}."
                        ) from error
                    if not isinstance(prediction, dict):
                        raise ValueError(
                            f"Prediction at line {line_number} must be an object."
                        )
                    clean_prediction, removed = remove_ground_truth(prediction)
                    if removed:
                        raise ValueError(
                            "Prediction records must be label-free before offline "
                            f"evaluation (line {line_number}: {', '.join(removed)})."
                        )
                    record_id = prediction.get("record_id") or prediction.get("event_id")
                    if not isinstance(record_id, str) or not record_id:
                        raise ValueError(
                            f"Prediction at line {line_number} lacks record_id or event_id."
                        )
                    match = connection.execute(
                        "SELECT label_json, duplicate_group_id "
                        "FROM labels WHERE record_id = ?",
                        (record_id,),
                    ).fetchone()
                    if match is None:
                        raise ValueError(
                            f"No offline CICIDS label exists for record_id {record_id!r}."
                        )
                    output_record: dict[str, Any] = {
                        "record_id": record_id,
                        "prediction": clean_prediction,
                        "ground_truth": {
                            "label": json.loads(match[0]),
                            "duplicate_group_id": match[1],
                        },
                    }
                    destination.write(
                        json.dumps(output_record, ensure_ascii=False, allow_nan=False)
                        + "\n"
                    )
                    joined_count += 1
                destination.flush()
                os.fsync(destination.fileno())
            connection.commit()
        finally:
            connection.close()

        if joined_count == 0:
            raise ValueError("Prediction file contains no records to evaluate.")
        _publish_exclusive(staged_output, output)
    return joined_count


def _publish_temp_exclusively(temp_output: Path, output: Path) -> None:
    """Atomically publish a completed staging file without overwriting output."""
    try:
        os.link(temp_output, output)
    except FileExistsError:
        raise
    except OSError as error:
        if error.errno not in {
            errno.EACCES,
            errno.EPERM,
            errno.EXDEV,
            errno.ENOTSUP,
        } and not isinstance(error, PermissionError):
            raise
        if os.name == "nt":
            # On Windows, os.rename invokes MoveFileExW without overwrite flags,
            # making the completed file visible atomically while raising FileExistsError
            # if output already exists.
            os.rename(temp_output, output)
            return
        raise OSError(
            error.errno or errno.ENOTSUP,
            "Cannot guarantee atomic exclusive publication without "
            f"hard-link support on this filesystem: {output}",
        ) from error
    else:
        temp_output.unlink(missing_ok=True)


def _exclusive_copy_publish(staged_output: Path, output: Path) -> None:
    """Copy staged output to a private temp file and publish atomically."""
    if os.name not in {"posix", "nt"}:
        raise OSError(
            errno.ENOTSUP,
            "Atomic exclusive publication is only supported on POSIX and Windows.",
        )
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    temp_output = output.parent / f".{output.name}.publish-{uuid4().hex}.tmp"
    descriptor = os.open(temp_output, flags, 0o600)
    handle = None
    try:
        handle = os.fdopen(descriptor, "wb")
        with staged_output.open("rb") as source:
            shutil.copyfileobj(source, handle)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        _publish_temp_exclusively(temp_output, output)
    except BaseException:
        if handle is None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        elif not handle.closed:
            try:
                handle.close()
            except OSError:
                pass
        temp_output.unlink(missing_ok=True)
        raise
    staged_output.unlink(missing_ok=True)


def _publish_exclusive(staged_output: Path, output: Path) -> None:
    """Publish staged output exclusively across POSIX and Windows hosts."""
    if os.name == "posix":
        try:
            os.link(staged_output, output)
        except FileExistsError:
            raise
        except OSError as error:
            if error.errno in {
                errno.EACCES,
                errno.EPERM,
                errno.EXDEV,
                errno.ENOTSUP,
            } or isinstance(error, PermissionError):
                raise OSError(
                    error.errno or errno.ENOTSUP,
                    "Cannot guarantee atomic exclusive publication without "
                    f"hard-link support on this filesystem: {output}",
                ) from error
            raise
        else:
            staged_output.unlink(missing_ok=True)
            return
    elif os.name == "nt":
        try:
            os.link(staged_output, output)
        except FileExistsError:
            raise
        except OSError as error:
            if error.errno not in {
                errno.EACCES,
                errno.EPERM,
                errno.EXDEV,
                errno.ENOTSUP,
            } and not isinstance(error, PermissionError):
                raise
            _exclusive_copy_publish(staged_output, output)
        else:
            staged_output.unlink(missing_ok=True)
            return
    else:
        raise OSError(
            errno.ENOTSUP,
            "Atomic exclusive publication is only supported on POSIX and Windows.",
        )
