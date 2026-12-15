"""Focused tests for canonical alert adapters and CICIDS2017 processing."""

import csv
import errno
import json
import math
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.context_analysis import ContextAnalysisAgent  # noqa: E402
from decision.contracts import (  # noqa: E402
    EvidenceKind,
    investigation_context_from_alert,
)
from ingestion.adapters import AdapterError, normalize_event  # noqa: E402
from ingestion.cicids2017 import (  # noqa: E402
    CANONICAL_COLUMNS,
    CICIDS_COLUMNS,
    process_cicids2017,
)
from ingestion.evaluation import (  # noqa: E402
    _exclusive_copy_publish,
    _publish_exclusive,
    join_offline_labels,
)
from ingestion.models import CanonicalSOCAlert, NormalizedSeverity  # noqa: E402


class CanonicalAlertTests(unittest.TestCase):
    def test_typed_contract_normalizes_severity_and_validates_addresses(self):
        event = CanonicalSOCAlert(
            event_id="event-1",
            source_type="generic_siem_json",
            event_timestamp="2024-01-02T03:04:05+02:00",
            severity_original="Sev 1",
            severity_normalized="high",
            source_ip="192.0.2.1",
            source_port="443",
        )

        self.assertEqual(event.event_timestamp.isoformat(), "2024-01-02T01:04:05+00:00")
        self.assertEqual(event.source_ip, "192.0.2.1")
        self.assertEqual(event.source_port, 443)
        self.assertIs(event.severity_normalized, NormalizedSeverity.HIGH)
        for kwargs, message in (
            ({"source_ip": "not-an-ip"}, "valid IP"),
            ({"destination_port": 65536}, "0 through 65535"),
            ({"event_timestamp": "2024-01-02T03:04:05"}, "timezone"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(ValueError, message):
                CanonicalSOCAlert(**kwargs)

    def test_generic_siem_mapping_preserves_source_fields_and_reports_quality(self):
        event = normalize_event({
            "id": "siem-1",
            "@timestamp": "2024-01-02T03:04:05Z",
            "severity": "Warning",
            "category": "network_intrusion",
            "event_type": "threshold_crossed",
            "src_ip": "192.0.2.12",
            "dst_port": 443,
            "vendor_custom": {"signal": "test"},
            "Label": "MUST_NOT_ENTER_RUNTIME",
        })

        self.assertEqual(event.event_id, "siem-1")
        self.assertEqual(event.event_category, "network_intrusion")
        self.assertEqual(event.event_type, "threshold_crossed")
        self.assertIs(event.severity_normalized, NormalizedSeverity.MEDIUM)
        self.assertEqual(event.severity_original, "Warning")
        self.assertEqual(event.source_ip, "192.0.2.12")
        self.assertIn("vendor_custom", event.unknown_fields)
        self.assertNotIn("Label", json.dumps(event.to_dict()))
        self.assertIn("source_ip", event.field_provenance)
        self.assertEqual(
            event.to_workflow_alert()["evidence_provenance"]["canonical_event"]["event_id"],
            "siem-1",
        )

    def test_invalid_source_fields_and_unknown_format_are_structured(self):
        with self.assertRaises(AdapterError) as invalid_ip:
            normalize_event({"alert_id": "x", "src_ip": "999.1.1.1"})
        self.assertEqual(invalid_ip.exception.code, "invalid_source_ip")
        self.assertEqual(invalid_ip.exception.issues[0].field, "src_ip")

        with self.assertRaises(AdapterError) as invalid_port:
            normalize_event(
                {"alert_id": "x", "dst_port": 70000},
                source_type="generic_siem_json",
            )
        self.assertEqual(invalid_port.exception.code, "invalid_destination_port")

        with self.assertRaises(AdapterError) as unsupported:
            normalize_event({"something_unrelated": "value"})
        self.assertEqual(unsupported.exception.code, "unsupported_payload")
        with self.assertRaises(AdapterError) as unknown:
            normalize_event({"alert_id": "x"}, source_type="unsupported_vendor")
        self.assertEqual(unknown.exception.code, "unsupported_source_type")
        with self.assertRaises(AdapterError) as malformed_csv:
            normalize_event(
                "Destination Port,Flow Duration\n443\n",
                source_type="network_flow_csv",
            )
        self.assertEqual(malformed_csv.exception.code, "csv_row_width")
        with self.assertRaises(AdapterError) as bad_priority:
            normalize_event(
                "<999>1 2024-01-02T03:04:05Z host app 22 ID47 - denied",
                source_type="syslog",
            )
        self.assertEqual(bad_priority.exception.code, "invalid_syslog_priority")

    def test_invalid_timestamp_is_explicit_and_never_used_as_a_fact(self):
        event = normalize_event({
            "alert_id": "bad-time",
            "timestamp": "yesterday sometime",
        })
        self.assertIsNone(event.event_timestamp)
        self.assertIn("event_timestamp", event.invalid_fields)
        self.assertTrue(any(
            issue.code == "invalid_timestamp" for issue in event.quality_warnings
        ))

    def test_syslog_structured_and_unstructured_events(self):
        structured = normalize_event(
            "<34>1 2024-01-02T03:04:05Z firewall auth 22 ID47 [meta@1 x=\"y\"] denied",
            source_type="syslog",
        )
        self.assertEqual(structured.source_system, "auth")
        self.assertEqual(structured.severity_original, 2)
        self.assertIs(structured.severity_normalized, NormalizedSeverity.CRITICAL)
        self.assertEqual(structured.description, "denied")
        self.assertEqual(structured.raw_event["structured_data"], '[meta@1 x="y"]')

        unstructured = normalize_event(
            "firewall denied connection from 192.0.2.1",
            source_type="syslog",
        )
        self.assertEqual(unstructured.event_type, "unstructured_syslog")
        self.assertIn("192.0.2.1", unstructured.description)

    def test_network_flow_csv_and_generic_edr_are_supported(self):
        flow = normalize_event(
            "Destination Port,Total Fwd Packets,Label\n443,10,ATTACK\n",
            source_type="network_flow_csv",
        )
        self.assertEqual(flow.destination_port, 443)
        self.assertNotIn("ATTACK", json.dumps(flow.to_dict()))

        endpoint = normalize_event({
            "event_id": "edr-1",
            "hostname": "workstation-1",
            "process_name": "powershell.exe",
            "command_line": "powershell -NoProfile",
            "username": "analyst",
        }, source_type="generic_edr_json")
        self.assertEqual(endpoint.source_type, "generic_edr_json")
        self.assertEqual(endpoint.host["name"], "workstation-1")
        workflow_alert = endpoint.to_workflow_alert()
        self.assertIn("endpoint_telemetry", workflow_alert["evidence_provenance"])

    def test_cicids_adapter_excludes_ground_truth_from_all_runtime_fields(self):
        event = normalize_event({
            "record_id": "record-42",
            "duplicate_group_id": "dup-42",
            "source_file": "Tuesday.csv",
            "source_row_number": "17",
            "Destination Port": "443",
            "Flow Duration": "-1",
            "Label": "ATTACK",
        }, source_type="cicids2017")
        runtime = event.to_workflow_alert()
        self.assertEqual(event.event_id, "record-42")
        self.assertEqual(event.network_telemetry["Flow Duration"], -1)
        self.assertEqual(event.source_metadata["source_file"], "Tuesday.csv")
        self.assertNotIn("Label", json.dumps(event.to_dict()))
        self.assertNotIn("ATTACK", json.dumps(runtime))
        variant = normalize_event({
            "Destination Port": 443,
            "CICIDS Label": "PRIVATE_LABEL",
        }, source_type="cicids2017")
        self.assertNotIn("PRIVATE_LABEL", json.dumps(variant.to_dict()))

    def test_cicids_non_finite_values_are_explicitly_missing(self):
        event = normalize_event({
            "Destination Port": 443,
            "Flow Duration": math.nan,
            "Flow Bytes/s": math.inf,
        }, source_type="cicids2017")
        self.assertIsNone(event.network_telemetry["Flow Duration"])
        self.assertIsNone(event.network_telemetry["Flow Bytes/s"])
        self.assertEqual(
            sum(issue.code == "non_finite_numeric" for issue in event.quality_warnings),
            2,
        )
        with self.assertRaises(AdapterError) as malformed:
            normalize_event({
                "Destination Port": 443,
                "Flow Duration": "not-a-number",
            }, source_type="cicids2017")
        self.assertEqual(malformed.exception.code, "invalid_numeric_feature")


class CICIDSProcessingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.raw = self.root / "raw"
        self.raw.mkdir()
        self.output = self.root / "processed"

    @staticmethod
    def record(*, label="BENIGN", duration="10", flow_rate="1.5"):
        row = {name: "0" for name in CANONICAL_COLUMNS}
        row["Destination Port"] = "443"
        row["Flow Duration"] = duration
        row["Flow Bytes/s"] = flow_rate
        row["Label"] = label
        return [row[name] for name in CICIDS_COLUMNS]

    def write_headered(self, name, rows):
        path = self.raw / name
        with path.open("w", encoding="utf-8", newline="") as destination:
            writer = csv.writer(destination)
            writer.writerow(CICIDS_COLUMNS)
            writer.writerows(rows)
        return path

    def write_headerless(self, name, rows):
        path = self.raw / name
        with path.open("w", encoding="utf-8", newline="") as destination:
            csv.writer(destination).writerows(rows)
        return path

    def test_header_modes_chunk_boundary_duplicates_and_label_isolation(self):
        headers = ("headered.csv", "headerless.csv")
        duplicate = self.record(label="BENIGN")
        duplicate_label_variant = self.record(label="ATTACK")
        negative_and_inf = self.record(
            label="BENIGN", duration="-5", flow_rate="Infinity"
        )
        malformed = self.record()[:-1]
        self.write_headered(
            headers[0],
            [duplicate, duplicate_label_variant, list(CICIDS_COLUMNS), malformed, negative_and_inf],
        )
        self.write_headerless(headers[1], [duplicate])

        result = process_cicids2017(
            self.raw,
            self.output,
            chunk_size=1,
            required_files=headers,
            header_config={"headered.csv": True, "headerless.csv": False},
        )
        manifest = result.manifest
        self.assertEqual(manifest["expected_columns"], 79)
        self.assertEqual(manifest["total_duplicate_rows"], 2)
        self.assertEqual(manifest["total_rows_quarantined"], 2)
        self.assertEqual(manifest["duplicate_policy"], "retain_and_group")
        self.assertEqual(manifest["files"]["headered.csv"]["repeated_headers"], 1)

        output_file = self.output / "headered.normalized.csv"
        with output_file.open(encoding="utf-8", newline="") as source:
            reader = csv.DictReader(source)
            self.assertNotIn("Label", reader.fieldnames)
            rows = list(reader)
        self.assertEqual(rows[0]["duplicate_group_id"], rows[1]["duplicate_group_id"])
        self.assertEqual(rows[2]["Flow Duration"], "-5")
        self.assertEqual(rows[2]["Flow Bytes/s"], "")
        self.assertEqual(
            manifest["files"]["headered.csv"]["non_finite_values_as_missing"], 1
        )

        label_records = [
            json.loads(line)
            for line in (self.output / "evaluation_labels.jsonl")
            .read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [item["label"] for item in label_records[:2]],
            ["BENIGN", "ATTACK"],
        )
        with self.assertRaises(FileExistsError):
            process_cicids2017(
                self.raw,
                self.output,
                required_files=headers,
                header_config={"headered.csv": True, "headerless.csv": False},
            )

    def test_drop_duplicate_policy_records_excluded_duplicate(self):
        filename = "headerless.csv"
        row = self.record()
        self.write_headerless(filename, [row, row])
        output = self.root / "dropped"
        result = process_cicids2017(
            self.raw,
            output,
            chunk_size=1,
            duplicate_policy="drop_duplicates",
            required_files=(filename,),
            header_config={filename: False},
        )
        self.assertEqual(result.manifest["total_rows_written"], 1)
        self.assertEqual(result.manifest["total_duplicate_rows"], 1)
        duplicate = json.loads(
            (output / "duplicates.jsonl").read_text(encoding="utf-8").strip()
        )
        self.assertEqual(duplicate["policy"], "drop_duplicates")
        self.assertTrue(duplicate["first_record_id"])

    def test_invalid_numeric_rows_are_quarantined_and_negative_values_survive(self):
        filename = "headerless.csv"
        invalid = self.record(duration="not-a-number")
        negative = self.record(duration="-99")
        self.write_headerless(filename, [invalid, negative])
        result = process_cicids2017(
            self.raw,
            self.output,
            required_files=(filename,),
            header_config={filename: False},
        )
        self.assertEqual(result.manifest["total_rows_quarantined"], 1)
        with (self.output / "headerless.normalized.csv").open(
            encoding="utf-8", newline=""
        ) as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(rows[0]["Flow Duration"], "-99")
        with (self.output / "quarantine.csv").open(
            encoding="utf-8", newline=""
        ) as source:
            quarantine = list(csv.DictReader(source))
        self.assertIn("non_numeric_feature", quarantine[0]["reason"])

    def test_unresolved_encoding_replacement_is_quarantined_without_label(self):
        filename = "headerless.csv"
        row = self.record()
        row[1] = "invalid-\xff"
        raw_line = ",".join(row) + "\n"
        (self.raw / filename).write_bytes(raw_line.encode("latin-1"))
        result = process_cicids2017(
            self.raw,
            self.output,
            required_files=(filename,),
            header_config={filename: False},
        )
        self.assertEqual(
            result.manifest["files"][filename]["encoding_anomalies"],
            1,
        )
        self.assertEqual(result.manifest["total_rows_quarantined"], 1)
        with (self.output / "quarantine.csv").open(
            encoding="utf-8", newline=""
        ) as source:
            row = next(csv.DictReader(source))
        self.assertIn("unresolved_encoding_replacement_character", row["reason"])
        self.assertNotIn("BENIGN", row["raw_record"])


class OfflineEvaluationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_labels_join_only_after_inference_by_stable_record_id(self):
        predictions = self.root / "predictions.jsonl"
        labels = self.root / "labels.jsonl"
        output = self.root / "joined.jsonl"
        predictions.write_text(
            json.dumps({
                "record_id": "record-1",
                "decision_id": "decision-1",
                "decision_status": "partial",
            }) + "\n",
            encoding="utf-8",
        )
        labels.write_text(
            json.dumps({
                "record_id": "record-1",
                "duplicate_group_id": "dup-1",
                "label": "ATTACK",
            }) + "\n",
            encoding="utf-8",
        )

        self.assertEqual(join_offline_labels(predictions, labels, output), 1)
        joined = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(joined["prediction"]["decision_id"], "decision-1")
        self.assertEqual(joined["ground_truth"]["label"], "ATTACK")
        self.assertEqual(joined["ground_truth"]["duplicate_group_id"], "dup-1")
        self.assertNotIn("ATTACK", predictions.read_text(encoding="utf-8"))
        with self.assertRaises(FileExistsError):
            join_offline_labels(predictions, labels, output)

    def test_evaluator_rejects_predictions_already_containing_ground_truth(self):
        predictions = self.root / "predictions.jsonl"
        labels = self.root / "labels.jsonl"
        output = self.root / "joined.jsonl"
        predictions.write_text(
            json.dumps({"record_id": "record-1", "target_label": "ATTACK"}) + "\n",
            encoding="utf-8",
        )
        labels.write_text(
            json.dumps({"record_id": "record-1", "label": "ATTACK"}) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "must be label-free"):
            join_offline_labels(predictions, labels, output)
        self.assertFalse(output.exists())

    def test_exclusive_copy_publish_refuses_overwrite_and_cleans_partial_output(self):
        staged = self.root / "staged.jsonl"
        output = self.root / "joined.jsonl"
        staged.write_text('{"record_id":"1"}\n', encoding="utf-8")

        _exclusive_copy_publish(staged, output)
        self.assertTrue(output.is_file())
        self.assertFalse(staged.exists())
        self.assertEqual(output.read_text(encoding="utf-8"), '{"record_id":"1"}\n')

        second_staged = self.root / "staged-two.jsonl"
        second_staged.write_text('{"record_id":"2"}\n', encoding="utf-8")
        with self.assertRaises(FileExistsError):
            _exclusive_copy_publish(second_staged, output)
        self.assertEqual(output.read_text(encoding="utf-8"), '{"record_id":"1"}\n')

        partial_output = self.root / "partial.jsonl"
        with patch("ingestion.evaluation.shutil.copyfileobj", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                _exclusive_copy_publish(second_staged, partial_output)
        self.assertFalse(partial_output.exists())
        self.assertEqual(
            [p.name for p in self.root.glob("*.tmp")],
            [],
        )

        interrupted_output = self.root / "interrupted.jsonl"
        with patch("ingestion.evaluation.os.fsync", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                _exclusive_copy_publish(second_staged, interrupted_output)
        self.assertFalse(interrupted_output.exists())
        self.assertEqual(
            [p.name for p in self.root.glob("*.tmp")],
            [],
        )

    def test_publish_exclusive_uses_hard_link_on_posix_and_fails_safely_without_atomic_support(self):
        staged = self.root / "staged.jsonl"
        output = self.root / "linked.jsonl"
        staged.write_text('{"record_id":"posix"}\n', encoding="utf-8")

        with patch("ingestion.evaluation.os.name", "posix"), patch(
            "ingestion.evaluation.os.link"
        ) as link_mock:
            def create_link(_src, dst):
                Path(dst).write_text('{"record_id":"posix"}\n', encoding="utf-8")

            link_mock.side_effect = create_link
            _publish_exclusive(staged, output)
        link_mock.assert_called_once_with(staged, output)
        self.assertFalse(staged.exists())

        fallback_staged = self.root / "fallback.jsonl"
        fallback_output = self.root / "fallback-out.jsonl"
        fallback_staged.write_text('{"record_id":"fallback"}\n', encoding="utf-8")
        with patch("ingestion.evaluation.os.name", "posix"), patch(
            "ingestion.evaluation.os.link",
            side_effect=PermissionError(errno.EPERM, "link denied"),
        ):
            with self.assertRaises(OSError):
                _publish_exclusive(fallback_staged, fallback_output)
        self.assertFalse(fallback_output.exists())

        with patch("ingestion.evaluation.os.name", "posix"), patch(
            "ingestion.evaluation.os.link",
            side_effect=FileExistsError(errno.EEXIST, "already exists"),
        ):
            with self.assertRaises(FileExistsError):
                _publish_exclusive(fallback_staged, fallback_output)

    def test_exclusive_copy_publish_concurrent_reader_never_sees_partial_and_writers_race_safely(self):
        payload = "".join(f'{{"record_id":"r-{i}"}}\n' for i in range(500))
        staged = self.root / "concurrent-staged.jsonl"
        staged.write_text(payload, encoding="utf-8")
        output = self.root / "concurrent-out.jsonl"
        observed: list[str] = []
        stop_reading = threading.Event()

        def poll_reader():
            while not stop_reading.is_set():
                if output.exists():
                    try:
                        observed.append(output.read_text(encoding="utf-8"))
                        break
                    except OSError:
                        pass

        orig_copy = __import__("shutil").copyfileobj

        def slow_copy(src, dst):
            for chunk_index in range(5):
                orig_copy(src, dst, length=2048)
                if chunk_index == 0:
                    threading.Event().wait(0.01)

        reader = threading.Thread(target=poll_reader)
        reader.start()
        try:
            with patch("ingestion.evaluation.shutil.copyfileobj", side_effect=slow_copy):
                _exclusive_copy_publish(staged, output)
        finally:
            stop_reading.set()
            reader.join(timeout=2)

        self.assertEqual(output.read_text(encoding="utf-8"), payload)
        if observed:
            self.assertEqual(observed[0], payload)

        race_output = self.root / "race-out.jsonl"
        staged_a = self.root / "race-a.jsonl"
        staged_b = self.root / "race-b.jsonl"
        staged_a.write_text('{"winner":"a"}\n', encoding="utf-8")
        staged_b.write_text('{"winner":"b"}\n', encoding="utf-8")
        barrier = threading.Barrier(2)
        errors: list[BaseException] = []
        successes: list[str] = []

        def run_writer(tag: str, src: Path):
            barrier.wait()
            try:
                _exclusive_copy_publish(src, race_output)
                successes.append(tag)
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=run_writer, args=("a", staged_a))
        t2 = threading.Thread(target=run_writer, args=("b", staged_b))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], FileExistsError)
        self.assertEqual(
            [p.name for p in self.root.glob("*.tmp")],
            [],
        )


class CanonicalHandoffTests(unittest.TestCase):
    def test_security_event_context_endpoint_references_and_quality_reach_context(self):
        event = normalize_event({
            "event_id": "edr-handoff-1",
            "timestamp": "not-a-timestamp",
            "severity": "High",
            "event_type": "process_creation",
            "rule_id": "RULE-42",
            "detection_name": "Suspicious child process",
            "description": "PowerShell launched from script host",
            "hostname": "workstation-7",
            "device_id": "dev-77",
            "os": "Windows 11",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -NoProfile",
            "username": "analyst-a",
            "evidence_references": ["edr://event/edr-handoff-1"],
            "Label": "MUST_NOT_LEAK",
        }, source_type="generic_edr_json")

        workflow_alert = event.to_workflow_alert()
        context = investigation_context_from_alert(workflow_alert)
        by_path = {
            item.provenance.get("field_path"): item
            for item in context.evidence
        }

        self.assertIn("security_event_context.severity", by_path)
        self.assertIn("security_event_context.detection_name", by_path)
        self.assertIn("security_event_context.evidence_references", by_path)
        self.assertIn("endpoint.device_id", by_path)
        self.assertIn("endpoint.os", by_path)
        self.assertNotIn("network_flow", workflow_alert["evidence_provenance"])
        self.assertEqual(
            by_path["security_event_context.evidence_references"].value,
            ["edr://event/edr-handoff-1"],
        )
        self.assertEqual(
            by_path["security_event_context.severity"].kind,
            EvidenceKind.OBSERVED,
        )
        self.assertEqual(
            by_path["security_event_context.severity"].provenance["field_provenance"]["source_type"],
            "generic_edr_json",
        )
        self.assertIn("invalid_field:event_timestamp", context.missing_information)
        self.assertTrue(any(
            "invalid_timestamp" in item for item in context.limitations
        ))
        self.assertNotIn("MUST_NOT_LEAK", json.dumps(context.to_dict()))

        context_report = ContextAnalysisAgent().analyze(context)
        context_categories = context_report.metadata["context_categories"]
        self.assertEqual(
            context_categories["security_event_context"]["state"],
            "available",
        )
        self.assertEqual(
            context_categories["endpoint"]["state"],
            "available",
        )
        self.assertEqual(
            context_categories["network_flow"]["state"],
            "no_evidence",
        )

    def test_siem_missing_fields_and_field_provenance_are_preserved(self):
        event = normalize_event({
            "src_ip": "192.0.2.10",
            "dst_port": 443,
            "detection_name": "Outbound TLS check",
        }, source_type="generic_siem_json")

        workflow_alert = event.to_workflow_alert()
        context = investigation_context_from_alert(workflow_alert)
        by_path = {
            item.provenance.get("field_path"): item
            for item in context.evidence
        }

        self.assertIn("flow.source_ip", by_path)
        self.assertEqual(
            by_path["flow.source_ip"].provenance["field_provenance"]["source_field"],
            "src_ip",
        )
        self.assertEqual(
            by_path["flow.source_ip"].provenance["field_provenance"]["transformation"],
            "normalized",
        )
        self.assertIn("security_event_context.detection_name", by_path)
        self.assertIn("missing_field:event_id", context.missing_information)
        self.assertIn("missing_field:event_timestamp", context.missing_information)
        self.assertIn("missing_field:severity", context.missing_information)

    def test_empty_nested_and_nan_telemetry_not_classified_as_observed_while_zero_and_false_preserved(self):
        nan_flow = normalize_event(
            "record_id,Flow Bytes/s\nr-nan,NaN\n",
            source_type="network_flow_csv",
        )
        nan_workflow = nan_flow.to_workflow_alert()
        self.assertNotIn("network_flow", nan_workflow["evidence_provenance"])
        self.assertNotIn("flow", nan_workflow)
        self.assertNotIn("traffic", nan_workflow)
        nan_context = investigation_context_from_alert(nan_workflow)
        self.assertFalse(any(
            item.provenance.get("category") == "network_flow"
            for item in nan_context.evidence
        ))
        self.assertTrue(any("non_finite_numeric" in item for item in nan_context.limitations))

        nan_cicids = normalize_event(
            {"record_id": "cicids-nan", "Flow Duration": "NaN", "Flow Bytes/s": "NaN"},
            source_type="cicids2017",
        )
        self.assertNotIn("network_flow", nan_cicids.to_workflow_alert()["evidence_provenance"])

        nested_empty = CanonicalSOCAlert(
            ingestion_id="ing-empty",
            source_type="generic_edr_json",
            endpoint_telemetry={
                "process": {},
                "command_line": {"args": [None, "  ", {}]},
            },
            raw_event={
                "flow": {"bytes": None},
                "endpoint": {"host": {"name": None}},
                "security_event_context": {"tags": [None]},
            },
        )
        empty_workflow = nested_empty.to_workflow_alert()
        self.assertNotIn("network_flow", empty_workflow["evidence_provenance"])
        self.assertNotIn("endpoint_telemetry", empty_workflow["evidence_provenance"])
        self.assertNotIn("security_event_context", empty_workflow["evidence_provenance"])
        self.assertEqual(investigation_context_from_alert(empty_workflow).evidence, ())

        zero_false_event = normalize_event({
            "record_id": "zero-1",
            "Destination Port": "0",
            "SYN Flag Count": "0",
        }, source_type="cicids2017")
        zero_false_with_flag = CanonicalSOCAlert(
            **{
                **{
                    field: getattr(zero_false_event, field)
                    for field in zero_false_event.__dataclass_fields__
                },
                "endpoint_telemetry": {"is_elevated": False},
                "field_provenance": {
                    **zero_false_event.field_provenance,
                    "endpoint_telemetry.is_elevated": {
                        "source_field": "is_elevated",
                        "source_type": "generic_edr_json",
                        "transformation": "source field preserved",
                    },
                },
            }
        )
        zf_workflow = zero_false_with_flag.to_workflow_alert()
        self.assertIn("network_flow", zf_workflow["evidence_provenance"])
        self.assertIn("endpoint_telemetry", zf_workflow["evidence_provenance"])
        zf_context = investigation_context_from_alert(zf_workflow)
        zf_by_path = {
            item.provenance.get("field_path"): item.value
            for item in zf_context.evidence
        }
        self.assertEqual(zf_by_path["service.destination_port"], 0)
        self.assertEqual(zf_by_path["tcp_flags.syn"], 0)
        self.assertIs(zf_by_path["endpoint_events.is_elevated"], False)

    def test_remapped_cicids_and_scalar_endpoint_provenance_preserved_without_invention(self):
        event = normalize_event({
            "record_id": "prov-1",
            "Destination Port": "443",
            "Flow Duration": "1200",
            "Flow Bytes/s": "512.5",
            "SYN Flag Count": "2",
            "Flow IAT Mean": "300",
            "Packet Length Mean": "64",
            "Init_Win_bytes_forward": "8192",
        }, source_type="cicids2017")
        workflow = event.to_workflow_alert()
        context = investigation_context_from_alert(workflow)
        by_path = {
            item.provenance.get("field_path"): item.provenance.get("field_provenance", {})
            for item in context.evidence
        }
        expected_sources = {
            "service.destination_port": "Destination Port",
            "flow.duration": "Flow Duration",
            "traffic.bytes_per_second": "Flow Bytes/s",
            "tcp_flags.syn": "SYN Flag Count",
            "timing.flow_iat_mean": "Flow IAT Mean",
            "packet_characteristics.packet_length_mean": "Packet Length Mean",
            "connection.init_window_forward": "Init_Win_bytes_forward",
        }
        for path, original_col in expected_sources.items():
            self.assertEqual(by_path[path]["source_field"], original_col, path)
            self.assertEqual(by_path[path]["source_type"], "cicids2017", path)

        scalar_edr = CanonicalSOCAlert(
            ingestion_id="edr-scalar-prov",
            source_type="generic_edr_json",
            endpoint_telemetry={"command_line": "whoami", "blocked": False},
            field_provenance={
                "endpoint_telemetry.command_line": {
                    "source_field": "cmdLine",
                    "source_type": "generic_edr_json",
                    "transformation": "mapped",
                },
            },
        )
        edr_workflow = scalar_edr.to_workflow_alert()
        edr_context = investigation_context_from_alert(edr_workflow)
        edr_by_path = {
            item.provenance.get("field_path"): item.provenance.get("field_provenance", {})
            for item in edr_context.evidence
        }
        self.assertEqual(edr_by_path["command_line.value"]["source_field"], "cmdLine")
        self.assertEqual(edr_by_path["command_line.value"]["transformation"], "mapped")
        # Blocked lacks an explicit entry in field_provenance; provenance is not invented.
        self.assertEqual(
            edr_by_path["endpoint_events.blocked"]["source_field"],
            "endpoint_events.blocked",
        )
        self.assertEqual(
            edr_by_path["endpoint_events.blocked"]["transformation"],
            "source field preserved",
        )

    def test_fix2_scalar_and_sequence_vulnerability_software_preserve_valid_and_reject_invalid(self):
        event = normalize_event({
            "event_id": "vuln-1",
            "timestamp": "2026-12-15T05:00:00Z",
            "severity": "High",
            "cve_id": ["cve-2026-1234", "CVE-2025-9999"],
            "affected_product": "Windows 11",
            "software_version": ["10.0.22631", "  "],
            "software": "PowerShell",
            "Label": "SECRET_VULN_LABEL",
        }, source_type="generic_siem_json")
        workflow = event.to_workflow_alert()
        context = investigation_context_from_alert(workflow)
        by_path = {item.provenance.get("field_path"): item for item in context.evidence}

        self.assertEqual(by_path["cve_id"].value, ["CVE-2026-1234", "CVE-2025-9999"])
        self.assertEqual(by_path["cve_id"].kind, EvidenceKind.OBSERVED)
        self.assertEqual(by_path["affected_product"].value, "Windows 11")
        self.assertEqual(by_path["software_version"].value, ["10.0.22631"])
        self.assertEqual(by_path["software"].value, "PowerShell")
        self.assertNotIn("SECRET_VULN_LABEL", json.dumps(context.to_dict()))

        context_report = ContextAnalysisAgent().analyze(context)
        cats = context_report.metadata["context_categories"]
        self.assertEqual(cats["vulnerability"]["state"], "available")
        self.assertEqual(cats["software"]["state"], "available")

        malformed = normalize_event({
            "event_id": "vuln-bad",
            "severity": "Low",
            "cve_id": "not-a-valid-cve",
            "affected_product": True,
            "software_version": "   ",
        }, source_type="generic_siem_json")
        bad_context = investigation_context_from_alert(malformed.to_workflow_alert())
        bad_paths = {item.provenance.get("field_path") for item in bad_context.evidence}
        self.assertNotIn("cve_id", bad_paths)
        self.assertNotIn("affected_product", bad_paths)
        self.assertNotIn("software_version", bad_paths)
        self.assertIn("invalid_field:cve_id", bad_context.missing_information)
        self.assertIn("invalid_field:affected_product", bad_context.missing_information)

        ineligible = {
            "alert_id": "vuln-inelig",
            "cve_id": "CVE-2026-5555",
            "evidence_provenance": {
                "asset_and_vulnerability_context": {
                    "category": "asset_and_vulnerability_context",
                    "availability": "inferred",
                    "source": {"status": "inferred", "value": "heuristic"},
                }
            },
        }
        inelig_ctx = investigation_context_from_alert(ineligible)
        self.assertEqual(inelig_ctx.evidence[0].kind, EvidenceKind.INFERRED)
        inelig_report = ContextAnalysisAgent().analyze(inelig_ctx)
        self.assertEqual(
            inelig_report.metadata["context_categories"]["vulnerability"]["state"],
            "inferred_only",
        )

    def test_fix6_single_event_keeps_one_source_while_distinct_declared_sources_survive(self):
        # 1. Single sensor with many fields keeps event-level source identity.
        single_source = normalize_event(
            {
                "event_id": "evt-single-src",
                "timestamp": "2026-12-15T06:00:00Z",
                "source_system": "splunk-siem",
                "severity": "high",
                "detection_name": "Suspicious PowerShell",
                "process_name": "powershell.exe",
                "command_line": "powershell -enc AAAA",
                "hostname": "ws-10",
                "username": "alice",
                "src_ip": "10.0.0.10",
                "dst_ip": "198.51.100.20",
                "dst_port": 443,
            },
            source_type="generic_siem_json",
        )
        single_ctx = investigation_context_from_alert(single_source.to_workflow_alert())
        self.assertGreater(len(single_ctx.evidence), 3)
        self.assertEqual({item.source_id for item in single_ctx.evidence}, {"evt-single-src"})

        # 3. Explicitly declared per-category & per-field independent sources survive.
        multi_source = normalize_event(
            {
                "event_id": "evt-multi-src",
                "timestamp": "2026-12-15T06:00:00Z",
                "severity": "high",
                "detection_name": "Lateral movement detected",
                "endpoint_telemetry": {"process": {"name": "psexec.exe"}},
                "host": {"hostname": "srv-2"},
                "src_ip": "10.0.0.10",
                "dst_ip": "10.0.0.25",
                "dst_port": 445,
                "evidence_provenance": {
                    "endpoint_telemetry": {
                        "category": "endpoint_telemetry",
                        "availability": "observed",
                        "source": {"status": "observed", "value": "edr-sensor-1"},
                    },
                    "network_flow": {
                        "category": "network_flow",
                        "availability": "observed",
                        "source": {"status": "observed", "value": "zeek-sensor-2"},
                    },
                },
            },
            source_type="generic_siem_json",
        )
        multi_source.field_provenance["security_event_context.detection_name"] = {
            "source": {"status": "observed", "value": "siem-correlator-3"},
            "source_field": "detection_name",
            "source_type": "generic_siem_json",
            "transformation": "source field preserved",
        }
        multi_ctx = investigation_context_from_alert(multi_source.to_workflow_alert())
        source_by_path = {
            item.provenance.get("field_path"): item.source_id
            for item in multi_ctx.evidence
        }
        self.assertEqual(source_by_path["process.name"], "edr-sensor-1")
        self.assertEqual(source_by_path["flow.destination_ip"], "zeek-sensor-2")
        self.assertEqual(source_by_path["security_event_context.detection_name"], "siem-correlator-3")
        self.assertEqual(source_by_path["security_event_context.severity"], "evt-multi-src")


if __name__ == "__main__":
    unittest.main(verbosity=2)
