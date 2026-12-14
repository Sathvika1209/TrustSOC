"""Focused tests for canonical alert adapters and CICIDS2017 processing."""

import csv
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ingestion.adapters import AdapterError, normalize_event  # noqa: E402
from ingestion.cicids2017 import (  # noqa: E402
    CANONICAL_COLUMNS,
    CICIDS_COLUMNS,
    process_cicids2017,
)
from ingestion.evaluation import join_offline_labels  # noqa: E402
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
