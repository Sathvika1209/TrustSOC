"""Regression tests for sample selection and alert input handling."""

import csv
from contextlib import redirect_stdout
from io import StringIO
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import demo_threat_intel as demo  # noqa: E402
import generate_demo_outputs  # noqa: E402
from decision.provenance import NETWORK_TELEMETRY_FEATURES  # noqa: E402


class SampleInputTests(unittest.TestCase):
    HEADERS = (
        " Destination Port ",
        " Flow Duration ",
        "Total Fwd Packets",
        " Label",
    )
    ROWS = (
        ("1001", "11", "1", "FIRST"),
        ("1002", "22", "2", "SECOND"),
        ("1003", "33", "3", "FINAL"),
    )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def write_csv(self, name="samples.csv", headers=None, rows=None):
        path = self.directory / name
        with path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(self.HEADERS if headers is None else headers)
            writer.writerows(self.ROWS if rows is None else rows)
        return path

    def load_sample(self, path, sample_number):
        with patch.object(demo, "SAMPLE_DATA_PATH", path):
            return demo.load_sample_alert(sample_number)

    def test_sample_numbers_select_one_based_data_rows_and_matching_labels(self):
        path = self.write_csv()

        for sample_number, expected_port, expected_label in (
            (1, 1001, "FIRST"),
            (2, 1002, "SECOND"),
            (3, 1003, "FINAL"),
        ):
            with self.subTest(sample=sample_number):
                alert = self.load_sample(path, sample_number)
                label = generate_demo_outputs.read_label_after_inference(
                    path, sample_number
                )

                self.assertEqual(
                    alert["service"]["destination_port"], expected_port
                )
                self.assertEqual(label, expected_label)
                self.assertNotIn("Label", alert)
                self.assertNotIn(expected_label, str(alert))
                query = demo.build_retrieval_query(alert)
                self.assertNotIn("Label", query)
                self.assertNotIn(expected_label, query)

    def test_sample_zero_and_negative_numbers_are_rejected(self):
        path = self.write_csv()

        for sample_number in (0, -1):
            with self.subTest(sample=sample_number):
                with self.assertRaisesRegex(ValueError, "sample"):
                    self.load_sample(path, sample_number)

    def test_non_integer_sample_inputs_are_rejected_by_both_readers(self):
        path = self.write_csv()

        for sample_number in (True, 1.5, "1"):
            with self.subTest(sample=sample_number):
                with self.assertRaisesRegex(ValueError, "sample"):
                    self.load_sample(path, sample_number)
                with self.assertRaisesRegex(ValueError, "sample"):
                    generate_demo_outputs.read_label_after_inference(
                        path, sample_number
                    )

    def test_sample_after_final_data_row_has_clear_error(self):
        path = self.write_csv()

        with self.assertRaisesRegex(
            ValueError, r"sample number 4|sample 4|No data row found"
        ):
            self.load_sample(path, 4)

    def test_missing_required_column_is_reported(self):
        path = self.write_csv(
            headers=("Flow Duration", "Total Fwd Packets", "Label"),
            rows=(("11", "1", "FIRST"),),
        )

        with self.assertRaisesRegex(ValueError, "Destination Port"):
            self.load_sample(path, 1)

    def test_header_without_data_rows_has_clear_error(self):
        path = self.write_csv(rows=())

        with self.assertRaisesRegex(ValueError, "No data row found"):
            self.load_sample(path, 1)

    def test_duplicate_headers_after_whitespace_trimming_are_rejected(self):
        path = self.write_csv(
            headers=("Destination Port", " Destination Port ", " Label "),
            rows=(("1001", "1002", "FIRST"),),
        )

        with self.assertRaisesRegex(ValueError, "duplicate columns"):
            self.load_sample(path, 1)
        with self.assertRaisesRegex(ValueError, "duplicate columns"):
            generate_demo_outputs.read_label_after_inference(path, 1)

    def test_label_reader_rejects_missing_label_column(self):
        path = self.write_csv(
            headers=("Destination Port", "Flow Duration"),
            rows=(("1001", "11"),),
        )

        with self.assertRaisesRegex(ValueError, "Label"):
            generate_demo_outputs.read_label_after_inference(path, 1)

    def test_blank_lines_and_quoted_multiline_fields_keep_record_alignment(self):
        path = self.write_csv(
            headers=self.HEADERS,
            rows=(
                ("2001", "first line\nsecond line", "1", "MULTILINE"),
                (),
                ("2002", "22", "2", "AFTER_BLANK"),
            ),
        )

        first = self.load_sample(path, 1)
        second = self.load_sample(path, 2)

        self.assertEqual(first["service"]["destination_port"], 2001)
        self.assertEqual(
            first["flow"]["duration"], "first line\nsecond line"
        )
        self.assertEqual(
            generate_demo_outputs.read_label_after_inference(path, 1),
            "MULTILINE",
        )
        self.assertEqual(second["service"]["destination_port"], 2002)
        self.assertEqual(
            generate_demo_outputs.read_label_after_inference(path, 2),
            "AFTER_BLANK",
        )

    def test_non_mapping_alerts_are_rejected(self):
        for value in (None, [], "not an alert"):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    demo.inspect_alert_evidence(value)
                with self.assertRaises(TypeError):
                    demo.build_retrieval_query(value)

    def test_missing_values_are_not_available_evidence(self):
        missing_values = (
            None,
            pd.Series([float("nan")]).iloc[0],
            np.float16("nan"),
            np.float32("nan"),
            np.float64("nan"),
            np.datetime64("NaT", "ns"),
            "",
            "   ",
            {},
            [],
        )

        for value in missing_values:
            with self.subTest(value=repr(value)):
                inventory = demo.inspect_alert_evidence({"flow": value})
                self.assertEqual(
                    inventory["network_flow"]["present"], []
                )
                self.assertTrue(demo._is_missing(value))

    def test_zero_and_nonempty_values_remain_available_evidence(self):
        for value in (
            0,
            np.int64(0),
            np.float64(0),
            {"duration": 12},
            ["observed"],
        ):
            with self.subTest(value=value):
                inventory = demo.inspect_alert_evidence({"flow": value})
                self.assertEqual(
                    inventory["network_flow"]["present"], ["flow"]
                )
                self.assertFalse(demo._is_missing(value))

    def test_missing_values_are_omitted_from_retrieval_query(self):
        alert = {
            "service": {"destination_port": float("nan")},
            "flow": {
                "duration": None,
                "forward_packets": "",
                "backward_packets": "   ",
                "forward_bytes": 0,
                "backward_bytes": {},
            },
            "traffic": {
                "bytes_per_second": [],
                "packets_per_second": "valid-rate",
            },
            "tcp_flags": {},
            "packet_characteristics": {},
            "timing": [],
        }

        query = demo.build_retrieval_query(alert)

        self.assertNotIn("None", query)
        self.assertNotIn("nan", query.casefold())
        self.assertNotIn("{}", query)
        self.assertNotIn("[]", query)
        self.assertNotIn("Backward packets:", query)
        self.assertIn("Forward bytes: 0", query)
        self.assertIn("Packets per second: valid-rate", query)

    def test_actual_notebook_alert_helper_whitelists_and_removes_labels(self):
        row = pd.Series({
            "Destination Port": 443,
            "Flow Duration": 12,
            "Total Fwd Packets": 3,
            "Total Backward Packets": 1,
            "Total Length of Fwd Packets": 200,
            "Total Length of Bwd Packets": 30,
            "Flow Bytes/s": 100,
            "Flow Packets/s": 2,
            "Fwd Packets/s": 1.5,
            "Bwd Packets/s": 0.5,
            "Fwd Packet Length Mean": 66.6,
            "Bwd Packet Length Mean": 30,
            "Packet Length Mean": 55,
            "Packet Length Std": 10,
            "Flow IAT Mean": 4,
            "Flow IAT Std": 2,
            "Flow IAT Max": 7,
            "Flow IAT Min": 1,
            "FIN Flag Count": 0,
            "SYN Flag Count": 1,
            "RST Flag Count": 0,
            "PSH Flag Count": 1,
            "ACK Flag Count": 1,
            "URG Flag Count": 0,
            "Init_Win_bytes_forward": 1000,
            "Init_Win_bytes_backward": 500,
            "Active Mean": 2,
            "Idle Mean": 0,
            "Label": "PRIVATE_LABEL_EXACT",
            " Label ": "BENIGN",
            "label": "PRIVATE_LABEL_LOWER",
            "LABEL": "PRIVATE_LABEL_UPPER",
            "unapproved field": "must not enter raw features",
        })
        notebook_path = (
            ROOT / "notebooks" / "01_data_preprocessing_and_rag_setup.ipynb"
        )
        notebook = json.loads(notebook_path.read_text(encoding="utf-8"))
        helper_cell = next(
            cell for cell in notebook["cells"]
            if cell.get("id") == "750c362b-746b-4492-824a-f71d22fe6665"
        )
        namespace = {
            "PROJECT_ROOT": ROOT,
            "X_final": pd.DataFrame([row]),
        }
        source = "".join(helper_cell["source"])
        with redirect_stdout(StringIO()):
            exec(compile(source, f"{notebook_path}:cell129", "exec"), namespace)

        alert = namespace["sample_alert"]
        query = demo.build_retrieval_query(alert)
        serialized = json.dumps(alert, default=str).casefold()

        self.assertEqual(alert["service"]["destination_port"], 443)
        self.assertEqual(alert["flow"]["duration"], 12)
        self.assertIn("Destination Port", alert["raw_features"])
        self.assertEqual(alert["raw_features"]["Destination Port"], 443)
        self.assertTrue(
            set(alert["raw_features"]).issubset(NETWORK_TELEMETRY_FEATURES)
        )
        self.assertNotIn("unapproved field", alert["raw_features"])
        self.assertNotIn("unapproved field", serialized)
        self.assertNotIn("label", serialized)
        for secret in (
            "PRIVATE_LABEL_EXACT",
            "BENIGN",
            "PRIVATE_LABEL_LOWER",
            "PRIVATE_LABEL_UPPER",
        ):
            with self.subTest(secret=secret):
                self.assertNotIn(secret.casefold(), serialized)
                self.assertNotIn(secret.casefold(), query.casefold())


if __name__ == "__main__":
    unittest.main(verbosity=2)
