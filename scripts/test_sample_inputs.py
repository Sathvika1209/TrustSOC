"""Regression tests for sample selection and alert input handling."""

import csv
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
