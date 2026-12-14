import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from decision.provenance import (
    build_sample_provenance,
    copy_provenance,
    scrub_label_keys,
)


class ProvenanceTests(unittest.TestCase):
    def test_supplied_row_provenance_is_preserved(self):
        provenance = build_sample_provenance({
            "Source IP": "192.0.2.10",
            "Destination IP": "198.51.100.20",
            "Timestamp": "2017-07-07 08:00:00",
        })
        network = provenance["network_flow"]

        self.assertEqual(network["source_host"]["status"], "observed")
        self.assertEqual(network["source_host"]["value"], "192.0.2.10")
        self.assertEqual(network["destination_host"]["value"], "198.51.100.20")
        self.assertEqual(
            network["alert_timestamp"]["value"],
            "2017-07-07 08:00:00",
        )

    def test_missing_context_is_explicitly_unavailable(self):
        provenance = build_sample_provenance({"Label": "BENIGN"})
        network = provenance["network_flow"]

        self.assertEqual(network["source_host"]["status"], "unavailable")
        self.assertEqual(network["destination_host"]["status"], "unavailable")
        self.assertEqual(network["alert_timestamp"]["status"], "unavailable")
        self.assertEqual(network["time_window"]["status"], "not_supplied")
        self.assertEqual(
            provenance["endpoint_telemetry"]["availability"],
            "unavailable",
        )
        self.assertEqual(
            provenance["endpoint_telemetry"]["source"]["status"],
            "not_supplied",
        )
        self.assertNotIn("Label", str(provenance))

    def test_caller_supplied_provenance_is_copied(self):
        original = {
            "network_flow": {
                "availability": "observed",
                "source": {"status": "observed", "value": "test source"},
            }
        }
        copied = copy_provenance(original)
        copied["network_flow"]["source"]["value"] = "changed"

        self.assertEqual(original["network_flow"]["source"]["value"], "test source")

    def test_label_keys_are_recursively_removed_from_provenance(self):
        provenance = {
            " Label ": "BENIGN",
            "source": {"status": "observed", "value": "sensor-1"},
            "network_flow": {
                "source_host": {"status": "observed", "value": "192.0.2.10"},
                "fields": [
                    {
                        "LABEL": "ATTACK",
                        "ground_truth_label": "PRIVATE_LABEL_FIELD",
                        "host": "sensor-2",
                    },
                    {"label": "MALWARE", "timestamp": "2026-12-08T06:00:00Z"},
                ],
            },
        }

        copied = copy_provenance(provenance)
        serialized = str(copied).casefold()

        self.assertNotIn("benign", serialized)
        self.assertNotIn("attack", serialized)
        self.assertNotIn("private_label_field", serialized)
        self.assertNotIn("malware", serialized)
        self.assertNotIn("label", serialized)
        self.assertEqual(copied["source"]["value"], "sensor-1")
        self.assertEqual(
            copied["network_flow"]["source_host"]["value"], "192.0.2.10"
        )
        self.assertEqual(
            scrub_label_keys(
                [{" Label ": "BENIGN", "timestamp": "2026-12-08"}]
            ),
            [{"timestamp": "2026-12-08"}],
        )


if __name__ == "__main__":
    unittest.main()
