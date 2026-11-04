import unittest
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from decision.provenance import build_sample_provenance, copy_provenance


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


if __name__ == "__main__":
    unittest.main()
