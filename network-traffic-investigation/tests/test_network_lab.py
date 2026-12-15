import copy
import csv
import json
import unittest
from pathlib import Path

from run_lab import analyze


ROOT = Path(__file__).resolve().parents[1]


class NetworkLabTests(unittest.TestCase):
    def setUp(self):
        with (ROOT / "build" / "packet_evidence.csv").open(encoding="utf-8", newline="") as source:
            self.rows = list(csv.DictReader(source))
        self.alerts = json.loads((ROOT / "build" / "suricata_alerts.json").read_text(encoding="utf-8"))

    def test_packet_chain_and_benign_control(self):
        result = analyze(self.rows, self.alerts)
        self.assertTrue(result["passed"])
        self.assertEqual([row["frame"] for row in result["suspicious_sequence"]], [1, 2, 6, 12, 18])
        self.assertEqual([row["frame"] for row in result["benign_control"]], [19, 20, 24, 30])
        self.assertEqual(result["suricata_alert_count"], 4)

    def test_missing_http_post_breaks_chain(self):
        rows = [row for row in self.rows if row["frame.number"] != "12"]
        with self.assertRaises(AssertionError):
            analyze(rows, self.alerts)

    def test_benign_alert_fails_validation(self):
        alerts = copy.deepcopy(self.alerts)
        alerts[0]["src_ip"] = "192.0.2.30"
        with self.assertRaises(AssertionError):
            analyze(self.rows, alerts)


if __name__ == "__main__":
    unittest.main()
