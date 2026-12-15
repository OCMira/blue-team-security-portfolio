import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from investigate import ROOT, investigate, load_baseline, load_events


class TransferTests(unittest.TestCase):
    def fixture(self):
        return (load_events(ROOT / "fixtures" / "events.jsonl"),
                load_baseline(ROOT / "fixtures" / "daily_baseline.csv"),
                json.loads((ROOT / "fixtures" / "sanctioned_destinations.json").read_text(encoding="utf-8")))

    def test_one_linked_lead_two_controls_and_baseline_gap(self):
        events, baseline, sanctioned = self.fixture()
        result = investigate(events, baseline, sanctioned)
        self.assertEqual(result["events_reviewed"], 10)
        self.assertEqual([(item["host"], item["evidence_ids"], item["ratio"]) for item in result["leads"]],
                         [("WS-104", ["DX-001", "DX-002", "DX-003"], 32.5)])
        self.assertEqual({item["host"] for item in result["controls"]}, {"APP-02", "WS-105"})
        self.assertEqual(result["data_gaps"][0]["host"], "WS-106")

    def test_removed_sanctioned_status_requires_review(self):
        events, baseline, sanctioned = self.fixture()
        result = investigate(events, baseline, {})
        self.assertEqual({item["host"] for item in result["leads"]}, {"WS-104", "APP-02"})

    def test_missing_endpoint_context_yields_gap_not_confirmed_lead(self):
        events, baseline, sanctioned = self.fixture()
        changed = [item for item in events if item["id"] != "DX-002"]
        result = investigate(changed, baseline, sanctioned)
        self.assertEqual(result["leads"], [])
        self.assertTrue(any(item["host"] == "WS-104" for item in result["data_gaps"]))


if __name__ == "__main__":
    unittest.main()
