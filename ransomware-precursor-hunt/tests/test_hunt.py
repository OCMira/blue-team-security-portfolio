import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hunt import ROOT, hunt, load_events


class PrecursorTests(unittest.TestCase):
    def fixture(self):
        return (load_events(ROOT / "fixtures" / "events.jsonl"),
                json.loads((ROOT / "fixtures" / "changes.json").read_text(encoding="utf-8")))

    def test_one_lead_one_approved_control_and_partial_sequence(self):
        events, changes = self.fixture()
        result = hunt(events, changes)
        self.assertEqual(result["events_reviewed"], 12)
        self.assertEqual([(item["host"], item["evidence_ids"]) for item in result["findings"]],
                         [("WS-104", ["RW-001", "RW-002", "RW-003", "RW-004"])])
        self.assertEqual(result["approved_controls"][0]["host"], "APP-02")
        self.assertFalse(any(item["host"] == "WS-105" for item in result["findings"]))

    def test_expired_change_turns_maintenance_into_review_lead(self):
        events, changes = self.fixture()
        expired = copy.deepcopy(changes)
        expired[0]["end_utc"] = "2026-12-15T05:13:00Z"
        result = hunt(events, expired)
        self.assertEqual({item["host"] for item in result["findings"]}, {"WS-104", "APP-02"})
        self.assertEqual(result["approved_controls"], [])

    def test_failed_snapshot_deletion_does_not_complete_sequence(self):
        events, changes = self.fixture()
        changed = copy.deepcopy(events)
        next(item for item in changed if item["id"] == "RW-003")["result"] = "denied"
        result = hunt(changed, changes)
        self.assertEqual(result["findings"], [])


if __name__ == "__main__":
    unittest.main()
