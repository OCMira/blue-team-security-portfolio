import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from linux_case import ROOT, investigate, load_other, parse_auth


class LinuxCaseTests(unittest.TestCase):
    def fixture(self):
        events = parse_auth(ROOT / "fixtures" / "auth.log") + load_other(ROOT / "fixtures" / "host_events.jsonl")
        changes = json.loads((ROOT / "fixtures" / "changes.json").read_text(encoding="utf-8"))
        return events, changes

    def test_one_evidence_linked_lead_and_approved_control(self):
        events, changes = self.fixture()
        result = investigate(events, changes)
        self.assertEqual(result["events_reviewed"], 16)
        self.assertEqual(result["leads"][0]["evidence_ids"],
                         ["AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004", "AUTH-005", "HOST-001", "HOST-002"])
        self.assertEqual(result["approved_controls"][0]["host"], "lab-backup")
        self.assertFalse(any(item["host"] == "lab-dev" for item in result["leads"]))

    def test_expired_change_moves_exercise_into_review_queue(self):
        events, changes = self.fixture()
        expired = copy.deepcopy(changes)
        expired[0]["end_utc"] = "2026-12-15T07:26:00Z"
        result = investigate(events, expired)
        self.assertEqual({item["host"] for item in result["leads"]}, {"lab-app", "lab-backup"})

    def test_failed_cron_write_does_not_complete_sequence(self):
        events, changes = self.fixture()
        altered = copy.deepcopy(events)
        next(item for item in altered if item["id"] == "HOST-001")["result"] = "denied"
        self.assertEqual(investigate(altered, changes)["leads"], [])

    def test_bad_syslog_prefix_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.log"
            path.write_text("nonsense\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "bad syslog prefix"):
                parse_auth(path)


if __name__ == "__main__":
    unittest.main()
