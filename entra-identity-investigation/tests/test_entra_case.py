import copy
import json
import tempfile
import unittest
from pathlib import Path

from entra_case import investigate, read_events, report


ROOT = Path(__file__).resolve().parents[1]


class EntraCaseTests(unittest.TestCase):
    def setUp(self):
        self.events = read_events(ROOT / "samples" / "synthetic_identity.jsonl")

    def test_one_evidence_linked_case_and_benign_controls(self):
        result = investigate(self.events)
        self.assertEqual(result["event_count"], 18)
        self.assertEqual(result["spray_leads"][0]["evidence"], ["S02", "S03", "S04", "S05"])
        self.assertEqual(len(result["cases"]), 1)
        case = result["cases"][0]
        self.assertEqual(case["identity"], "alice@northstar.test")
        self.assertEqual(set(case["evidence"]), {"S02", "S03", "S06", "A00", "A01", "A02", "A03", "A04"})
        self.assertTrue(set(case["evidence"]) <= {event["id"] for event in self.events})
        self.assertNotIn("erin@northstar.test", report(result).split("## ENTRA-001")[0])

    def test_approved_or_out_of_window_audits_do_not_join_case(self):
        approved = copy.deepcopy(self.events)
        for event in approved:
            if event["id"] in {"A00", "A01", "A02", "A03", "A04"}:
                event["details"]["approved_change"] = True
        self.assertEqual(investigate(approved)["cases"], [])
        late = copy.deepcopy(self.events)
        for event in late:
            if event["id"] in {"A00", "A01", "A02", "A03", "A04"}:
                event["time"] = "2026-12-15T11:30:00Z"
        self.assertEqual(investigate(late)["cases"], [])

    def test_risky_success_is_required(self):
        events = copy.deepcopy(self.events)
        next(event for event in events if event["id"] == "S06")["risk"] = "none"
        result = investigate(events)
        self.assertEqual(result["cases"], [])
        self.assertEqual(len(result["spray_leads"]), 1)

    def test_spray_uses_rolling_fifteen_minute_window(self):
        events = copy.deepcopy(self.events)
        outlier = {**next(event for event in events if event["id"] == "S02"), "id": "S00", "time": "2026-12-15T08:00:00Z"}
        events.append(outlier)
        self.assertEqual(investigate(events)["spray_leads"][0]["evidence"], ["S02", "S03", "S04", "S05"])

    def test_duplicate_id_and_naive_time_rejected(self):
        source = (ROOT / "samples" / "synthetic_identity.jsonl").read_text(encoding="utf-8").splitlines()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            path.write_text("\n".join(source + [source[0]]) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate event ID"):
                read_events(path)
            event = json.loads(source[0])
            event["time"] = "2026-12-15T09:00:00"
            path.write_text(json.dumps(event) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "timezone required"):
                read_events(path)


if __name__ == "__main__":
    unittest.main()
