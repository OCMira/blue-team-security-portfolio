import json
from pathlib import Path
import tempfile
import unittest

from caseweaver import build_cases, load_events, run


SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "synthetic_events.jsonl"


class CaseWeaverTests(unittest.TestCase):
    def test_demo_has_two_review_cases_and_no_benign_case(self):
        events = load_events(SAMPLE)
        cases = build_cases(events)
        self.assertEqual([case["case_id"] for case in cases], ["CW-001", "CW-002"])
        self.assertEqual([case["user"] for case in cases], ["alex@northstar.test", "sam@northstar.test"])
        self.assertEqual(cases[0]["stages"], ["email", "endpoint", "cloud"])
        self.assertEqual(cases[0]["severity"], "high")
        self.assertEqual(cases[1]["severity"], "medium")

    def test_all_case_evidence_resolves_to_source_records(self):
        events = load_events(SAMPLE)
        identifiers = {event["id"] for event in events}
        for case in build_cases(events):
            self.assertEqual(len(case["evidence_ids"]), len(set(case["evidence_ids"])))
            self.assertTrue(set(case["evidence_ids"]).issubset(identifiers))
            for finding in case["findings"]:
                self.assertTrue(set(finding["evidence_ids"]).issubset(case["evidence_ids"]))

    def test_approved_cloud_actions_do_not_make_a_cloud_stage(self):
        events = load_events(SAMPLE)
        for event in events:
            if event["user"] == "alex@northstar.test" and event["source"] == "cloud":
                event["details"]["approved_change"] = True
        case = build_cases(events)[0]
        self.assertEqual(case["stages"], ["email", "endpoint"])
        self.assertEqual(case["severity"], "medium")
        self.assertFalse(any(event_id.startswith("C-") for event_id in case["evidence_ids"]))

    def test_cloud_actions_outside_four_hour_window_do_not_join_case(self):
        events = load_events(SAMPLE)
        for event in events:
            if event["user"] == "alex@northstar.test" and event["source"] == "cloud":
                event["timestamp"] = "2026-12-02T09:00:00Z"
        case = build_cases(events)[0]
        self.assertEqual(case["stages"], ["email", "endpoint"])

    def test_duplicate_ids_and_naive_times_are_rejected(self):
        original = SAMPLE.read_text(encoding="utf-8").splitlines()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            path.write_text("\n".join(original[:2] + [original[0]]) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate event ID"):
                load_events(path)
            event = json.loads(original[0])
            event["timestamp"] = "2026-12-01T09:00:00"
            path.write_text(json.dumps(event) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "lacks a UTC offset"):
                load_events(path)

    def test_demo_outputs_are_reproducible(self):
        with tempfile.TemporaryDirectory() as folder:
            first = Path(folder) / "first"
            second = Path(folder) / "second"
            run(SAMPLE, first)
            run(SAMPLE, second)
            for name in ("cases.json", "timeline.json", "report.md"):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
