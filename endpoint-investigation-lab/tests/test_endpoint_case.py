import copy
import unittest
from pathlib import Path

from endpoint_case import analyze, read_events, render_report


ROOT = Path(__file__).resolve().parents[1]


class EndpointCaseTests(unittest.TestCase):
    def setUp(self):
        self.events = read_events(ROOT / "samples" / "synthetic_endpoint.jsonl")

    def test_three_attack_paths_and_three_benign_controls(self):
        result = analyze(self.events)
        self.assertEqual(result["event_count"], 23)
        self.assertEqual(
            {finding["rule"] for finding in result["findings"]},
            {"office_script_network", "encoded_powershell_persistence", "user_writable_service"},
        )
        self.assertEqual(
            {finding["scenario"] for finding in result["findings"]},
            {"office_script", "encoded_powershell", "service_install"},
        )
        self.assertEqual(len(result["scenarios"]), 6)

    def test_every_finding_has_source_evidence_and_process_context(self):
        result = analyze(self.events)
        ids = {event["id"] for event in self.events}
        for finding in result["findings"]:
            self.assertGreaterEqual(len(finding["evidence"]), 3)
            self.assertTrue(set(finding["evidence"]) <= ids)
            summary = next(item for item in result["scenarios"] if item["scenario"] == finding["scenario"])
            self.assertIn(finding["process_guid"], {item["process_guid"] for item in summary["process_tree"]})
        report = render_report(result)
        self.assertIn("Escalation", report)
        self.assertIn("A03 203.0.113.50:443", report)

    def test_approval_is_scoped_to_process_activity(self):
        events = copy.deepcopy(self.events)
        for event in events:
            if event["scenario"] == "benign_inventory" and event["id"] == "E04":
                event.pop("approved_change")
        result = analyze(events)
        self.assertIn("benign_inventory", {finding["scenario"] for finding in result["findings"]})

    def test_duplicate_id_and_missing_timezone_are_rejected(self):
        import tempfile

        source = (ROOT / "samples" / "synthetic_endpoint.jsonl").read_text(encoding="utf-8").splitlines()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            path.write_text("\n".join(source + [source[0]]) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate event ID"):
                read_events(path)
            event = __import__("json").loads(source[0])
            event["time"] = "2026-12-15T01:00:00"
            path.write_text(__import__("json").dumps(event) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "timezone required"):
                read_events(path)

    def test_orphan_process_reference_is_rejected(self):
        import json
        import tempfile

        event = next(item for item in self.events if item["id"] == "A03")
        invalid = {**event, "process_guid": "DOES-NOT-EXIST"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            path.write_text(json.dumps(invalid) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "orphan process reference"):
                read_events(path)


if __name__ == "__main__":
    unittest.main()
