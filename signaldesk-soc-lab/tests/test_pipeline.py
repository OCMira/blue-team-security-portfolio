import json
import tempfile
import unittest
from pathlib import Path

from signaldesk.cli import main
from signaldesk.detect import detect
from signaldesk.fixtures import build_fixture
from signaldesk.model import validate_event
from signaldesk.report import evaluate, triage_groups
from tools.convert_linux_auth import convert_line


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.events, self.labels, self.config = build_fixture()

    def test_all_five_labeled_scenarios_and_controls(self):
        alerts = detect(self.events, self.config)
        self.assertEqual([a.rule_id for a in alerts], [f"SD-{i:03}" for i in range(1, 6)])
        metrics = evaluate(alerts, self.labels)
        self.assertEqual(metrics["true_positive"], 5)
        self.assertEqual(metrics["false_positive"], 0)
        self.assertEqual(metrics["false_negative"], 0)
        self.assertTrue(all(a.event_ids for a in alerts))

    def test_spray_requires_threshold_inside_window(self):
        partial = [e for e in self.events if e["id"] in {"S01", "S02", "S03", "S04"}]
        self.assertEqual(detect(partial, self.config), [])
        full = [e for e in self.events if e["id"].startswith("S")]
        full[-1] = {**full[-1], "timestamp": "2026-12-01T09:50:00Z"}
        self.assertEqual(detect(full, self.config), [])

    def test_new_spray_window_can_alert_again(self):
        first = [e for e in self.events if e["id"].startswith("S")]
        second = []
        for index, event in enumerate(first, start=1):
            second.append({**event, "id": f"S2-{index}", "timestamp": f"2026-12-01T10:{20 + index:02}:00Z"})
        alerts = detect(first + second, self.config)
        self.assertEqual([a.anchor_event_id for a in alerts], ["S05", "S2-5"])

    def test_trusted_source_and_approved_change_are_suppressed(self):
        controls = [e for e in self.events if e["id"].startswith("C") or e["id"] == "N04"]
        self.assertEqual(detect(controls, self.config), [])
        altered = {**self.config, "trusted_ips": [], "approved_privilege_actors": []}
        self.assertEqual({a.rule_id for a in detect(controls, altered)}, {"SD-001", "SD-004"})

    def test_duplicate_ids_and_missing_timezones_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate event id"):
            detect([self.events[0], self.events[0]], self.config)
        with self.assertRaisesRegex(ValueError, "timezone"):
            validate_event({**self.events[0], "timestamp": "2026-12-01T09:00:00"})

    def test_cli_demo_writes_reproducible_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            self.assertEqual(main(["demo", "--output", str(output)]), 0)
            metrics = json.loads((output / "metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(metrics["alerts"], 5)
            self.assertEqual(len(list((output / "cases").glob("*.md"))), 5)
            self.assertEqual(len(json.loads((output / "triage_groups.json").read_text(encoding="utf-8"))), 3)
            self.assertIn("SignalDesk SOC Lab", (output / "dashboard.html").read_text(encoding="utf-8"))

    def test_related_alerts_are_grouped_for_triage(self):
        groups = triage_groups(detect(self.events, self.config))
        self.assertEqual([g["rule_ids"] for g in groups],
                         [["SD-001"], ["SD-002", "SD-003"], ["SD-004", "SD-005"]])
        self.assertEqual(groups[1]["shared_users"], ["rpatel"])
        self.assertEqual(groups[2]["shared_hosts"], ["dc-01"])


class AdapterTests(unittest.TestCase):
    def test_linux_auth_conversion_and_timezone(self):
        line = "Dec  1 09:15:00 web-01 sshd[123]: Failed password for invalid user demo from 203.0.113.10 port 22 ssh2"
        event = convert_line(line, 7, 2026, 11)
        self.assertEqual(event["event_type"], "auth_failure")
        self.assertEqual(event["user"], "demo")
        self.assertEqual(event["timestamp"], "2026-11-30T22:15:00Z")


if __name__ == "__main__":
    unittest.main()
