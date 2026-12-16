import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from captured_rule_review import candidate_rule
from verify_rules import load_rules, matches


class CapturedReviewTests(unittest.TestCase):
    def test_captured_export_shows_one_real_switch_miss(self):
        with (ROOT / "build" / "captured_process_review.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        result = json.loads((ROOT / "build" / "captured_rule_review.json").read_text(encoding="utf-8"))
        self.assertEqual(len(rows), result["captured_sysmon_process_events"])
        self.assertEqual(result["baseline_hit_lines"], [])
        self.assertEqual(result["candidate_hit_lines"], [1478])
        self.assertEqual([int(r["source_line"]) for r in rows if r["encoded_switch"] != "none"], [1478])
        self.assertTrue(result["synthetic_challenge_c02_candidate_hit"])
        self.assertFalse(result["synthetic_challenge_c02_baseline_hit"])

    def test_switch_candidate_and_approved_user_boundary(self):
        rule = load_rules()["01_encoded_powershell"]
        candidate = candidate_rule(rule)
        event = {"logsource": {"category": "process_creation", "product": "windows"},
                 "fields": {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                            "CommandLine": "powershell.exe -enc [redacted]", "User": r"PANDALAB\Administrator"}}
        self.assertFalse(matches(rule, event))
        self.assertTrue(matches(candidate, event))
        event["fields"]["CommandLine"] = "powershell.exe -NoProfile"
        self.assertFalse(matches(candidate, event))
        event["fields"]["CommandLine"] = "powershell.exe -enc [redacted]"
        event["fields"]["User"] = r"LAB\svc-inventory"
        self.assertFalse(matches(candidate, event))


if __name__ == "__main__":
    unittest.main()
