import csv
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from captured_rule_review import candidate_rule, corroborate_security, render, review
from verify_rules import load_rules, matches


class CapturedReviewTests(unittest.TestCase):
    def test_captured_export_shows_one_real_switch_miss(self):
        with (ROOT / "build" / "captured_process_review.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        result = json.loads((ROOT / "build" / "captured_rule_review.json").read_text(encoding="utf-8"))
        self.assertEqual(len(rows), result["captured_sysmon_process_events"])
        self.assertEqual(result["baseline_hit_lines"], [])
        self.assertEqual(result["candidate_hit_lines"], [1478])
        self.assertEqual(result["recovered_captured_lines"], [1478])
        self.assertEqual([int(r["source_line"]) for r in rows if r["encoded_switch"] != "none"], [1478])
        self.assertTrue(result["synthetic_challenge_c02_candidate_hit"])
        self.assertFalse(result["synthetic_challenge_c02_baseline_hit"])
        self.assertEqual(result["captured_security_4688_events"], 17)
        self.assertEqual(result["security_corroborations"], [{
            "sysmon_source_line": 1478, "security_source_line": 76, "process_id": "6448",
            "source_local_delta_ms": 29,
            "matched_on": ["host", "PID", "image", "command line", "user", "TimeCreated <= 5 s"]}])

    def test_security_join_requires_all_identity_and_time_fields(self):
        process = {"Hostname": "lab.example", "ProcessId": "6448", "Image": r"C:\Windows\powershell.exe",
                   "CommandLine": "powershell.exe -enc [redacted]", "User": r"LAB\analyst",
                   "TimeCreated": "2023-07-19T05:33:01.677Z"}
        security = {"Channel": "Security", "EventID": 4688, "Hostname": "lab.example",
                    "NewProcessId": "0x1930", "NewProcessName": r"C:\Windows\powershell.exe",
                    "CommandLine": "powershell.exe -enc [redacted]", "SubjectDomainName": "LAB",
                    "SubjectUserName": "analyst", "TimeCreated": "2023-07-19T05:33:01.648Z"}
        self.assertEqual(corroborate_security(1478, process, [(76, security)])[0]["source_local_delta_ms"], 29)
        for field, wrong in (("Hostname", "other.example"), ("NewProcessId", "0x1931"),
                             ("NewProcessName", r"C:\Windows\cmd.exe"),
                             ("CommandLine", "powershell.exe -NoProfile"),
                             ("SubjectUserName", "other"), ("TimeCreated", "2023-07-19T05:33:08.000Z"),
                             ("EventID", 1), ("Channel", "System")):
            altered = copy.deepcopy(security)
            altered[field] = wrong
            with self.subTest(field=field):
                self.assertEqual(corroborate_security(1478, process, [(76, altered)]), [])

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

    def test_report_withdraws_coverage_claim_if_approved_filter_blocks_hit(self):
        rule = load_rules()["01_encoded_powershell"]
        source = {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                  "CommandLine": "powershell.exe -enc [redacted]", "User": r"LAB\svc-inventory",
                  "ProcessGuid": "test-guid", "ProcessId": "6448", "ParentImage": r"C:\launcher.exe"}
        _, summary = review([(1478, source)], rule)
        output = render(summary)
        self.assertEqual(summary["recovered_captured_lines"], [])
        self.assertIn("| 1478 | 6448 | `-enc` | Missed | Missed |", output)
        self.assertIn("no captured coverage improvement is established", output)
        self.assertNotIn("Host JSON line 1478 is PowerShell", output)

    def test_report_withdraws_capture_row_if_switch_disappears(self):
        rule = load_rules()["01_encoded_powershell"]
        source = {"Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                  "CommandLine": "powershell.exe -NoProfile", "User": r"LAB\operator",
                  "ProcessGuid": "test-guid", "ProcessId": "6448", "ParentImage": r"C:\launcher.exe"}
        _, summary = review([(1478, source)], rule)
        output = render(summary)
        self.assertEqual(summary["encoded_switch_frames"], [])
        self.assertIn("this capture cannot establish a coverage gap", output)
        self.assertNotIn("Host JSON line 1478 is PowerShell", output)


if __name__ == "__main__":
    unittest.main()
