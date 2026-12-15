import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from web_case import ROOT, approved_scan, investigate, load_jsonl, report


class WebCaseTests(unittest.TestCase):
    def fixture(self):
        return (load_jsonl(ROOT / "fixtures" / "requests.jsonl"),
                json.loads((ROOT / "fixtures" / "changes.json").read_text(encoding="utf-8")))

    def test_three_evidence_linked_leads_and_controls(self):
        events, changes = self.fixture()
        findings = investigate(events, changes)
        self.assertEqual(len(events), 20)
        self.assertEqual([item["rule"] for item in findings],
                         ["MULTI_ACCOUNT_LOGIN_FAILURES", "SENSITIVE_PATH_PROBING", "EXECUTABLE_UPLOAD_THEN_REQUEST"])
        ids = {item["id"] for item in events}
        self.assertTrue(all(set(item["evidence_ids"]) <= ids for item in findings))
        self.assertFalse(any("WEB-012" in item["evidence_ids"] for item in findings))
        self.assertIn("HTTP 200 does not prove authentication or code execution", report(events, findings, changes))

    def test_scan_approval_requires_separate_valid_change_window(self):
        events, changes = self.fixture()
        self.assertTrue(approved_scan(next(item for item in events if item["id"] == "WEB-012"), changes))
        expired = copy.deepcopy(changes)
        expired[0]["end_utc"] = "2026-12-15T04:20:00Z"
        self.assertEqual(sum(item["rule"] == "SENSITIVE_PATH_PROBING" for item in investigate(events, expired)), 2)

    def test_upload_without_later_request_is_not_executable_lead(self):
        events, changes = self.fixture()
        events = [item for item in events if item["id"] != "WEB-011"]
        self.assertFalse(any(item["rule"] == "EXECUTABLE_UPLOAD_THEN_REQUEST" for item in investigate(events, changes)))

    def test_duplicate_ids_rejected(self):
        first = (ROOT / "fixtures" / "requests.jsonl").read_text(encoding="utf-8").splitlines()[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            path.write_text(first + "\n" + first + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate event ID"):
                load_jsonl(path)


if __name__ == "__main__":
    unittest.main()
