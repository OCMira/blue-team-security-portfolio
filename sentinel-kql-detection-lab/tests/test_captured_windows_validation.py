import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from captured_windows_validation import build_query, load_capture, project_events
from validate_demo import evidence


class CapturedWindowsValidationTests(unittest.TestCase):
    def test_projected_events_redact_payload_and_keep_source_reference(self):
        records = [(76, {"Channel": "Security", "EventID": 4688,
                         "CommandLine": "powershell -enc  LONG_ENCODED_PAYLOAD_DO_NOT_EXPORT",
                         "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                         "Hostname": "LAB", "@timestamp": "2023-07-19T05:33:01.648Z"}),
                   (77, {"Channel": "Security", "EventID": 4688,
                         "CommandLine": "powershell -NoProfile", "NewProcessName": "powershell.exe"}),
                   (78, {"Channel": "Security", "EventID": 4624, "CommandLine": "ignored"})]
        rows = project_events(records)
        self.assertEqual([row["event_record_id"] for row in rows], ["H00076", "H00077"])
        self.assertEqual(rows[0]["switch_shape"], "-enc  [redacted]")
        self.assertEqual(rows[1]["switch_shape"], "[redacted]")
        self.assertNotIn("LONG_ENCODED_PAYLOAD", json.dumps(rows))
        query = build_query(rows)
        self.assertNotIn("LONG_ENCODED_PAYLOAD", query)
        self.assertIn((ROOT / "queries" / "06_encoded_powershell.kql").read_text(encoding="utf-8"), query)

    def test_saved_public_engine_result_has_one_captured_lead(self):
        result = json.loads((ROOT / "build" / "captured_windows_validation.json").read_text(encoding="utf-8"))
        with (ROOT / "build" / "captured_windows_rows.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(result["host_records_scanned"], 13969)
        self.assertEqual(len(rows), result["captured_security_4688_rows"])
        self.assertEqual(result["observed_evidence"], ["H00076"])
        self.assertEqual(evidence(result["columns"], result["result_rows"]), {"H00076"})
        self.assertEqual([row["event_record_id"] for row in rows if row["switch_shape"].startswith("-enc")], ["H00076"])
        self.assertTrue(result["passed"])
        self.assertTrue(all(row["switch_shape"].endswith("[redacted]") and len(row["switch_shape"]) < 50 for row in rows))
        command_index = result["columns"].index("CommandLine")
        self.assertTrue(all(row[command_index].endswith("[redacted]") and len(row[command_index]) < 50
                            for row in result["result_rows"]))
        for path in (ROOT / "build" / "captured_windows_rows.csv", ROOT / "build" / "captured_windows_validation.json"):
            published = path.read_text(encoding="utf-8")
            self.assertNotIn("LONG_ENCODED_PAYLOAD", published)

    def test_archive_hash_rejects_unpinned_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changed.zip"
            path.write_bytes(b"not the pinned host source")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                load_capture(path)


if __name__ == "__main__":
    unittest.main()
