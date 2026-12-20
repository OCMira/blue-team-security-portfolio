import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from captured_log_clear_validation import build_query, load_capture, project_events
from validate_demo import evidence


class CapturedLogClearValidationTests(unittest.TestCase):
    def test_projection_excludes_message_command_and_logon_id(self):
        records = [(36, {"Channel": "Security", "EventID": 1102, "Hostname": "LAB",
                         "TimeCreated": "2020-10-18 07:49:39.776",
                         "Message": "The audit log was cleared.\nSubject:\n\tAccount Name:\tanalyst\n\tDomain Name:\tLAB\n\tLogon ID:\tSECRET_LOGON"}),
                   (17, {"Channel": "Security", "EventID": 4688, "Hostname": "LAB",
                         "SubjectUserName": "analyst", "SubjectDomainName": "LAB",
                         "CommandLine": "SECRET_COMMAND", "SubjectLogonId": "SECRET_LOGON"}),
                   (18, {"Channel": "System", "EventID": 1102, "Message": "ignored"})]
        rows = project_events(records)
        self.assertEqual([row["event_record_id"] for row in rows], ["L036", "L017"])
        self.assertEqual(rows[0]["account"], r"LAB\analyst")
        query = build_query(rows)
        self.assertIn((ROOT / "queries" / "08_security_log_clear.kql").read_text(encoding="utf-8"), query)
        for secret in ("SECRET_COMMAND", "SECRET_LOGON", "The audit log was cleared"):
            self.assertNotIn(secret, json.dumps(rows) + query)

    def test_saved_engine_result_matches_pinned_local_capture(self):
        result = json.loads((ROOT / "build" / "captured_log_clear_validation.json").read_text(encoding="utf-8"))
        with (ROOT / "build" / "captured_log_clear_rows.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        archive = ROOT.parent / "public-telemetry-credential-access" / "source" / "psh_lsass_memory_dump_comsvcs.zip"
        actual = project_events(load_capture(archive))
        self.assertEqual(len(rows), 36)
        self.assertEqual([int(row["source_line"]) for row in rows], [row["source_line"] for row in actual])
        self.assertEqual([row["event_record_id"] for row in rows if row["event_id"] == "1102"], ["L036"])
        self.assertEqual(result["host_records_scanned"], 184)
        self.assertEqual(result["captured_security_rows"], 36)
        self.assertEqual(evidence(result["columns"], result["result_rows"]), {"L036"})
        self.assertEqual(result["observed_evidence"], ["L036"])
        self.assertTrue(result["passed"])
        published = json.dumps(result) + json.dumps(rows)
        for forbidden in ("Message", "CommandLine", "SubjectLogonId", "Security ID:"):
            self.assertNotIn(forbidden, published)

    def test_unpinned_archive_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wrong.zip"
            path.write_bytes(b"not the pinned source")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                load_capture(path)


if __name__ == "__main__":
    unittest.main()
