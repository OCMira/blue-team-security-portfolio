import copy
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ingest import focus_case, linux_rows, read_verified, render, validate


class IngestionTests(unittest.TestCase):
    def setUp(self):
        with (ROOT / "build" / "events.csv").open(newline="", encoding="utf-8") as source:
            self.rows = list(csv.DictReader(source))
        self.saved = json.loads((ROOT / "build" / "validation.json").read_text(encoding="utf-8"))

    def test_captured_export_quality_and_safe_fields(self):
        current = validate(self.rows)
        for key in current:
            self.assertEqual(current[key], self.saved[key])
        self.assertEqual(current["normalized_records"], 14076)
        self.assertEqual(current["source_counts"], {"aws": 103, "email_synthetic": 2, "linux": 2, "windows": 13969})
        self.assertEqual(current["time_quality_by_source"]["windows"]["utc_time_offset_+19h"], 10121)
        self.assertEqual(current["time_quality_by_source"]["windows"]["utc_time_offset_-14h41m"], 325)
        self.assertEqual(self.saved["aws_source_order_time_inversions"], 28)
        self.assertEqual(self.saved["aws_credential_response_records_omitted"], 5)
        exported = (ROOT / "build" / "events.csv").read_text(encoding="utf-8")
        for forbidden in ("sessionToken", "accessKeyId", "responseElements", "CommandLine", "Invoke-NinjaCopy"):
            self.assertNotIn(forbidden, exported)

    def test_duplicate_id_and_missing_timezone_fail(self):
        duplicate = copy.deepcopy(self.rows)
        duplicate[1]["record_id"] = duplicate[0]["record_id"]
        with self.assertRaisesRegex(ValueError, "duplicate normalized record ID"):
            validate(duplicate)
        invalid_time = copy.deepcopy(self.rows)
        invalid_time[0]["reported_time_utc"] = "2023-07-19T05:33:00"
        with self.assertRaisesRegex(ValueError, "missing timezone"):
            validate(invalid_time)

    def test_linux_multipart_grouping_and_gap(self):
        sample = ("type=SYSCALL msg=audit(1604994496.155:9): comm=\"arp\"\n"
                  "type=EXECVE msg=audit(1604994496.155:9): argc=2\n"
                  "type=PROCTITLE msg=audit(1604994496.155:9): proctitle=617270\n"
                  "type=SYSCALL msg=audit(1604994497.000:10): comm=\"grep\"\n").encode()
        rows, quality = linux_rows(sample)
        self.assertEqual((len(rows), quality["raw_audit_lines"]), (2, 4))
        self.assertEqual([row["time_quality"] for row in rows], ["audit_epoch_complete", "audit_multipart_incomplete"])

    def test_wrong_archive_fails_before_parsing(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "source.zip"
            bad.write_bytes(b"wrong source")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                read_verified("aws", bad)

    def test_focus_case_exposes_conflicting_clocks_and_withdraws_changed_claim(self):
        selected = focus_case(self.rows)
        self.assertEqual(selected, self.saved["focus_case"])
        by_id = {row["record_id"]: row for row in selected}
        self.assertEqual(by_id["windows:1478"]["time_quality"], "utc_time_offset_+19h")
        self.assertEqual(by_id["windows:2881"]["time_quality"], "utc_time_offset_-14h41m")
        self.assertEqual(by_id["windows:9153"]["time_quality"], "utc_time_offset_+19h")
        self.assertIn("A global time correction would distort", render(self.saved))
        altered = copy.deepcopy(self.saved)
        next(row for row in altered["focus_case"] if row["record_id"] == "windows:2881")["time_quality"] = "utc_time_offset_+19h"
        self.assertNotIn("A global time correction would distort", render(altered))
        changed_rows = [row for row in self.rows if row["record_id"] != "windows:2881"]
        with self.assertRaisesRegex(ValueError, "focus case source reference mismatch"):
            focus_case(changed_rows)
        wrong_host = copy.deepcopy(self.rows)
        next(row for row in wrong_host if row["record_id"] == "windows:2881")["origin"] = "OTHER-HOST"
        with self.assertRaisesRegex(ValueError, "focus case host mismatch"):
            focus_case(wrong_host)


if __name__ == "__main__":
    unittest.main()
