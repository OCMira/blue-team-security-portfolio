import copy
import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analyze_public import assess, load_source, report


def exported_rows():
    with (ROOT / "build" / "events.csv").open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


class CapturedAwsTests(unittest.TestCase):
    def test_evidence_counts_and_redacted_export(self):
        rows = exported_rows()
        result = assess(rows, 5)
        committed = json.loads((ROOT / "build" / "validation.json").read_text(encoding="utf-8"))
        self.assertEqual(result, committed)
        self.assertEqual(result["get_object_lines"], [80, 103])
        self.assertEqual(result["s3_action_counts"], {"GetObject": 2, "ListBuckets": 2, "ListObjects": 7})
        self.assertEqual(result["matching_instance_role_assume_count"], 3)
        self.assertEqual(result["s3_principal_count"], 1)
        self.assertEqual(result["source_order_time_inversions"], 28)
        self.assertTrue(result["get_object_response_null"])
        self.assertIn("does not establish copied bytes", report(result, rows))
        export = (ROOT / "build" / "events.csv").read_text(encoding="utf-8")
        for forbidden in ("sessionToken", "accessKeyId", "responseElements", "ASIA5FLZ"):
            self.assertNotIn(forbidden, export)

    def test_changed_identity_key_and_event_id_break_join(self):
        rows = copy.deepcopy(exported_rows())
        get = next(row for row in rows if row["event_name"] == "GetObject")
        get["identity_arn"] = "arn:aws:sts::000000000000:assumed-role/other/session"
        get["object_key"] = "different.txt"
        get["event_id"] = rows[0]["event_id"]
        result = assess(rows, 5)
        self.assertFalse(result["s3_principal_consistent"])
        self.assertEqual(result["s3_principal_count"], 2)
        self.assertEqual(result["unique_event_id_count"], 102)
        self.assertEqual(result["get_object_keys"], ["different.txt", "ring.txt"])
        rendered = report(result, rows)
        self.assertIn("no single valid assumed-role/session chain is supported", rendered)
        self.assertIn("`different.txt`, `ring.txt`", rendered)
        self.assertNotIn("All S3 records share one", rendered)

    def test_unparseable_principal_is_not_a_valid_role_join(self):
        rows = copy.deepcopy(exported_rows())
        for row in rows:
            if row["event_source"] == "s3.amazonaws.com":
                row["identity_arn"] = "unknown"
        result = assess(rows, 5)
        self.assertEqual(result["s3_principal_count"], 1)
        self.assertFalse(result["s3_principal_consistent"])
        self.assertIn("no single valid assumed-role/session chain", report(result, rows))

    def test_error_or_missing_get_object_does_not_imply_access(self):
        rows = copy.deepcopy(exported_rows())
        next(row for row in rows if row["event_name"] == "GetObject")["error_code"] = "AccessDenied"
        result = assess(rows, 5)
        self.assertFalse(result["get_object_no_error_code"])
        self.assertIn("At least one has an `errorCode`", report(result, rows))
        without_get = [row for row in rows if row["event_name"] != "GetObject"]
        result = assess(without_get, 5)
        self.assertFalse(result["get_object_no_error_code"])
        self.assertFalse(result["get_object_response_null"])
        self.assertIn("does not support an object-access lead", report(result, without_get))

    def test_archive_hash_rejects_wrong_source(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "source.zip"
            bad.write_bytes(b"untrusted archive")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                load_source(bad)


if __name__ == "__main__":
    unittest.main()
