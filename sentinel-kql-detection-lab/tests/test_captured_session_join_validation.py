import csv
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from captured_session_join_validation import (ARCHIVE, add_controls, build_query,
                                              clear_subject, load_capture, pairs,
                                              project_events)


class CapturedSessionJoinTests(unittest.TestCase):
    def test_pinned_projection_and_negative_controls(self):
        captured = project_events(load_capture(ARCHIVE))
        self.assertEqual(len(captured), 36)
        clear = next(row for row in captured if row["event_record_id"] == "L036")
        process = next(row for row in captured if row["event_record_id"] == "L017")
        self.assertEqual((clear["event_id"], process["event_id"]), (1102, 4688))
        self.assertEqual((clear["computer"], clear["account"], clear["session_ref"]),
                         (process["computer"], process["account"], process["session_ref"]))
        self.assertEqual(process["source_tick_ms"] - clear["source_tick_ms"], 26134)
        controls = add_controls(captured)[len(captured):]
        self.assertEqual({row["event_record_id"] for row in controls},
                         {"C_DIFFERENT_SESSION", "C_DIFFERENT_HOST", "C_DIFFERENT_ACCOUNT",
                          "C_OUTSIDE_WINDOW", "C_BEFORE_CLEAR"})
        self.assertTrue(all(row["provenance"] == "synthetic control" for row in controls))
        query = build_query(captured + controls)
        self.assertIn("join kind=inner", query)
        self.assertIn("on Computer, Account, SessionRef", query)
        self.assertNotIn("SubjectLogonId", query)
        self.assertNotIn("CommandLine", query)
        self.assertNotIn("MiniDump", query)

    def test_subject_parser_requires_one_complete_valid_subject(self):
        valid = "Subject:\n Account Name: analyst\n Domain Name: LAB\n Logon ID: 0x42\n"
        self.assertEqual(clear_subject(valid), (r"LAB\analyst", 0x42))
        self.assertIsNone(clear_subject(valid + " Logon ID: 0x43\n"))
        self.assertIsNone(clear_subject(valid.replace("0x42", "not-hex")))
        self.assertIsNone(clear_subject("Subject:\n Account Name: analyst\n"))

    def test_saved_demo_result_and_safe_export(self):
        result = json.loads((ROOT / "build" / "captured_session_join_validation.json").read_text(encoding="utf-8"))
        with (ROOT / "build" / "captured_session_join_rows.csv").open(newline="", encoding="utf-8") as source:
            rows = list(csv.DictReader(source))
        self.assertEqual(result["host_records_scanned"], 184)
        self.assertEqual(result["captured_security_rows"], 36)
        self.assertEqual(result["synthetic_negative_controls"], 5)
        self.assertEqual(pairs(result["columns"], result["result_rows"]), {("L036", "L017")})
        self.assertEqual(result["observed_pairs"], [["L036", "L017"]])
        self.assertEqual(result["result_rows"][0][result["columns"].index("DelayMs")], 26134)
        self.assertTrue(result["passed"])
        self.assertEqual(len(rows), 41)
        self.assertEqual([row["event_record_id"] for row in rows if row["provenance"] == "synthetic control"],
                         ["C_DIFFERENT_SESSION", "C_DIFFERENT_HOST", "C_DIFFERENT_ACCOUNT",
                          "C_OUTSIDE_WINDOW", "C_BEFORE_CLEAR"])
        published = json.dumps(result) + json.dumps(rows)
        for forbidden in ("CommandLine", "SubjectLogonId", "Logon ID:", "MiniDump"):
            self.assertNotIn(forbidden, published)


if __name__ == "__main__":
    unittest.main()
