import copy
import json
import sys
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
from validate_handover import render, source_rows, validate  # noqa: E402


class HandoverChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((PROJECT / "cases.json").read_text(encoding="utf-8"))
        cls.indexed = source_rows()

    def test_all_source_references_and_render(self):
        result = validate(self.data, self.indexed)
        self.assertEqual((result["cases_validated"], result["evidence_references_validated"]), (2, 16))
        brief = render(self.data, result)
        self.assertIn("None; retrospective public lab analysis only.", brief)
        self.assertIn("source line 9153", brief)
        self.assertIn("frame 832", brief)
        self.assertIn("source line 2881", brief)
        self.assertIn("normalized record windows:2881", brief)

    def test_changed_evidence_is_rejected(self):
        changed = copy.deepcopy(self.data)
        changed["cases"][0]["evidence"][1]["equals"] = "9999"
        with self.assertRaisesRegex(ValueError, "Evidence mismatch"):
            validate(changed, self.indexed)

    def test_missing_reference_is_rejected(self):
        changed = copy.deepcopy(self.data)
        changed["cases"][1]["evidence"][0]["ref"] = "999999"
        with self.assertRaisesRegex(ValueError, "Missing evidence reference"):
            validate(changed, self.indexed)

    def test_changed_join_key_is_rejected(self):
        changed = copy.deepcopy(self.data)
        changed["cases"][1]["evidence"][1]["checks"]["identity_arn"] = "other-session"
        with self.assertRaisesRegex(ValueError, "Evidence mismatch"):
            validate(changed, self.indexed)

    def test_changed_clock_quality_withdraws_handover(self):
        indexed = copy.deepcopy(self.indexed)
        indexed["quality"]["windows:2881"]["time_quality"] = "utc_time_offset_+19h"
        with self.assertRaisesRegex(ValueError, "Evidence mismatch"):
            validate(self.data, indexed)

    def test_limitations_and_action_claim_are_required(self):
        changed = copy.deepcopy(self.data)
        changed["cases"][0]["known_limitations"] = []
        with self.assertRaisesRegex(ValueError, "Missing limitations"):
            validate(changed, self.indexed)
        changed = copy.deepcopy(self.data)
        changed["cases"][0]["actions_performed"] = "Isolated host"
        with self.assertRaisesRegex(ValueError, "Unverified performed-action"):
            validate(changed, self.indexed)


if __name__ == "__main__":
    unittest.main()
