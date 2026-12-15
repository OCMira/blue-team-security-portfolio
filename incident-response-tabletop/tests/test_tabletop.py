import copy
import hashlib
import unittest
from pathlib import Path

from tabletop import CASE_IDS, evidence_register, load_jsonl, source_events, validate


ROOT = Path(__file__).resolve().parents[1]


class TabletopTests(unittest.TestCase):
    def setUp(self):
        self.events = source_events()
        self.injects = load_jsonl(ROOT / "exercise" / "injects.jsonl")
        self.decisions = load_jsonl(ROOT / "exercise" / "decisions.jsonl")

    def test_scripted_exercise_has_evidence_and_approval(self):
        result = validate(self.injects, self.decisions, self.events)
        self.assertEqual(result["inject_count"], 6)
        self.assertEqual(result["decision_count"], 10)
        self.assertEqual(set(result["preserved"]), CASE_IDS)
        self.assertEqual(result["approval_ids"], ["D08"])
        receipts = evidence_register(self.events, result["preserved"])
        self.assertEqual({row["evidence_id"] for row in receipts}, CASE_IDS)
        self.assertTrue(all(len(row["sha256_canonical_json"]) == 64 for row in receipts))
        for row in receipts:
            copy_path = ROOT / row["storage_note"].split(" (")[0]
            self.assertEqual(hashlib.sha256(copy_path.read_bytes()).hexdigest(), row["sha256_canonical_json"])

    def test_containment_without_prior_approval_is_blocked(self):
        decisions = [row for row in self.decisions if row["id"] != "D08"]
        with self.assertRaisesRegex(ValueError, "prior incident-lead approval"):
            validate(self.injects, decisions, self.events)

    def test_containment_without_preserved_cloud_event_is_blocked(self):
        decisions = [row for row in self.decisions if row["id"] != "D05"]
        with self.assertRaisesRegex(ValueError, "all case evidence must be preserved"):
            validate(self.injects, decisions, self.events)

    def test_unrevealed_evidence_is_blocked(self):
        decisions = copy.deepcopy(self.decisions)
        decisions[0]["evidence_ids"] = ["C-003"]
        with self.assertRaisesRegex(ValueError, "before facilitator inject"):
            validate(self.injects, decisions, self.events)

    def test_unqualified_approver_is_blocked(self):
        decisions = copy.deepcopy(self.decisions)
        next(row for row in decisions if row["id"] == "D08")["actor_role"] = "exercise_analyst"
        with self.assertRaisesRegex(ValueError, "requires incident lead"):
            validate(self.injects, decisions, self.events)


if __name__ == "__main__":
    unittest.main()
