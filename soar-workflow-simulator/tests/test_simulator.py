import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from simulator import ROOT, load_jsonl, run, verify_audit


class SoarTests(unittest.TestCase):
    def fixture(self):
        return (load_jsonl("alerts.jsonl"),
                json.loads((ROOT / "fixtures" / "ip_context.json").read_text(encoding="utf-8")),
                load_jsonl("approvals.jsonl"), load_jsonl("reversals.jsonl"))

    def test_approval_rejection_pending_and_rollback(self):
        result = run(*self.fixture())
        self.assertEqual(result["metrics"], {"tickets": 4, "simulated_active": 1,
                                              "awaiting_approval": 1, "rejected": 1, "rolled_back": 1})
        self.assertEqual([item["action_state"] for item in result["tickets"]],
                         ["simulated_active", "rejected", "simulated_rolled_back", "awaiting_approval"])
        self.assertEqual(len(result["audit"]), 23)
        self.assertTrue(verify_audit(result["audit"]))
        self.assertFalse(any(item["event"] == "simulation_executed" and item["alert_id"] == "SOAR-004" for item in result["audit"]))

    def test_missing_independent_approval_blocks_action(self):
        alerts, context, approvals, reversals = self.fixture()
        approvals[0]["reviewer"] = alerts[0]["actor"]
        with self.assertRaisesRegex(ValueError, "independent reviewer"):
            run(alerts, context, approvals, reversals)

    def test_reversal_requires_active_action(self):
        alerts, context, approvals, reversals = self.fixture()
        reversals[0]["alert_id"] = "SOAR-002"
        with self.assertRaisesRegex(ValueError, "active simulated action"):
            run(alerts, context, approvals, reversals)

    def test_audit_tampering_is_visible(self):
        result = run(*self.fixture())
        altered = copy.deepcopy(result["audit"])
        altered[5]["detail"] = "different action"
        self.assertFalse(verify_audit(altered))


if __name__ == "__main__":
    unittest.main()
