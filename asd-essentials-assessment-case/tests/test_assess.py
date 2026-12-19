import copy
import json
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from assess import analyse, report


FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "fictional_evidence.json"


class AssessmentCaseTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_fixture_facts_and_source_links(self):
        result = analyse(self.data)
        self.assertEqual((result["discovered_on_time"], result["scope_count"]), (3, 4))
        self.assertEqual((result["resistant_mfa_count"], result["mfa_count"]), (7, 8))
        self.assertEqual((result["passed_restores"], result["restore_count"]), (1, 2))
        self.assertEqual((result["triaged_on_time"], result["alert_count"]), (5, 6))
        text = report(self.data, result)
        for evidence_id in ("AD-03", "MF-08", "BR-02", "TR-03"):
            self.assertIn(evidence_id, text)
        self.assertIn("not a complete ASD Essentials assessment", text)

    def test_missing_discovery_record_is_a_gap(self):
        data = copy.deepcopy(self.data)
        data["asset_discovery"] = [r for r in data["asset_discovery"] if r["asset"] != "IDP-01"]
        result = analyse(data)
        self.assertIn(("IDP-01", "no discovery record"), result["stale_assets"])

    def test_duplicate_evidence_id_rejected(self):
        data = copy.deepcopy(self.data)
        data["mfa"][0]["evidence_id"] = "AD-01"
        with self.assertRaisesRegex(ValueError, "Evidence IDs"):
            analyse(data)

    def test_restore_target_change_updates_gap(self):
        data = copy.deepcopy(self.data)
        data["restore_tests"][1]["actual_hours"] = 3.5
        data["restore_tests"][1]["actual_loss_minutes"] = 45
        self.assertEqual(analyse(data)["passed_restores"], 2)

    def test_late_alert_change_updates_gap(self):
        data = copy.deepcopy(self.data)
        data["alert_triage"][2]["minutes_to_triage"] = 25
        self.assertEqual(analyse(data)["triaged_on_time"], 6)


if __name__ == "__main__":
    unittest.main()
