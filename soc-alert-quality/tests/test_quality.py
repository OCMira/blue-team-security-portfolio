import copy
import unittest

from quality import SIGMA, challenge_events, html_dashboard, load_events, load_rules, metrics, predictions, triage_metrics


class AlertQualityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules(SIGMA / "rules")
        cls.baseline = load_events(SIGMA / "fixtures" / "events.jsonl")

    def test_confusion_matrix_and_illustrative_timing(self):
        rows = predictions(self.rules, self.baseline, challenge_events())
        self.assertEqual(len(rows), 25)
        self.assertEqual({key: metrics(rows)[key] for key in ("TP", "FP", "FN", "TN")}, {"TP": 10, "FP": 2, "FN": 2, "TN": 11})
        self.assertEqual(metrics(rows)["precision"], 0.833)
        self.assertEqual(metrics(rows)["recall"], 0.833)
        triage = triage_metrics(rows)
        self.assertEqual(triage["alert_count"], 12)
        self.assertEqual(triage["median_closed_triage_minutes"], 9)
        self.assertEqual(triage["oldest_open_minutes"], 45)

    def test_abbreviated_switch_coverage_changes_recall(self):
        challenge = copy.deepcopy(challenge_events())
        next(row for row in challenge if row["id"] == "C02")["fields"]["CommandLine"] = "powershell.exe -EncodedCommand SQBFAFgA"
        updated = metrics(predictions(self.rules, self.baseline, challenge))
        self.assertEqual((updated["TP"], updated["FN"]), (11, 1))

    def test_dashboard_labels_synthetic_scope(self):
        rows = predictions(self.rules, self.baseline, challenge_events())
        page = html_dashboard({"metrics": metrics(rows), "triage": triage_metrics(rows), "events": rows})
        self.assertIn("Synthetic labeled cases", page)
        self.assertIn("False positives and misses", page)
        self.assertIn("C04", page)


if __name__ == "__main__":
    unittest.main()
