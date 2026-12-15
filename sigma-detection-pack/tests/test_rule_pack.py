import copy
import unittest

from verify_rules import evaluate, load_events, load_rules, matches


class SigmaRulePackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()
        cls.events = load_events()

    def test_ten_rules_parse_and_all_labeled_cases_match(self):
        result = evaluate(self.rules, self.events)
        self.assertTrue(result["passed"])
        self.assertEqual(result["rule_count"], 10)
        self.assertEqual(result["positive_fixtures"], 10)
        self.assertEqual(result["negative_fixtures"], 10)

    def test_approved_account_filter_is_explicit(self):
        rule = self.rules["01_encoded_powershell"]
        benign = copy.deepcopy(next(event for event in self.events if event["id"] == "N01"))
        self.assertFalse(matches(rule, benign))
        benign["fields"]["User"] = "LAB\\unapproved"
        self.assertTrue(matches(rule, benign))

    def test_approved_service_filter_is_explicit(self):
        rule = self.rules["07_public_service"]
        benign = copy.deepcopy(next(event for event in self.events if event["id"] == "N07"))
        self.assertFalse(matches(rule, benign))
        benign["fields"]["ServiceName"] = "UnknownSvc"
        self.assertTrue(matches(rule, benign))

    def test_vbscript_extension_is_required(self):
        rule = self.rules["02_office_wscript"]
        positive = copy.deepcopy(next(event for event in self.events if event["id"] == "P02"))
        self.assertTrue(matches(rule, positive))
        positive["fields"]["CommandLine"] = "wscript.exe C:\\Temp\\update.js"
        self.assertFalse(matches(rule, positive))

    def test_matcher_rejects_unsupported_modifier(self):
        with self.assertRaisesRegex(ValueError, "unsupported modifier"):
            from verify_rules import selection_match
            selection_match({"Image|regex": "powershell"}, {"fields": {"Image": "powershell.exe"}})


if __name__ == "__main__":
    unittest.main()
