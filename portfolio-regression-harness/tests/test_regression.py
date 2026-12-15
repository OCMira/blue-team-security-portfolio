import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from regression import check_campaign, check_cloudtrail, check_quality, evaluate, read_json, read_jsonl


class RegressionTests(unittest.TestCase):
    def test_published_artifacts_pass_cross_project_checks(self):
        result = evaluate()
        self.assertTrue(result["passed"], result["checks"])
        self.assertEqual(len(result["checks"]), 6)

    def test_broken_cloudtrail_evidence_link_fails(self):
        events = read_jsonl("cloudtrail-iam-investigation/samples/cloudtrail_expansion_synthetic.jsonl")
        findings = copy.deepcopy(read_json("cloudtrail-iam-investigation/build/expansion/findings.json"))
        timeline = read_json("cloudtrail-iam-investigation/build/expansion/timeline.json")
        findings[0]["event_id"] = "MISSING"
        self.assertIn("finding references absent source event", check_cloudtrail(events, findings, timeline))

    def test_invented_campaign_edge_fails(self):
        messages = read_jsonl("phishing-campaign-cluster/samples/synthetic_messages.jsonl")
        result = copy.deepcopy(read_json("phishing-campaign-cluster/build/demo/clusters.json"))
        result["clusters"][0]["edges"][0]["shared"]["url_host"] = ["invented.example"]
        self.assertTrue(any("shared evidence differs" in error for error in check_campaign(messages, result)))

    def test_quality_classification_tamper_fails(self):
        result = copy.deepcopy(read_json("soc-alert-quality/build/demo/quality.json"))
        result["events"][0]["classification"] = "TN"
        ids = {item["event_id"] for item in result["events"]}
        self.assertTrue(any("classification disagrees" in error for error in check_quality(ids, result)))


if __name__ == "__main__":
    unittest.main()
