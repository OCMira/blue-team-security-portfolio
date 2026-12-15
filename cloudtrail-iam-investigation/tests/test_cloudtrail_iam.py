import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cloudtrail_iam import detect, load_events, render_case, timeline


SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "cloudtrail_synthetic.jsonl"
EXPANSION = Path(__file__).resolve().parents[1] / "samples" / "cloudtrail_expansion_synthetic.jsonl"


class CloudTrailTests(unittest.TestCase):
    def test_five_findings_with_event_evidence(self):
        events = load_events(SAMPLE)
        findings = detect(events)
        self.assertEqual(len(events), 8)
        self.assertEqual(len(findings), 5)
        self.assertEqual({f["event_id"] for f in findings}, {f"CT-{n:03d}" for n in range(1, 6)})
        self.assertEqual(sum(item["flagged"] for item in timeline(events, findings)), 5)
        self.assertIn("CT-005", render_case(events, findings))

    def test_failed_change_does_not_imply_success(self):
        event = load_events(SAMPLE)[2].copy()
        event["errorCode"] = "AccessDenied"
        self.assertEqual(detect([event]), [])

    def test_expansion_has_six_review_leads_and_three_controls(self):
        events = load_events(EXPANSION)
        findings = detect(events)
        self.assertEqual(len(events), 9)
        self.assertEqual(len(findings), 6)
        self.assertEqual({f["event_id"] for f in findings}, {f"EX-{n:03d}" for n in range(1, 7)})
        self.assertEqual(sum(item["flagged"] for item in timeline(events, findings)), 6)
        self.assertIn("API event alone does not prove public exposure", render_case(events, findings))

    def test_conditioned_s3_policy_is_not_public_read_lead(self):
        conditioned = load_events(EXPANSION)[6]
        self.assertEqual(detect([conditioned]), [])

    def test_same_account_role_and_failed_kms_change_are_controls(self):
        events = load_events(EXPANSION)
        self.assertEqual(detect(events[-2:]), [])

    def test_duplicate_ids_rejected(self):
        first = SAMPLE.read_text(encoding="utf-8").splitlines()[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.jsonl"
            path.write_text(first + "\n" + first + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate eventID"):
                load_events(path)

    def test_missing_timezone_rejected(self):
        first = SAMPLE.read_text(encoding="utf-8").splitlines()[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "naive.jsonl"
            path.write_text(first.replace("00:00:00Z", "00:00:00") + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "timezone"):
                load_events(path)


if __name__ == "__main__":
    unittest.main()
