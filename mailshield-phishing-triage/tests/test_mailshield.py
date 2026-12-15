import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mailshield import analyze, render_case


SAMPLES = Path(__file__).resolve().parents[1] / "samples"


class MailShieldTests(unittest.TestCase):
    def test_lure_has_evidence_linked_high_priority(self):
        result = analyze(SAMPLES / "01_invoice_lure.eml")
        codes = {signal["code"] for signal in result["signals"]}
        self.assertEqual(result["priority"], "high")
        self.assertTrue({"REPLY_TO_MISMATCH", "DMARC_FAIL_HEADER", "EXECUTABLE_ATTACHMENT", "DOUBLE_EXTENSION", "PUNYCODE_URL"} <= codes)
        self.assertEqual(len(result["attachments"][0]["sha256"]), 64)
        self.assertIn("analyst review required", render_case(result))

    def test_benign_control_stays_low(self):
        result = analyze(SAMPLES / "02_benign_notification.eml")
        self.assertEqual(result["priority"], "low")
        self.assertEqual(result["signals"], [])

    def test_header_failure_is_only_a_hint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test.eml"
            path.write_text("From: x@one.test\nAuthentication-Results: attacker.test; dmarc=fail\n\nHello", encoding="utf-8")
            result = analyze(path)
            self.assertIn("verify gateway provenance", result["signals"][0]["evidence"])
            self.assertEqual(result["disposition"], "analyst_review_required")


if __name__ == "__main__":
    unittest.main()
