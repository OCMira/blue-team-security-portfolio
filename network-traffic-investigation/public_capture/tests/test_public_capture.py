import copy
import csv
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run_public import analyze, report


ROOT = Path(__file__).resolve().parents[1] / "build"


def rows(name: str) -> list[dict]:
    with (ROOT / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


class PublicCaptureTests(unittest.TestCase):
    def test_exported_packet_evidence(self):
        requests, responses, anomalies = rows("requests.csv"), rows("responses.csv"), rows("frame_anomalies.csv")
        result = analyze(requests, responses, anomalies, 961)
        committed = json.loads((ROOT / "validation.json").read_text(encoding="utf-8"))
        self.assertEqual(result, committed)
        self.assertEqual(result["methods"], {"GET": 20, "POST": 4})
        self.assertEqual(result["median_get_interval_seconds"], 5.125)
        self.assertEqual(result["large_response_frames"], [793])
        self.assertEqual(result["implausible_length_frames"], [306, 307])
        self.assertTrue(result["request_direction_consistent"] and result["response_direction_consistent"])
        self.assertIn("does not establish that a database file was copied", report(result, requests, responses, anomalies))

    def test_wrong_direction_and_repaired_length_change_validation(self):
        requests, responses, anomalies = rows("requests.csv"), rows("responses.csv"), rows("frame_anomalies.csv")
        changed_requests = copy.deepcopy(requests)
        changed_requests[0]["ip.dst"] = "198.51.100.1"
        changed_anomalies = copy.deepcopy(anomalies)
        changed_anomalies[0]["frame.len"] = "60"
        result = analyze(changed_requests, responses, changed_anomalies, 961)
        self.assertFalse(result["request_direction_consistent"])
        self.assertEqual(result["implausible_length_frames"], [307])


if __name__ == "__main__":
    unittest.main()
