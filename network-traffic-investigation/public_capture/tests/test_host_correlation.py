import copy
import csv
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host_correlate import assess, case

BUILD = Path(__file__).resolve().parents[1] / "build"


def load_csv(name):
    with (BUILD / name).open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


class HostCorrelationTests(unittest.TestCase):
    def test_exported_host_packet_join(self):
        host, packets = load_csv("host_evidence.csv"), load_csv("requests.csv")
        result = assess(host, packets, 13969)
        committed = json.loads((BUILD / "host_network_validation.json").read_text(encoding="utf-8"))
        self.assertEqual(result, committed)
        self.assertTrue(result["wfp_tuple_matches_packet"])
        self.assertTrue(result["sysmon_tuple_matches_packet"])
        self.assertTrue(result["process_guid_matches_file_and_network"])
        self.assertTrue(result["file_created"])
        self.assertEqual(result["conflicting_packet_pid_comment_frames"], [28, 832])
        self.assertLess(abs(result["wfp_packet_anchor_error_seconds"]), 0.01)
        self.assertIn("No file hash or content verification was available", case(result, host))

    def test_wrong_port_and_guid_break_join(self):
        host, packets = copy.deepcopy(load_csv("host_evidence.csv")), load_csv("requests.csv")
        next(row for row in host if row["kind"] == "sysmon_connection")["destination_port"] = "4444"
        next(row for row in host if row["kind"] == "file_create")["process_guid"] = "{different}"
        result = assess(host, packets, 13969)
        self.assertFalse(result["sysmon_tuple_matches_packet"])
        self.assertFalse(result["process_guid_matches_file_and_network"])


if __name__ == "__main__":
    unittest.main()
