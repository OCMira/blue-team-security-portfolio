import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cluster import build_clusters, case_report, load


SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "synthetic_messages.jsonl"


class ClusterTests(unittest.TestCase):
    def test_two_evidence_groups_and_three_controls(self):
        messages = load(SAMPLE)
        result = build_clusters(messages)
        self.assertEqual(result["messages_reviewed"], 8)
        self.assertEqual([item["message_ids"] for item in result["clusters"]],
                         [["A-01", "A-02", "A-03"], ["B-01", "B-02"]])
        self.assertEqual(result["unclustered_ids"], ["N-01", "N-02", "N-03"])
        self.assertEqual(len(result["clusters"][0]["edges"]), 3)
        self.assertIn("A-01 ↔ A-02", case_report(messages, result))

    def test_one_shared_host_does_not_cluster(self):
        messages = load(SAMPLE)
        self.assertEqual(len([edge for cluster in build_clusters(messages)["clusters"]
                              for edge in cluster["edges"] if "N-01" in (edge["left"], edge["right"])]), 0)
        changed = copy.deepcopy(messages)
        next(item for item in changed if item["message_id"] == "N-01")["reply_to"] = "help@payable-review.example"
        result = build_clusters(changed)
        self.assertIn("N-01", result["clusters"][0]["message_ids"])

    def test_duplicate_id_and_invalid_attachment_hash_rejected(self):
        messages = load(SAMPLE)
        with self.assertRaisesRegex(ValueError, "duplicate message_id"):
            build_clusters(messages + [messages[0]])
        first = SAMPLE.read_text(encoding="utf-8").splitlines()[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            path.write_text(first.replace("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bad") + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "sha256"):
                load(path)


if __name__ == "__main__":
    unittest.main()
