import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from elastic_backend_review import (
    compile_queries, complete_hits, controls, expected_hits, saved_projection,
    validate_index, validate_query_hits, validate_saved,
)
from verify_rules import load_rules


class ElasticBackendReviewTests(unittest.TestCase):
    def setUp(self):
        out = ROOT / "build" / "elastic_backend"
        self.docs = json.loads((out / "documents.json").read_text(encoding="utf-8"))
        self.result = json.loads((out / "validation.json").read_text(encoding="utf-8"))
        self.queries = json.loads((out / "queries.json").read_text(encoding="utf-8"))
        self.rule = load_rules()["01_encoded_powershell"]

    def response(self, docs=None):
        docs = self.docs if docs is None else docs
        return {"timed_out": False, "_shards": {"failed": 0}, "hits": {
            "total": {"value": len(docs), "relation": "eq"},
            "hits": [{"_index": "test-index", "_id": doc["lab"]["ref"], "_source": doc}
                     for doc in docs]}}

    def test_saved_live_evidence_matches_compilation_and_reviewed_capture(self):
        self.assertEqual(self.docs, saved_projection())
        self.assertEqual(self.queries, compile_queries(self.rule))
        validate_saved(self.result, self.docs, self.queries, self.rule)
        captured = [doc for doc in self.docs if doc["lab"]["source_line"]]
        self.assertEqual(expected_hits(captured, self.rule), {"baseline": [], "candidate": ["L01478"]})
        self.assertEqual(self.result["normalised_hits"]["candidate"], ["C04", "C05", "C06", "C08", "L01478"])
        self.assertEqual(self.result["raw_hits"]["candidate"], ["C04", "C07", "C08", "L01478"])

    def test_case_and_known_benign_controls_do_not_become_incident_claims(self):
        labels = {doc["lab"]["ref"]: doc["lab"]["classification"] for doc in controls()}
        self.assertIn("known benign", labels["C08"])
        for variant in ("baseline", "candidate"):
            self.assertIn("C08", self.result["normalised_hits"][variant])
            self.assertNotIn("C07", self.result["normalised_hits"][variant])
            self.assertIn("C07", self.result["raw_hits"][variant])
        for query in self.queries.values():
            self.assertIn("process.executable:", query)
            self.assertIn("process.command_line:", query)
            self.assertNotIn("CommandLine:", query)

    def test_incomplete_or_shard_failed_search_is_rejected(self):
        for key, value in (("timed_out", True), ("_shards", {"failed": 1})):
            bad = self.response(); bad[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                complete_hits(bad)
        for alteration in ("truncated", "approximate"):
            bad = self.response()
            if alteration == "truncated":
                bad["hits"]["hits"].pop()
            else:
                bad["hits"]["total"]["relation"] = "gte"
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                complete_hits(bad)

    def test_full_index_rejects_wrong_index_changed_fields_and_duplicates(self):
        validate_index(self.response(), self.docs, "test-index")
        for alteration in ("index", "command", "extra", "duplicate"):
            bad = self.response(copy.deepcopy(self.docs))
            first = bad["hits"]["hits"][0]
            if alteration == "index": first["_index"] = "other-index"
            if alteration == "command": first["_source"]["process"]["command_line"] = "altered"
            if alteration == "extra": first["_source"]["event"]["original"] = "unexpected raw data"
            if alteration == "duplicate": bad["hits"]["hits"][1] = copy.deepcopy(first)
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                validate_index(bad, self.docs, "test-index")

    def test_query_hits_cannot_reference_unrelated_or_changed_source(self):
        source = [doc for doc in self.docs if doc["lab"]["ref"] == "L01478"]
        self.assertEqual(validate_query_hits(self.response(source), self.docs, "test-index"), ["L01478"])
        for alteration in ("index", "id", "source", "duplicate"):
            bad = self.response(copy.deepcopy(source))
            first = bad["hits"]["hits"][0]
            if alteration == "index": first["_index"] = "other-index"
            if alteration == "id": first["_id"] = "not-in-projection"
            if alteration == "source": first["_source"]["user"]["name"] = "altered"
            if alteration == "duplicate":
                bad["hits"]["hits"].append(copy.deepcopy(first)); bad["hits"]["total"]["value"] += 1
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                validate_query_hits(bad, self.docs, "test-index")

    def test_saved_claims_reject_changed_query_source_counts_and_results(self):
        for alteration in ("query", "digest", "counts", "normalised", "raw", "status"):
            bad = copy.deepcopy(self.result)
            if alteration == "query": bad["queries"]["candidate"] = "*"
            if alteration == "digest": bad["archive_sha256"] = "0" * 64
            if alteration == "counts": bad["captured_rows"] = 24
            if alteration == "normalised": bad["normalised_hits"]["candidate"].remove("L01478")
            if alteration == "raw": bad["raw_hits"]["candidate"].append("unknown")
            if alteration == "status": bad["passed"] = False
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                validate_saved(bad, self.docs, self.queries, self.rule)
        bad_docs = copy.deepcopy(self.docs)
        bad_docs[0]["process"]["command_line"] = "[unexpected source text]"
        with self.assertRaises(ValueError):
            validate_saved(self.result, bad_docs, self.queries, self.rule)


if __name__ == "__main__":
    unittest.main()
