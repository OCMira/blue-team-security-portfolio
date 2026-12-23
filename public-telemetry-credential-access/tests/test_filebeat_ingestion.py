import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from elastic_lab import ARCHIVE, add_controls, document, load_capture, project_events
from filebeat_ingestion import (ALLOWED, EXPECTED, MALFORMED, OUTPUT, QUARANTINE_INDEX,
                               STAMP, VALID_INDEX, validate_eql, validate_quarantine,
                               validate_valid)


class FilebeatIngestionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = add_controls(project_events(load_capture(ARCHIVE)))
        origin = datetime(2026, 12, 23, tzinfo=timezone.utc)
        cls.hits = [{"_id": r["event_record_id"], "_index": VALID_INDEX,
                     "_source": {**document(r, origin), **copy.deepcopy(STAMP)}} for r in cls.rows]

    def test_every_source_field_and_interval_survives_projection(self):
        self.assertEqual(len(validate_valid(self.hits, self.rows)), 41)
        changed = copy.deepcopy(self.hits)
        # Equivalent timestamp spelling is allowed, altered timing is not.
        changed[0]["_source"]["@timestamp"] = changed[0]["_source"]["@timestamp"].replace("Z", "+00:00")
        validate_valid(changed, self.rows)
        for field, value in (("host", {"name": "changed"}), ("session", {"id": "wrong-session"}),
                             ("@timestamp", "2026-12-23T00:00:00Z")):
            changed = copy.deepcopy(self.hits)
            changed[1]["_source"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_valid(changed, self.rows)

    def test_missing_duplicate_and_wrong_index_are_rejected(self):
        cases = [self.hits[:-1], [*self.hits[:-1], self.hits[0]]]
        wrong = copy.deepcopy(self.hits)
        wrong[0]["_index"] = QUARANTINE_INDEX
        cases.append(wrong)
        for hits in cases:
            with self.assertRaises(ValueError):
                validate_valid(hits, self.rows)

    def test_local_file_metadata_and_wrong_shipper_are_rejected(self):
        for field, value in (("log", {"file": {"path": "private/local/file"}}),
                             ("agent", {"type": "filebeat", "version": "wrong"}),
                             ("input", {"type": "winlog"})):
            changed = copy.deepcopy(self.hits)
            changed[0]["_source"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_valid(changed, self.rows)

    def test_quarantine_must_be_the_exact_synthetic_decoder_control(self):
        hit = {"_index": QUARANTINE_INDEX, "_source": {"@timestamp": "2026-12-23T00:00:00Z",
               "message": MALFORMED, "error": {"type": "json"}, **copy.deepcopy(STAMP)}}
        self.assertEqual(validate_quarantine([hit])["error"], {"type": "json"})
        for field, value in (("message", "unreviewed content"), ("error", {"type": "mapping"}),
                             ("host", {"name": "private-host"})):
            changed = copy.deepcopy(hit)
            changed["_source"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_quarantine([changed])
        for records in ([], [hit, hit]):
            with self.assertRaises(ValueError):
                validate_quarantine(records)

    def test_eql_rejects_partial_wrong_source_and_control_pair(self):
        lookup = {h["_id"]: h for h in self.hits}
        response = {"is_running": False, "is_partial": False,
                    "hits": {"total": {"value": 1, "relation": "eq"},
                             "sequences": [{"events": [lookup[ref] for ref in EXPECTED[0]]}]}}
        self.assertEqual(validate_eql(response), EXPECTED)
        for flag in ("is_running", "is_partial", "timed_out"):
            changed = copy.deepcopy(response)
            changed[flag] = True
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                validate_eql(changed)
        changed = copy.deepcopy(response)
        changed["hits"]["sequences"][0]["events"][1] = self.hits[-1]
        with self.assertRaises(ValueError):
            validate_eql(changed)
        changed = copy.deepcopy(response)
        changed["hits"]["total"]["relation"] = "gte"
        with self.assertRaises(ValueError):
            validate_eql(changed)
        changed = copy.deepcopy(response)
        changed["hits"]["sequences"][0]["events"][0]["_index"] = "another-index"
        with self.assertRaises(ValueError):
            validate_eql(changed)

    def test_saved_live_evidence_agrees_with_pinned_capture(self):
        saved = json.loads((OUTPUT / "evidence.json").read_text(encoding="utf-8"))
        hits = [{"_index": VALID_INDEX, "_id": r["id"],
                 "_source": {k: v for k, v in r.items() if k != "id"}} for r in saved["valid_records"]]
        validate_valid(hits, self.rows)
        validate_quarantine([{"_index": QUARANTINE_INDEX, "_source": saved["quarantine_control"]}])
        self.assertEqual(saved["observed_pairs"], EXPECTED)
        self.assertEqual((saved["captured_records"], saved["synthetic_negative_controls"],
                          saved["valid_record_count"], saved["malformed_synthetic_controls"]), (36, 5, 41, 1))
        for hit in hits:
            self.assertEqual(set(hit["_source"]), ALLOWED | set(STAMP))


if __name__ == "__main__":
    unittest.main()
