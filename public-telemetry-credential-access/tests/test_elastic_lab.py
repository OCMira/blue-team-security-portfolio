import json
import copy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from elastic_lab import (ALLOWED, ARCHIVE, NoLabRedirects, add_controls, document,
                         load_capture, local_endpoint, project_events)
from elastic_rule_deploy import RULE, validate_rule
from elastic_alert_validate import complete_hits, validate_alerts, validate_ingestion


class ElasticProjectionTests(unittest.TestCase):
    def test_ingestion_check_rejects_changed_source_and_clock(self):
        rows = add_controls(project_events(load_capture(ARCHIVE)))
        origin = datetime(2026, 12, 22, tzinfo=timezone.utc)
        hits = [{"_id": row["event_record_id"], "_source": document(row, origin)} for row in rows]
        validate_ingestion(hits, rows)
        for field, value in (("host", {"name": "WRONG"}), ("@timestamp", "2026-12-22T00:00:00Z")):
            changed = copy.deepcopy(hits)
            # Use the second event to ensure a changed clock is compared with the first.
            changed[1]["_source"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_ingestion(changed, rows)
        changed = copy.deepcopy(hits)
        changed[0]["_source"]["unexpected_raw_field"] = "must not be indexed"
        with self.assertRaises(ValueError):
            validate_ingestion(changed, rows)

    def test_alert_validation_distinguishes_parent_from_blocks_and_rejects_false_links(self):
        def ancestor(ref, kind="event"):
            return {"id": ref, "type": kind, "index": "soc-captured-security-lab-v1" if kind == "event" else ""}
        parent = {"_id": "parent", "_source": {"kibana.alert.rule.uuid": "rule", "kibana.alert.ancestors": [
            ancestor("L036"), ancestor("block0", "signal"), ancestor("L017"), ancestor("block1", "signal")]}}
        blocks = [{"_id": f"block{position}", "_source": {"kibana.alert.rule.uuid": "rule",
            "kibana.alert.building_block_type": "default", "kibana.alert.group.id": "parent",
            "kibana.alert.group.index": position, "kibana.alert.ancestors": [ancestor(ref)]}}
            for position, ref in enumerate(("L036", "L017"))]
        records = [parent, *blocks]
        result = validate_alerts(records, "rule", "soc-captured-security-lab-v1")
        self.assertEqual((result["correlation_parent_count"], result["building_block_record_count"]), (1, 2))
        changed = copy.deepcopy(records)
        changed[0]["_source"]["kibana.alert.ancestors"][2]["id"] = "C_DIFFERENT_SESSION"
        with self.assertRaises(ValueError):
            validate_alerts(changed, "rule", "soc-captured-security-lab-v1")
        changed = copy.deepcopy(records)
        changed[1]["_source"]["kibana.alert.group.id"] = "other-parent"
        with self.assertRaises(ValueError):
            validate_alerts(changed, "rule", "soc-captured-security-lab-v1")
        changed = copy.deepcopy(records)
        changed[2]["_source"]["kibana.alert.ancestors"][0]["index"] = "other-source"
        with self.assertRaises(ValueError):
            validate_alerts(changed, "rule", "soc-captured-security-lab-v1")

    def test_partial_search_result_cannot_prove_control_exclusion(self):
        for relation, total in (("gte", 100), ("eq", 2)):
            with self.subTest(relation=relation), self.assertRaises(ValueError):
                complete_hits({"hits": {"total": {"value": total, "relation": relation}, "hits": [{}]}})

    def test_local_endpoint_rejects_credentials_remote_authorities_and_suffixes(self):
        self.assertEqual(local_endpoint("http://127.0.0.1:9200/"), "http://127.0.0.1:9200")
        for endpoint in ("http://127.0.0.1:9200@remote.invalid", "http://127.0.0.1.remote.invalid:9200",
                         "http://user:secret@127.0.0.1:9200", "http://127.0.0.1:9200/path",
                         "http://127.0.0.1:9200?x=1", "http://127.0.0.1:9200#other",
                         "http://127.0.0.1", "http://127.0.0.1:0", "https://127.0.0.1:9200"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                local_endpoint(endpoint)

    def test_authenticated_lab_transport_refuses_redirects(self):
        with self.assertRaises(RuntimeError):
            NoLabRedirects().redirect_request(None, None, 302, "Found", {}, "http://remote.invalid")

    def test_existing_rule_must_match_query_index_and_schedule_before_success(self):
        expected = json.loads(RULE.read_text(encoding="utf-8"))
        validate_rule(dict(expected), expected)
        for field, wrong in (("query", "any where true"), ("index", ["different-index"]),
                             ("enabled", False), ("from", "now-1s")):
            actual = {**expected, field: wrong}
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_rule(actual, expected)

    def test_pinned_capture_retains_order_and_excludes_raw_sensitive_fields(self):
        rows = add_controls(project_events(load_capture(ARCHIVE)))
        self.assertEqual((len(rows), sum(r["provenance"] == "captured" for r in rows)), (41, 36))
        origin = datetime(2026, 12, 22, tzinfo=timezone.utc)
        docs = {row["event_record_id"]: document(row, origin) for row in rows}
        clear = docs["L036"]
        process = docs["L017"]
        self.assertEqual(clear["session"]["id"], process["session"]["id"])
        self.assertEqual(clear["host"], process["host"])
        self.assertEqual(clear["user"], process["user"])
        self.assertEqual(process["lab"]["source_tick_ms"] - clear["lab"]["source_tick_ms"], 26134)
        for doc in docs.values():
            self.assertEqual(set(doc), ALLOWED)
            serialized = json.dumps(doc).lower()
            for excluded in ("logonid", "logon_id", "commandline", "message", "lsass", "0x3e7"):
                self.assertNotIn(excluded, serialized)


if __name__ == "__main__":
    unittest.main()
