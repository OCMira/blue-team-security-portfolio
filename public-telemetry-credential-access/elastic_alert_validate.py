"""Read and validate the existing local Elastic Security rule and alert evidence.

This script does not create an index, deploy a rule, run a backfill, change an
alert status, or call a response connector. Credentials stay outside the repo.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import urllib.parse

from elastic_lab import (ALLOWED, ARCHIVE, EXPECTED, INDEX, add_controls, document,
                         load_capture, local_endpoint, project_events, request)
from elastic_rule_deploy import RULE, call, validate_rule

ROOT = Path(__file__).resolve().parent
FIELDS = ["@timestamp", "kibana.alert.building_block_type", "kibana.alert.group.id",
          "kibana.alert.group.index", "kibana.alert.rule.uuid", "kibana.alert.ancestors",
          "kibana.alert.workflow_status", "kibana.alert.original_event.code",
          "kibana.alert.rule.execution.timestamp"]


def complete_hits(response: dict) -> list[dict]:
    if response.get("timed_out") or response.get("_shards", {}).get("failed", 0):
        raise ValueError("search timed out or a shard failed; evidence is incomplete")
    hits = response["hits"]
    if hits["total"]["relation"] != "eq" or hits["total"]["value"] != len(hits["hits"]):
        raise ValueError("search result is truncated; cannot assert control exclusion")
    return hits["hits"]


def validate_ingestion(hits: list[dict], rows: list[dict]) -> None:
    expected = {row["event_record_id"]: row for row in rows}
    if len(hits) != len(expected) or {hit["_id"] for hit in hits} != set(expected):
        raise ValueError("indexed IDs differ from the pinned capture and controls")
    origin = None
    for hit in hits:
        source = hit["_source"]
        row = expected[hit["_id"]]
        if set(source) != ALLOWED:
            raise ValueError("indexed document contains an unexpected field")
        timestamp = datetime.fromisoformat(source["@timestamp"].replace("Z", "+00:00"))
        inferred_origin = timestamp - timedelta(milliseconds=row["source_tick_ms"])
        if origin is None:
            origin = inferred_origin
        if inferred_origin != origin:
            raise ValueError("indexed clock does not retain source-local intervals")
        expected_doc = document(row, inferred_origin)
        if source != expected_doc:
            raise ValueError("indexed safe projection differs from the pinned source")


def validate_alerts(hits: list[dict], rule_uuid: str, index: str) -> dict:
    parents, blocks = [], []
    for hit in hits:
        source = hit["_source"]
        if source.get("kibana.alert.rule.uuid") != rule_uuid:
            raise ValueError("alert belongs to another rule")
        ancestors = [entry for entry in source.get("kibana.alert.ancestors", []) if entry.get("type") == "event"]
        if not ancestors or any(entry.get("index") != index for entry in ancestors):
            raise ValueError("alert source index is missing or unexpected")
        if source.get("kibana.alert.building_block_type"):
            blocks.append(hit)
        else:
            parents.append(hit)
    if len(parents) != 1 or len(blocks) != 2:
        raise ValueError("expected one correlation parent and two building-block records")
    parent = parents[0]
    parent_source = parent["_source"]
    parent_refs = [a["id"] for a in parent_source["kibana.alert.ancestors"] if a.get("type") == "event"]
    if [parent_refs] != EXPECTED:
        raise ValueError("parent alert source pair differs from the captured lead")
    blocks.sort(key=lambda hit: hit["_source"].get("kibana.alert.group.index", -1))
    block_refs = []
    for position, hit in enumerate(blocks):
        source = hit["_source"]
        refs = [a["id"] for a in source["kibana.alert.ancestors"] if a.get("type") == "event"]
        if (source.get("kibana.alert.group.id") != parent["_id"]
                or source.get("kibana.alert.group.index") != position or len(refs) != 1):
            raise ValueError("building-block group membership or order is inconsistent")
        block_refs.extend(refs)
    if block_refs != parent_refs:
        raise ValueError("building blocks do not corroborate the parent source pair")
    linked_signals = {a["id"] for a in parent_source["kibana.alert.ancestors"] if a.get("type") == "signal"}
    if linked_signals != {hit["_id"] for hit in blocks}:
        raise ValueError("parent does not link the two observed building-block records")
    return {"correlation_parent_count": 1, "building_block_record_count": 2,
            "total_alert_index_records": len(hits), "observed_source_pairs": [parent_refs],
            "parent_alert_id": parent["_id"], "rule_execution_timestamp": parent_source.get("kibana.alert.rule.execution.timestamp"),
            "workflow_status_at_observation": parent_source.get("kibana.alert.workflow_status"),
            "synthetic_control_in_alert_ancestry": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials-file", type=Path, required=True)
    parser.add_argument("--elastic-endpoint", default="http://127.0.0.1:9200")
    parser.add_argument("--kibana-endpoint", default="http://127.0.0.1:5601")
    args = parser.parse_args()
    for endpoint in (args.elastic_endpoint, args.kibana_endpoint):
        local_endpoint(endpoint)
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    reviewed = json.loads(RULE.read_text(encoding="utf-8"))
    rule = call(args.kibana_endpoint, auth, "GET", "/api/detection_engine/rules?rule_id=" + urllib.parse.quote(reviewed["rule_id"]))
    validate_rule(rule, reviewed)
    rows = add_controls(project_events(load_capture(ARCHIVE)))
    indexed = request(args.elastic_endpoint, auth, "POST", f"/{INDEX}/_search",
                      {"size": 100, "track_total_hits": True, "query": {"match_all": {}}})
    validate_ingestion(complete_hits(indexed), rows)
    response = request(args.elastic_endpoint, auth, "POST", "/.alerts-security.alerts-default/_search", {
        "size": 100, "track_total_hits": True,
        "query": {"term": {"kibana.alert.rule.uuid": rule["id"]}}, "_source": FIELDS})
    hits = complete_hits(response)
    validation = validate_alerts(hits, rule["id"], INDEX)
    es_version = request(args.elastic_endpoint, auth, "GET", "/")["version"]["number"]
    kb_version = call(args.kibana_endpoint, auth, "GET", "/api/status")["version"]["number"]
    result = {"observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "engine": {"elasticsearch": es_version, "kibana": kb_version},
        "environment": "Authenticated self-managed loopback-only lab; no EDR agent enrolled",
        "rule_id": rule["rule_id"], "rule_uuid": rule["id"], "rule_enabled": rule["enabled"],
        "deployed_definition_matches_reviewed_file": True,
        "last_execution_status": rule.get("execution_summary", {}).get("last_execution", {}).get("status"),
        "indexed_projection_matches_pinned_capture_and_controls": True,
        "captured_security_rows": 36, "synthetic_negative_controls": 5,
        "control_refs": [row["event_record_id"] for row in rows if row["provenance"] == "synthetic control"],
        "expected_source_pairs": EXPECTED, **validation, "passed": True,
        "limitations": ["Alert is a same-session lab review lead, not proof of compromise or causation.",
                        "Timestamps are rebased; no claim of original UTC timing.",
                        "Assistant-executed local lab; Rafael's independent replay is not verified.",
                        "No live EDR, Sentinel deployment, production monitoring or response action."]}
    target = ROOT / "build" / "elastic_lab"
    target.mkdir(exist_ok=True, parents=True)
    (target / "alert_validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (target / "alert_evidence.json").write_text(json.dumps({"fields_requested": FIELDS, "records": hits}, indent=2) + "\n", encoding="utf-8")
    print("PASS: one correlation parent, two building-block records, captured L036 -> L017; five controls excluded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
