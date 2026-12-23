"""Prepare or verify one controlled Filebeat filestream ingestion exercise.

Preparation creates two dedicated indices and private inputs/configuration. It
never starts a service or collects Windows event logs. Verification is read-only
apart from refreshing those indices and writing allowlisted local evidence.
Run the official, checksum-verified Filebeat binary separately in the foreground.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re

from elastic_alert_validate import complete_hits
from elastic_lab import (ALLOWED, ARCHIVE, ARCHIVE_SHA256, EXPECTED, JSON_SHA256,
                         QUERY, SOURCE_URL, add_controls, document, load_capture,
                         local_endpoint, project_events, request)

ROOT = Path(__file__).resolve().parent
VERSION = "9.6.0"
ARCHIVE_NAME = f"filebeat-{VERSION}-windows-x86_64.zip"
DOWNLOAD_URL = f"https://artifacts.elastic.co/downloads/beats/filebeat/{ARCHIVE_NAME}"
SHA512 = "0a26302809094b90406cfced1617da2b2a1bfcc1bea03f6f0381c31e9d64c7db2bdc997dd606b63d858b2b98e71941d3b763f4d4908e0f46da49480c149368b5"
ARCHIVE_BYTES = 55391668
VALID_INDEX = "soc-filebeat-captured-security-v1"
QUARANTINE_INDEX = "soc-filebeat-json-quarantine-v1"
MALFORMED = '{"synthetic_control":"MALFORMED_JSON",'
STAMP = {"agent": {"type": "filebeat", "version": VERSION},
         "input": {"type": "filestream"}}
OUTPUT = ROOT / "build" / "filebeat_ingestion"


def vendor_receipt(archive: Path, checksum: Path) -> dict:
    """Compare the downloaded archive with the separately retrieved sidecar."""
    expected = checksum.read_text(encoding="utf-8").split()[0].lower()
    if not re.fullmatch(r"[0-9a-f]{128}", expected):
        raise ValueError("invalid SHA512 sidecar")
    digest = hashlib.sha512()
    with archive.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    if (digest.hexdigest() != expected or expected != SHA512
            or archive.name != ARCHIVE_NAME or archive.stat().st_size != ARCHIVE_BYTES):
        raise ValueError("official archive name/checksum mismatch")
    return {"url": DOWNLOAD_URL, "checksum_url": DOWNLOAD_URL + ".sha512",
            "sha512": expected, "archive_bytes": archive.stat().st_size,
            "vendor_sidecar_matches": True}


def config(source: Path, endpoint: str) -> str:
    # JSON strings are valid YAML scalars; no password value is written here.
    path = json.dumps(source.resolve().as_posix())
    endpoint = json.dumps(local_endpoint(endpoint))
    return f'''name: soc-captured-lab-filebeat
filebeat.inputs:
  - type: filestream
    id: controlled-captured-security-v1
    enabled: true
    paths: [{path}]
    publisher_pipeline.disable_host: true
    parsers:
      - ndjson:
          target: ""
          overwrite_keys: true
          add_error_key: true
          document_id: shipper_id
processors:
  - include_fields:
      fields: ["event", "host", "user", "session", "lab", "agent.type", "agent.version", "input.type", "error.type", "message"]
setup.template.enabled: false
setup.ilm.enabled: false
setup.dashboards.enabled: false
monitoring.enabled: false
http.enabled: false
output.elasticsearch:
  hosts: [{endpoint}]
  username: "elastic"
  password: "${{SOC_LAB_ELASTIC_PASSWORD}}"
  index: "{VALID_INDEX}"
  indices:
    - index: "{QUARANTINE_INDEX}"
      when.equals:
        error.type: "json"
  bulk_max_size: 100
queue.mem:
  events: 256
  flush.min_events: 1
  flush.timeout: 1s
filebeat.shutdown_timeout: 10s
logging.level: info
logging.to_files: false
logging.to_stderr: true
'''


def mapping() -> dict:
    return {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {"dynamic": "strict", "properties": {
        "@timestamp": {"type": "date"},
        "event": {"properties": {"code": {"type": "keyword"}, "category": {"type": "keyword"}}},
        "host": {"properties": {"name": {"type": "keyword"}}},
        "user": {"properties": {"name": {"type": "keyword"}}},
        "session": {"properties": {"id": {"type": "keyword"}}},
        "lab": {"properties": {"event_ref": {"type": "keyword"},
                               "provenance": {"type": "keyword"},
                               "source_tick_ms": {"type": "integer"}}},
        "agent": {"properties": {"type": {"type": "keyword"}, "version": {"type": "keyword"}}},
        "input": {"properties": {"type": {"type": "keyword"}}},
        "error": {"properties": {"type": {"type": "keyword"}}},
        "message": {"type": "keyword", "index": False, "doc_values": False},
    }}}


def prepare(directory: Path, endpoint: str, auth: str, receipt: dict) -> None:
    # Refuse reuse, so a repeat cannot silently overwrite a prior input/state.
    directory.mkdir(parents=True, exist_ok=False)
    rows = add_controls(project_events(load_capture(ARCHIVE)))
    if len(rows) != 41:
        raise ValueError("pinned captured projection changed")
    origin = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=3)
    lines = []
    for row in rows:
        doc = document(row, origin)
        if set(doc) != ALLOWED:
            raise ValueError("unsafe projection")
        lines.append(json.dumps({**doc, "shipper_id": row["event_record_id"]}, separators=(",", ":")))
    # One explicit decoder-failure control; no actual payload or host log input.
    lines.insert(20, MALFORMED)
    source = directory / "controlled-security.ndjson"
    source.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (directory / "filebeat.yml").write_text(config(source, endpoint), encoding="utf-8")
    (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    for index in (VALID_INDEX, QUARANTINE_INDEX):
        request(endpoint, auth, "PUT", "/" + index, mapping())


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("timestamp must have an offset")
    return parsed


def validate_valid(hits: list[dict], rows: list[dict], index: str = VALID_INDEX) -> list[dict]:
    expected = {row["event_record_id"]: row for row in rows}
    if len(hits) != len(expected) or {h["_id"] for h in hits} != set(expected):
        raise ValueError("captured/control IDs missing, duplicated or unexpected")
    origin = None
    safe = []
    for hit in sorted(hits, key=lambda h: h["_id"]):
        source = hit["_source"]
        if hit["_index"] != index or set(source) != ALLOWED | set(STAMP):
            raise ValueError("valid event has an unexpected index or field")
        if any(source[key] != value for key, value in STAMP.items()):
            raise ValueError("event does not have the reviewed Filebeat/filestream stamps")
        row = expected[hit["_id"]]
        inferred = timestamp(source["@timestamp"]) - timedelta(milliseconds=row["source_tick_ms"])
        if origin is None:
            origin = inferred
        if inferred != origin:
            raise ValueError("Filebeat changed a source-local interval")
        wanted = document(row, origin)
        if (any(source[k] != wanted[k] for k in ALLOWED - {"@timestamp"})
                or timestamp(source["@timestamp"]) != timestamp(wanted["@timestamp"])):
            raise ValueError("Filebeat projection differs from pinned captured/control fields")
        # The exact shape has already been checked. No shipper IDs or file paths.
        safe.append({"id": hit["_id"], **source})
    return safe


def validate_quarantine(hits: list[dict]) -> dict:
    if len(hits) != 1:
        raise ValueError("expected exactly one malformed-line quarantine record")
    hit = hits[0]
    source = hit["_source"]
    if (hit["_index"] != QUARANTINE_INDEX
            or set(source) != {"@timestamp", "agent", "input", "error", "message"}
            or source["error"] != {"type": "json"}
            or source["message"] != MALFORMED
            or any(source[k] != v for k, v in STAMP.items())):
        raise ValueError("quarantine record is not the isolated synthetic decoder control")
    timestamp(source["@timestamp"])
    return {"@timestamp": source["@timestamp"], "message": MALFORMED,
            "error": {"type": "json"}, **STAMP}


def validate_eql(response: dict, index: str = VALID_INDEX) -> list[list[str]]:
    if response.get("is_running") or response.get("is_partial") or response.get("timed_out"):
        raise ValueError("EQL response is incomplete")
    sequences = response["hits"].get("sequences", [])
    total = response["hits"]["total"]
    if total != {"value": len(sequences), "relation": "eq"}:
        raise ValueError("EQL result count is not exact")
    pairs = []
    for sequence in sequences:
        events = sequence["events"]
        if any(e["_index"] != index or e["_id"] != e["_source"]["lab"]["event_ref"] for e in events):
            raise ValueError("EQL source index or IDs changed")
        pairs.append([e["_source"]["lab"]["event_ref"] for e in events])
    if sorted(pairs) != EXPECTED:
        raise ValueError("Filebeat EQL pair differs from L036 -> L017")
    return pairs


def verify(directory: Path, endpoint: str, auth: str) -> dict:
    rows = add_controls(project_events(load_capture(ARCHIVE)))
    request(endpoint, auth, "POST", f"/{VALID_INDEX},{QUARANTINE_INDEX}/_refresh")
    hits = {}
    for index in (VALID_INDEX, QUARANTINE_INDEX):
        response = request(endpoint, auth, "POST", f"/{index}/_search",
                           {"size": 100, "track_total_hits": True, "query": {"match_all": {}}})
        hits[index] = complete_hits(response)
    valid = validate_valid(hits[VALID_INDEX], rows)
    quarantine = validate_quarantine(hits[QUARANTINE_INDEX])
    eql = request(endpoint, auth, "POST", f"/{VALID_INDEX}/_eql/search", {"query": QUERY, "size": 100})
    pairs = validate_eql(eql)
    receipt = json.loads((directory / "receipt.json").read_text(encoding="utf-8"))
    # Receipt was written by prepare after checksum verification; public keys fixed.
    if set(receipt) != {"url", "checksum_url", "sha512", "archive_bytes", "vendor_sidecar_matches"}:
        raise ValueError("unexpected download receipt fields")
    if receipt != {"url": DOWNLOAD_URL, "checksum_url": DOWNLOAD_URL + ".sha512",
                   "sha512": SHA512, "archive_bytes": ARCHIVE_BYTES, "vendor_sidecar_matches": True}:
        raise ValueError("download receipt differs from the checksum-verified version")
    result = {"observed_at_utc": datetime.now(timezone.utc).isoformat(),
        "engine": {"filebeat": VERSION, "elasticsearch": request(endpoint, auth, "GET", "/")["version"]["number"]},
        "environment": "Foreground Filebeat; one controlled file; authenticated loopback Elasticsearch; no system event input or EDR",
        "download": receipt, "source_url": SOURCE_URL, "source_archive_sha256": ARCHIVE_SHA256,
        "source_json_sha256": JSON_SHA256, "valid_index": VALID_INDEX,
        "quarantine_index": QUARANTINE_INDEX, "captured_records": 36, "synthetic_negative_controls": 5,
        "valid_record_count": len(valid), "malformed_synthetic_controls": len(hits[QUARANTINE_INDEX]),
        "all_source_fields_and_intervals_preserved": True, "observed_pairs": pairs,
        "query": QUERY, "valid_records": valid, "quarantine_control": quarantine,
        "limitations": ["Captured Security projection plus labelled synthetic controls; not raw EVTX ingestion.",
                        "Rebased lab clock; no claim of original UTC timing.",
                        "Filebeat agent stamps support transport validation, not endpoint detection.",
                        "One pass only; restart, rotation, outage recovery and delivery guarantees are not tested.",
                        "No new enabled detection rule, live EDR or production monitoring.",
                        "Assistant executed; Rafael's independent replay remains unverified."],
        "passed": True}
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "evidence.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify"))
    parser.add_argument("--directory", type=Path, required=True, help="private working directory outside this repository")
    parser.add_argument("--credentials-file", type=Path, required=True)
    parser.add_argument("--endpoint", default="http://127.0.0.1:9200")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--checksum", type=Path)
    args = parser.parse_args()
    endpoint = local_endpoint(args.endpoint)
    if args.directory.resolve().is_relative_to(ROOT.parent.resolve()):
        parser.error("shipper configuration, state and input must stay outside the public repository")
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    if args.action == "prepare":
        if not args.archive or not args.checksum:
            parser.error("prepare requires the official archive and SHA512 sidecar")
        prepare(args.directory, endpoint, auth, vendor_receipt(args.archive, args.checksum))
        print("Prepared: 41 safe records + one malformed control; two dedicated indices; no collector started")
    else:
        result = verify(args.directory, endpoint, auth)
        print(f"PASS: {result['valid_record_count']} source/control rows, one quarantined decoder control; EQL {result['observed_pairs']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
