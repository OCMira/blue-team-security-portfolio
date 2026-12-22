"""Run a safe captured Windows session-join check in a local Elastic instance.

The source's raw logon IDs are compared only in memory by the existing projection.
Only opaque session labels and limited analyst fields enter Elasticsearch.
"""

import argparse
import base64
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "sentinel-kql-detection-lab"))
from captured_session_join_validation import ARCHIVE, add_controls, load_capture, project_events  # noqa: E402
from captured_log_clear_validation import ARCHIVE_SHA256, JSON_SHA256, SOURCE_URL  # noqa: E402


INDEX = "soc-captured-security-lab-v1"
QUERY = """sequence by host.name, user.name, session.id with maxspan=1m
  [any where event.code == "1102"]
  [process where event.code == "4688"]"""
EXPECTED = [["L036", "L017"]]
ALLOWED = {"@timestamp", "event", "host", "user", "session", "lab"}


def local_endpoint(endpoint: str) -> str:
    """Validate the parsed authority before attaching local credentials."""
    try:
        parsed = urllib.parse.urlsplit(endpoint)
        port = parsed.port
        if (parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
                or parsed.username is not None or parsed.password is not None
                or not port or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError("use only a credential-free http://127.0.0.1:PORT endpoint") from None
    return f"http://127.0.0.1:{port}"


class NoLabRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise RuntimeError("redirects are not permitted for this authenticated local lab")


def document(row: dict, origin: datetime) -> dict:
    timestamp = origin + timedelta(milliseconds=row["source_tick_ms"])
    return {
        "@timestamp": timestamp.isoformat().replace("+00:00", "Z"),
        "event": {"code": str(row["event_id"]),
                  "category": "process" if row["event_id"] == 4688 else "configuration"},
        "host": {"name": row["computer"]},
        "user": {"name": row["account"]},
        "session": {"id": row["session_ref"]},
        "lab": {"event_ref": row["event_record_id"], "provenance": row["provenance"],
                "source_tick_ms": row["source_tick_ms"]},
    }


def request(endpoint: str, auth: str, method: str, path: str, body=None, content_type="application/json") -> dict:
    endpoint = local_endpoint(endpoint)
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("expected a relative local API path")
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    headers = {"Authorization": auth, "Content-Type": content_type}
    req = urllib.request.Request(endpoint + path, data=data, headers=headers, method=method)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoLabRedirects())
        with opener.open(req, timeout=45) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        raise RuntimeError(f"Elastic HTTP {exc.code}: {detail}") from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials-file", type=Path, required=True,
                        help="private local JSON with an elastic password; never commit it")
    parser.add_argument("--endpoint", default="http://127.0.0.1:9200")
    parser.add_argument("--index", default=INDEX)
    args = parser.parse_args()
    try:
        args.endpoint = local_endpoint(args.endpoint)
    except ValueError as exc:
        parser.error(str(exc))
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", args.index):
        parser.error("index must be a lowercase local index name")
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    version = request(args.endpoint, auth, "GET", "/")["version"]["number"]
    records = load_capture(ARCHIVE)
    rows = add_controls(project_events(records))
    if len(records) != 184 or len(rows) != 41:
        raise ValueError("pinned source projection changed")
    # The source's ordering and intervals are retained on a recent lab clock.
    # This does not represent the source's original UTC timestamps.
    origin = datetime.now(timezone.utc) - timedelta(minutes=3)
    docs = [document(row, origin) for row in rows]
    if any(set(doc) != ALLOWED for doc in docs):
        raise ValueError("unsafe field projection")
    mapping = {"mappings": {"properties": {
        "@timestamp": {"type": "date"},
        "event": {"properties": {"code": {"type": "keyword"}, "category": {"type": "keyword"}}},
        "host": {"properties": {"name": {"type": "keyword"}}},
        "user": {"properties": {"name": {"type": "keyword"}}},
        "session": {"properties": {"id": {"type": "keyword"}}},
        "lab": {"properties": {"event_ref": {"type": "keyword"},
                               "provenance": {"type": "keyword"},
                               "source_tick_ms": {"type": "integer"}}},
    }}}
    request(args.endpoint, auth, "PUT", "/" + args.index, mapping)
    lines = []
    for doc in docs:
        lines.extend((json.dumps({"index": {"_index": args.index,
                                              "_id": doc["lab"]["event_ref"]}}), json.dumps(doc)))
    bulk = request(args.endpoint, auth, "POST", "/_bulk?refresh=wait_for",
                   ("\n".join(lines) + "\n").encode(), "application/x-ndjson")
    if bulk.get("errors"):
        raise RuntimeError("bulk ingestion returned document errors")
    response = request(args.endpoint, auth, "POST", f"/{args.index}/_eql/search",
                       {"query": QUERY, "size": 100})
    pairs = sorted([[hit["_source"]["lab"]["event_ref"] for hit in sequence["events"]]
                    for sequence in response.get("hits", {}).get("sequences", [])])
    count = request(args.endpoint, auth, "GET", f"/{args.index}/_count")["count"]
    result = {"executed_at_utc": datetime.now(timezone.utc).isoformat(),
              "engine": f"Elasticsearch {version} EQL search API on a localhost-only self-managed lab",
              "source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256,
              "json_sha256": JSON_SHA256, "host_records_scanned": len(records),
              "captured_security_rows": sum(r["provenance"] == "captured" for r in rows),
              "synthetic_negative_controls": sum(r["provenance"] == "synthetic control" for r in rows),
              "ingested_documents": count, "index": args.index, "query": QUERY,
              "expected_pairs": EXPECTED, "observed_pairs": pairs,
              "passed": count == 41 and pairs == EXPECTED,
              "clock_note": "Source-local intervals retained; timestamps rebased to a recent synthetic lab clock."}
    target = ROOT / "build" / "elastic_lab"
    target.mkdir(parents=True, exist_ok=True)
    (target / "eql_validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Elastic EQL: {count} ingested rows; observed {pairs}; {'PASS' if result['passed'] else 'FAIL'}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
