"""Controlled output outage, graceful checkpoint and same-state append exercise.

Runs on Windows with the checksum-verified official binary. Only a dedicated
loopback forwarding gate and two new lab indices are used. Existing services,
indices, alert rules and cases are not stopped or modified.
"""
import argparse
import base64
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import time
import urllib.parse
import urllib.request
import zipfile

from elastic_alert_validate import complete_hits
from elastic_lab import (ARCHIVE, EXPECTED, NoLabRedirects, QUERY, add_controls,
                         document, load_capture, local_endpoint, project_events, request)
from filebeat_ingestion import (ARCHIVE_NAME, QUARANTINE_INDEX, ROOT, VALID_INDEX,
                               config, mapping, validate_eql, validate_valid, vendor_receipt)
from owned_filebeat_process import OwnedFilebeat, read_log

INDEX = "soc-filebeat-recovery-security-v1"
QUARANTINE = "soc-filebeat-recovery-quarantine-v1"
OUTPUT = ROOT / "build" / "filebeat_recovery"


def validate_ledger(ledger: list[dict], refs: list[str]) -> None:
    counts = Counter(r["ref"] for r in ledger)
    if counts != Counter(refs) or any(n != 1 for n in counts.values()):
        raise ValueError("forwarded source IDs missing or repeated")
    if any(r["status"] != 201 or r["operation"] not in ("index", "create") for r in ledger):
        raise ValueError("forwarded bulk item was not created successfully")


def validate_checkpoint(checkpoint: dict, input_bytes: int) -> None:
    if checkpoint != {"matching_registry_entries": 1, "committed_offset": input_bytes}:
        raise ValueError("registry does not commit exactly the controlled input byte offset")


def validate_recovery_evidence(result: dict, rows: list[dict]) -> None:
    """Reject unsupported delivery, checkpoint, lifecycle or source claims."""
    if result["index"] != INDEX or result["quarantine_index"] != QUARANTINE or result["query"] != QUERY:
        raise ValueError("recorded index/query scope changed")
    refs = [r["event_record_id"] for r in rows]
    validate_ledger(result["forwarded_actions"], refs)
    validate_checkpoint(result["first_checkpoint"], result["first_input_bytes"])
    validate_checkpoint(result["final_checkpoint"], result["final_input_bytes"])
    if result["final_input_bytes"] <= result["first_input_bytes"]:
        raise ValueError("the final input must contain the held appended record")
    expected_stop = {"signal": "CTRL_BREAK_EVENT", "dedicated_console_scope_verified": True,
                     "exit_code": 0, "stopping_message_observed": True, "stopped_message_observed": True}
    if result["graceful_stops"] != [expected_stop, expected_stop]:
        raise ValueError("two verified graceful stops are required")
    outage = result["outage"]
    metric = outage["queued_snapshot"]
    if (outage["unavailable_responses"] < 1 or outage["indexed_documents_while_unavailable"] != 0
            or outage["delivered_after_gate_restored"] != 40
            or metric["filebeat_events_added"] != 40 or metric["pipeline_events_active"] != 40
            or metric["output_events_acked"] != 0):
        raise ValueError("outage/queue/recovery evidence is inconsistent")
    for field in ("same_registry_and_input_id_reused", "first_1024_bytes_unchanged_after_append",
                  "all_fields_and_intervals_match", "no_owned_collector_running_after_run", "passed"):
        if result[field] is not True:
            raise ValueError("required recovery proof is absent: " + field)
    if (result["unchanged_file_observation_seconds"] < 12 or result["forwarded_actions_before_append"] != 40
            or result["appended_control_ref"] != refs[-1] or result["all_document_versions"] != [1]
            or result["gate_validation_failures"] != 0 or result["quarantine_count"] != 0
            or result["final_document_count"] != 41 or result["captured_records"] != 36
            or result["synthetic_controls"] != 5 or result["observed_pairs"] != EXPECTED):
        raise ValueError("restart/append/source totals do not support the recorded result")
    hits = [{"_index": INDEX, "_id": r["id"], "_source": {k: v for k, v in r.items() if k != "id"}}
            for r in result["valid_records"]]
    validate_valid(hits, rows, INDEX)


def registry_checkpoint(state: Path, source: Path) -> dict:
    # The memlog backend is append-only. Select the last value of each key and
    # compare its private source path in memory; never export that path or key.
    entries = {}
    for path in sorted((state / "registry/filebeat").glob("*.json")):
        if path.name != "log.json":
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if "k" in row and "v" in row:
                entries[row["k"]] = row["v"]
    selected = [v for v in entries.values()
                if Path(v.get("meta", {}).get("source", "")).resolve() == source.resolve()]
    return {"matching_registry_entries": len(selected),
            "committed_offset": selected[0].get("cursor", {}).get("offset") if len(selected) == 1 else None}


def wait_for(check, timeout: float, description: str):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.3)
    raise RuntimeError(description + "; inspect private evidence before repeating")


def queued_snapshot(log: Path) -> dict | None:
    for record in read_log(log):
        metrics = record.get("monitoring", {}).get("metrics", {})
        events = metrics.get("filebeat", {}).get("events", {})
        pipeline = metrics.get("libbeat", {}).get("pipeline", {}).get("events", {})
        output = metrics.get("libbeat", {}).get("output", {}).get("events", {})
        if events.get("added") == 40 and pipeline.get("active") == 40 and output.get("acked", 0) == 0:
            return {"filebeat_events_added": 40, "pipeline_events_active": 40,
                    "output_events_acked": 0, "metric_timestamp": record["@timestamp"]}
    return None


class Gate:
    """Forwards only authenticated root/license reads or reviewed scoped bulk."""
    def __init__(self, endpoint: str, auth: str, refs: list[str]):
        self.endpoint = local_endpoint(endpoint)
        self.auth = auth
        self.refs = set(refs)
        self.opened = False
        self.unavailable_responses = 0
        self.ledger = []
        self.failures = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.forward()

            def do_POST(self):
                self.forward()

            def respond(self, status, body, product=False):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if product:
                    self.send_header("X-Elastic-Product", "Elasticsearch")
                self.end_headers()
                self.wfile.write(body)

            def forward(self):
                try:
                    parsed = urllib.parse.urlsplit(self.path)
                    if parsed.scheme or parsed.netloc or self.headers.get("Authorization") != outer.auth:
                        raise ValueError("nonlocal or unauthenticated gate request")
                    if (self.command, parsed.path) not in (("GET", "/"), ("GET", "/_license"), ("POST", "/_bulk")):
                        raise ValueError("gate request is outside root/scoped bulk APIs")
                    size = int(self.headers.get("Content-Length", "0"))
                    if size > 1024 * 1024 or self.headers.get("Transfer-Encoding"):
                        raise ValueError("unsupported gate request framing")
                    body = self.rfile.read(size)
                    if not outer.opened:
                        with outer.lock:
                            outer.unavailable_responses += 1
                        self.respond(503, b'{"error":"controlled output unavailable"}')
                        return
                    actions = []
                    if parsed.path == "/_bulk":
                        if self.headers.get("Content-Encoding"):
                            raise ValueError("compression must be disabled for this reviewed ledger")
                        lines = body.decode("utf-8").splitlines()
                        if len(lines) % 2:
                            raise ValueError("incomplete controlled bulk body")
                        for pos in range(0, len(lines), 2):
                            meta, source = json.loads(lines[pos]), json.loads(lines[pos + 1])
                            if len(meta) != 1:
                                raise ValueError("unexpected controlled bulk action")
                            operation, target = next(iter(meta.items()))
                            if (operation not in ("index", "create") or target.get("_index") != INDEX
                                    or target.get("_id") not in outer.refs):
                                raise ValueError("bulk request targets an unapproved index/document")
                            actions.append((operation, target["_id"]))
                            row = next(r for r in outer.rows if r["event_record_id"] == target["_id"])
                            validate_valid([{"_index": INDEX, "_id": target["_id"], "_source": source}], [row], INDEX)
                    req = urllib.request.Request(outer.endpoint + self.path,
                        data=body if self.command == "POST" else None, method=self.command,
                        headers={"Authorization": outer.auth, "Content-Type": self.headers.get("Content-Type", "application/json")})
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoLabRedirects())
                    with opener.open(req, timeout=30) as response:
                        payload, status = response.read(), response.status
                        product = response.headers.get("X-Elastic-Product") == "Elasticsearch"
                    if actions:
                        result = json.loads(payload)
                        if len(result["items"]) != len(actions):
                            raise ValueError("bulk response item count differs from sent actions")
                        with outer.lock:
                            for (operation, ref), item in zip(actions, result["items"]):
                                outer.ledger.append({"ref": ref, "operation": operation, "status": item[operation]["status"]})
                    self.respond(status, payload, product)
                except Exception as exc:
                    with outer.lock:
                        outer.failures.append(type(exc).__name__)
                    self.respond(502, b'{"error":"controlled gate validation failed"}')

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def search(endpoint: str, auth: str) -> list[dict]:
    request(endpoint, auth, "POST", f"/{INDEX}/_refresh")
    return complete_hits(request(endpoint, auth, "POST", f"/{INDEX}/_search",
        {"size": 100, "track_total_hits": True, "version": True, "query": {"match_all": {}}}))


def validate_versions(hits: list[dict]) -> None:
    if any(h.get("_version") != 1 for h in hits):
        raise ValueError("a source document has been overwritten; no no-repeat claim")


def run(args) -> dict:
    endpoint = local_endpoint(args.endpoint)
    directory = args.directory.resolve()
    if directory.is_relative_to(ROOT.parent.resolve()):
        raise ValueError("private work/state/log directory must be outside the public repository")
    receipt = vendor_receipt(args.archive, args.checksum)
    with zipfile.ZipFile(args.archive) as archive:
        binary = archive.read(ARCHIVE_NAME.removesuffix(".zip") + "/filebeat.exe")
    if hashlib.sha256(binary).digest() != hashlib.sha256(args.executable.read_bytes()).digest():
        raise ValueError("executable differs from the checksum-verified vendor archive")
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    if request(endpoint, auth, "GET", "/")["version"]["number"] != "9.6.0":
        raise ValueError("expected the existing authorized Elasticsearch 9.6.0 lab")
    directory.mkdir(parents=True, exist_ok=False)
    rows = add_controls(project_events(load_capture(ARCHIVE)))
    if len(rows) != 41 or rows[-1]["provenance"] != "synthetic control":
        raise ValueError("pinned captured/control projection changed")
    refs = [r["event_record_id"] for r in rows]
    origin = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=3)
    lines = [json.dumps({**document(r, origin), "shipper_id": r["event_record_id"]}, separators=(",", ":")) + "\n" for r in rows]
    source = directory / "controlled-security.ndjson"
    source.write_text("".join(lines[:40]), encoding="utf-8", newline="\n")
    initial_bytes = source.stat().st_size
    fingerprint = source.read_bytes()[:1024]
    state = directory / "state"
    for index in (INDEX, QUARANTINE):
        request(endpoint, auth, "PUT", "/" + index, mapping())
    gate = Gate(endpoint, auth, refs)
    gate.rows = rows
    gate.start()
    gate_endpoint = f"http://127.0.0.1:{gate.server.server_port}"
    text = config(source, gate_endpoint).replace(VALID_INDEX, INDEX).replace(QUARANTINE_INDEX, QUARANTINE)
    text += "\nfilebeat.registry.flush: 0s\nlogging.metrics.period: 2s\noutput.elasticsearch.compression_level: 0\noutput.elasticsearch.backoff.init: 1s\noutput.elasticsearch.backoff.max: 2s\n"
    config_path = directory / "filebeat.yml"
    config_path.write_text(text, encoding="utf-8")
    environment = dict(os.environ)
    environment["SOC_LAB_ELASTIC_PASSWORD"] = password
    processes = []
    progress = {"phase": "prepared"}

    def save():
        (directory / "private-progress.json").write_text(json.dumps({**progress,
            "ledger": gate.ledger, "gate_failures": gate.failures}, indent=2) + "\n", encoding="utf-8")

    try:
        first_log = directory / "first-runtime.log"
        first = OwnedFilebeat(args.executable, config_path, state, first_log, environment)
        processes.append(first)
        first.wait_started()
        queued = wait_for(lambda: queued_snapshot(first_log), 25, "did not observe 40 queued events")
        if not gate.unavailable_responses or gate.ledger or search(endpoint, auth):
            raise ValueError("outage phase did not hold all 40 events before indexing")
        progress.update(phase="outage_observed", queued=queued,
                        unavailable_responses=gate.unavailable_responses)
        save()
        gate.opened = True
        wait_for(lambda: len(gate.ledger) == 40, 45, "gate recovery did not acknowledge 40 actions")
        validate_ledger(gate.ledger, refs[:40])
        initial_hits = search(endpoint, auth)
        validate_valid(initial_hits, rows[:40], INDEX)
        validate_versions(initial_hits)
        stop1 = first.stop()
        checkpoint1 = registry_checkpoint(state, source)
        validate_checkpoint(checkpoint1, initial_bytes)
        progress.update(phase="first_graceful_checkpoint", first_stop=stop1,
                        first_checkpoint=checkpoint1, initial_bytes=initial_bytes)
        save()
        print("Recovery: 40 queued events delivered after gate restoration; graceful checkpoint verified", flush=True)

        second = OwnedFilebeat(args.executable, config_path, state, directory / "second-runtime.log", environment)
        processes.append(second)
        second.wait_started()
        quiet_start = time.monotonic()
        quiet_seconds = 12
        while time.monotonic() - quiet_start < quiet_seconds:
            if second.process.poll() is not None or len(gate.ledger) != 40 or gate.failures:
                raise ValueError("unchanged-file restart did not stay quiet")
            time.sleep(0.3)
        quiet_hits = search(endpoint, auth)
        validate_valid(quiet_hits, rows[:40], INDEX)
        validate_versions(quiet_hits)
        with source.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(lines[-1])
            handle.flush()
            os.fsync(handle.fileno())
        if source.read_bytes()[:1024] != fingerprint:
            raise ValueError("append changed the existing file fingerprint region")
        progress.update(phase="held_control_appended", quiet_window_seconds=quiet_seconds)
        save()
        wait_for(lambda: len(gate.ledger) == 41, 30, "appended control was not acknowledged")
        validate_ledger(gate.ledger, refs)
        stop2 = second.stop()
        checkpoint2 = registry_checkpoint(state, source)
        validate_checkpoint(checkpoint2, source.stat().st_size)
        final_hits = search(endpoint, auth)
        valid = validate_valid(final_hits, rows, INDEX)
        validate_versions(final_hits)
        pairs = validate_eql(request(endpoint, auth, "POST", f"/{INDEX}/_eql/search",
                                    {"query": QUERY, "size": 100}), INDEX)
        quarantine_count = request(endpoint, auth, "GET", f"/{QUARANTINE}/_count")["count"]
        if gate.failures or quarantine_count:
            raise ValueError("gate validation or unexpected quarantine event failed this run")
        result = {"observed_at_utc": datetime.now(timezone.utc).isoformat(),
            "engine": {"filebeat": "9.6.0", "elasticsearch": request(endpoint, auth, "GET", "/")["version"]["number"]},
            "download": receipt, "executed_binary_matches_verified_archive": True,
            "environment": "Two hidden owned foreground child processes; one exact controlled file; loopback-only temporary forwarding gate",
            "index": INDEX, "quarantine_index": QUARANTINE, "outage": {
                "method": "Temporary gate returns HTTP 503 before forwarding; Elasticsearch itself stays running",
                "unavailable_responses": progress["unavailable_responses"], "queued_snapshot": queued,
                "indexed_documents_while_unavailable": 0, "delivered_after_gate_restored": 40},
            "first_input_bytes": initial_bytes, "final_input_bytes": source.stat().st_size,
            "first_checkpoint": checkpoint1, "final_checkpoint": checkpoint2,
            "graceful_stops": [stop1, stop2], "same_registry_and_input_id_reused": True,
            "unchanged_file_observation_seconds": quiet_seconds, "forwarded_actions_before_append": 40,
            "first_1024_bytes_unchanged_after_append": True, "appended_control_ref": refs[-1],
            "forwarded_actions": gate.ledger, "gate_validation_failures": 0,
            "captured_records": 36, "synthetic_controls": 5, "final_document_count": len(valid),
            "all_document_versions": sorted({h["_version"] for h in final_hits}),
            "all_fields_and_intervals_match": True, "quarantine_count": quarantine_count,
            "observed_pairs": pairs, "query": QUERY, "valid_records": valid,
            "no_owned_collector_running_after_run": all(p.process.poll() is not None for p in processes),
            "limitations": ["One memory-queue outage/recovery and normal-stop restart/append sequence; not a general delivery guarantee.",
                            "No crash, power loss, disk-queue recovery, rotation, queue saturation, ACK-loss or fleet-scale test.",
                            "A temporary loopback gate controls transport availability; the actual Elasticsearch service is never stopped.",
                            "Captured safe projection and labelled controls, rebased timestamps; not raw EVTX, live EDR or production monitoring.",
                            "Assistant-executed; Rafael's independent replay and explanation remain pending."], "passed": True}
        validate_recovery_evidence(result, rows)
        OUTPUT.mkdir(parents=True, exist_ok=True)
        (OUTPUT / "evidence.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        progress["phase"] = "complete"
        save()
        return result
    finally:
        for process in processes:
            process.cleanup()
        gate.close()
        save()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--credentials-file", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--checksum", type=Path, required=True)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--endpoint", default="http://127.0.0.1:9200")
    args = parser.parse_args()
    args.executable = args.executable.resolve()
    result = run(args)
    print(f"PASS: 40 queued -> recovered; same-state restart -> one append; {result['final_document_count']} version-1 documents; EQL {EXPECTED}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
