"""Test two Sigma variants on safe captured process projections in local Elastic.

The command strings are deliberately reconstructed switch shapes, never the
source payloads. This executes search queries, not processes or response actions.
"""
import argparse
import base64
import csv
import hashlib
import importlib.metadata
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch.windows import ecs_windows

from captured_rule_review import (
    ARCHIVE_SHA256, JSON_SHA256, SOURCE_URL, candidate_rule, source_records,
)
from verify_rules import load_rules, matches

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "public-telemetry-credential-access"))
from elastic_lab import local_endpoint, request  # noqa: E402

OUT = ROOT / "build" / "elastic_backend"
RULE_PATH = ROOT / "rules" / "01_encoded_powershell.yml"
SOURCE_LOG = "Microsoft-Windows-Sysmon/Operational"
SCHEMA_KEYS = {"event", "process", "user", "lab"}


def compile_queries(rule):
    result = {}
    for name, variant in (("baseline", rule), ("candidate", candidate_rule(rule))):
        backend = LuceneBackend(processing_pipeline=ecs_windows())
        converted = backend.convert(SigmaCollection.from_yaml(yaml.safe_dump(variant)))
        if len(converted) != 1 or not isinstance(converted[0], str):
            raise ValueError("expected exactly one Lucene query per variant")
        result[name] = converted[0]
    return result


def as_sigma(doc):
    return {"logsource": {"category": "process_creation", "product": "windows"},
            "fields": {"Image": doc["process"]["executable"],
                       "CommandLine": doc["process"]["command_line"],
                       "User": doc["user"]["name"]}}


def make_doc(ref, image, command, user, provenance, classification, source_line=0):
    return {"event": {"code": "1", "category": "process"},
            "process": {"executable": image, "command_line": command},
            "user": {"name": user},
            "lab": {"ref": ref, "source_line": source_line,
                    "provenance": provenance, "classification": classification}}


def project_capture(records, rule):
    docs = []
    variants = [rule, candidate_rule(rule)]
    for line, event in records:
        if event.get("Channel") != SOURCE_LOG or event.get("EventID") != 1:
            continue
        command = event.get("CommandLine", "")
        # Keep the original switch's spelling/case, but omit every payload byte.
        switch = re.search(r"-(?:EncodedCommand|enc)(?= )", command, re.IGNORECASE)
        projected = ("powershell.exe " + switch.group() + " [payload omitted]"
                     if switch else "[captured command omitted]")
        doc = make_doc(f"L{line:05d}", event.get("Image", ""), projected,
                       event.get("User", ""), "captured lab projection",
                       "not independently labelled benign/malicious", line)
        original = {"logsource": as_sigma(doc)["logsource"], "fields": {
            "Image": event.get("Image", ""), "CommandLine": command,
            "User": event.get("User", "")}}
        if any(matches(variant, original) != matches(variant, as_sigma(doc))
               for variant in variants):
            raise ValueError(f"projection changed rule semantics at line {line}")
        docs.append(doc)
    if len(docs) != 16:
        raise ValueError("expected the pinned capture's 16 Sysmon process starts")
    return docs


def controls():
    image = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    normal_user = r"LAB\operator"
    values = [
        ("C01", image, "powershell.exe -EncodedCommand [payload omitted]", r"LAB\svc-inventory", "fictional approved inventory; filter negative"),
        ("C02", image, "powershell.exe -NoProfile", normal_user, "no encoded switch; syntax negative"),
        ("C03", r"C:\Windows\System32\cmd.exe", "cmd.exe -enc [payload omitted]", normal_user, "different executable; syntax negative"),
        ("C04", image, "powershell.exe -EncodedCommand [payload omitted]", normal_user, "long switch; syntax positive, intent unclassified"),
        ("C05", image.upper(), "powershell.exe -EncodedCommand [payload omitted]", normal_user, "uppercase executable; syntax positive, intent unclassified"),
        ("C06", image, "POWERSHELL.EXE -ENC [payload omitted]", normal_user, "uppercase abbreviated switch; candidate syntax positive"),
        ("C07", image, "powershell.exe -EncodedCommand [payload omitted]", r"lab\SVC-INVENTORY", "case-varied fictional approved inventory; filter negative"),
        ("C08", image, "powershell.exe -EncodedCommand [payload omitted]", r"LAB\change-admin", "fictional authorised maintenance outside inventory filter; known benign context"),
    ]
    return [make_doc(ref, image, command, user, "synthetic control", label)
            for ref, image, command, user, label in values]


def expected_hits(docs, rule):
    variants = {"baseline": rule, "candidate": candidate_rule(rule)}
    return {name: sorted(doc["lab"]["ref"] for doc in docs if matches(variant, as_sigma(doc)))
            for name, variant in variants.items()}


def mapping(normalised):
    field = {"type": "keyword"}
    if normalised:
        field["normalizer"] = "lab_lowercase"
    value = {"mappings": {"dynamic": "strict", "properties": {
        "event": {"properties": {"code": {"type": "keyword"}, "category": {"type": "keyword"}}},
        "process": {"properties": {"executable": dict(field), "command_line": dict(field)}},
        "user": {"properties": {"name": dict(field)}},
        "lab": {"properties": {"ref": {"type": "keyword"}, "source_line": {"type": "integer"},
                               "provenance": {"type": "keyword"}, "classification": {"type": "keyword"}}},
    }}}
    if normalised:
        value["settings"] = {"analysis": {"normalizer": {"lab_lowercase": {
            "type": "custom", "filter": ["lowercase"]}}}}
    return value


def complete_hits(response):
    if response.get("timed_out") or response.get("_shards", {}).get("failed", 0):
        raise ValueError("incomplete or failed Elasticsearch search")
    hits = response.get("hits", {})
    total = hits.get("total", {})
    rows = hits.get("hits", [])
    if total.get("relation") != "eq" or total.get("value") != len(rows):
        raise ValueError("search total is approximate or rows are truncated")
    return rows


def validate_index(response, docs, index):
    hits = complete_hits(response)
    expected = {doc["lab"]["ref"]: doc for doc in docs}
    observed = {}
    for hit in hits:
        if hit.get("_index") != index or hit.get("_id") in observed:
            raise ValueError("wrong source index or duplicate document")
        observed[hit["_id"]] = hit.get("_source")
    if observed != expected:
        raise ValueError("indexed rows differ from the complete safe projection")


def validate_query_hits(response, docs, index):
    expected = {doc["lab"]["ref"]: doc for doc in docs}
    refs = []
    for hit in complete_hits(response):
        ref = hit.get("_id")
        if (hit.get("_index") != index or ref in refs or ref not in expected
                or hit.get("_source") != expected[ref]):
            raise ValueError("query returned a duplicate, altered or unrelated source row")
        refs.append(ref)
    return sorted(refs)


def saved_projection():
    """Link captured safe fields to the earlier independently reviewed CSV."""
    docs = []
    with (ROOT / "build" / "captured_process_review.csv").open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            line = int(row["source_line"])
            switch = row["encoded_switch"]
            command = ("powershell.exe " + switch + " [payload omitted]"
                       if switch != "none" else "[captured command omitted]")
            docs.append(make_doc(f"L{line:05d}", row["image"], command, row["user"],
                                 "captured lab projection",
                                 "not independently labelled benign/malicious", line))
    return docs + controls()


def validate_saved(result, docs, queries, rule):
    if result["rule_sha256"] != hashlib.sha256(RULE_PATH.read_bytes()).hexdigest():
        raise ValueError("saved result refers to another Sigma rule")
    if result["queries"] != queries or queries != compile_queries(rule):
        raise ValueError("compiled query drift")
    if result["expected_hits"] != expected_hits(docs, rule):
        raise ValueError("saved expectations differ from current projected rule semantics")
    if (len(docs) != 24 or len({doc["lab"]["ref"] for doc in docs}) != 24 or
            any(set(doc) != SCHEMA_KEYS for doc in docs)):
        raise ValueError("unexpected projection shape/count")
    if docs != saved_projection():
        raise ValueError("safe projection differs from reviewed source fields or controls")
    if result["captured_rows"] != 16 or result["synthetic_controls"] != 8:
        raise ValueError("misstated provenance counts")
    if result["archive_sha256"] != ARCHIVE_SHA256 or result["json_sha256"] != JSON_SHA256:
        raise ValueError("pinned source digest drift")
    for name in queries:
        if result["normalised_hits"][name] != result["expected_hits"][name]:
            raise ValueError("normalised backend result disagrees with Sigma expectations")
        raw = result["raw_hits"][name]
        if len(set(raw)) != len(raw) or not set(raw) <= {doc["lab"]["ref"] for doc in docs}:
            raise ValueError("raw backend result contains duplicate or unknown rows")
    if not result["index_source_verified"] or not result["passed"]:
        raise ValueError("backend evidence is not a successful complete run")
    captured = [doc for doc in docs if doc["lab"]["provenance"] == "captured lab projection"]
    if len(captured) != 16 or expected_hits(captured, rule) != {"baseline": [], "candidate": ["L01478"]}:
        raise ValueError("captured coverage claim is unsupported")


def report(result, docs):
    lines = ["# Sigma-to-Elasticsearch captured-process review", "",
             f"Executed {result['executed_at_utc']} using Elasticsearch {result['elasticsearch_version']}, pySigma {result['pysigma_version']} and its Elasticsearch backend {result['backend_version']}. This is an authenticated local search-API exercise, not an enabled detection rule, live EDR collection or production monitoring.", "",
             "The pinned OTRF host capture contributes 16 Sysmon process starts. Eight clearly labelled synthetic controls test switch spelling, executable case, account case and approved maintenance. Commands are reconstructed switch shapes with payloads omitted. Before indexing, the script compares both rules' outcomes against the original source commands in memory. That preserves these two rules' outcomes for these rows; it does not preserve full command semantics.", "",
             "The unchanged baseline rule and the existing unpromoted `-enc ` candidate are converted with SigmaHQ's `ecs_windows` pipeline and `LuceneBackend`. Both queries are executed against two separately created indices containing the same 24 documents: plain keyword fields and keyword fields with a lowercase normalizer. The complete `_source` set from each index is compared with the safe projection before query results are accepted.", "",
             "| Variant | Plain keyword hits | Normalised keyword hits | Expected case-insensitive Sigma hits |",
             "| --- | --- | --- | --- |"]
    for name in ("baseline", "candidate"):
        lines.append(f"| {name} | {', '.join(result['raw_hits'][name]) or 'none'} | {', '.join(result['normalised_hits'][name]) or 'none'} | {', '.join(result['expected_hits'][name]) or 'none'} |")
    lines += ["", "## What the backend check establishes", "",
              "On captured rows, the baseline returns zero hits and the candidate returns L01478, the abbreviated-switch process already linked to Security 4688 in the earlier captured review. The other captured process starts are not labelled benign; this is not a measured precision or recall result.", "",
              "The raw keyword mapping misses C05's uppercase executable and C06's uppercase abbreviated switch, while C07's case-varied inventory account slips past the name filter. Normalisation recovers the two syntax matches and excludes C07. Parsing Sigma and passing a case-insensitive toy matcher therefore do not establish backend equivalence. A normalizer applies both to stored keyword terms and relevant query terms, so the configured local fields need explicit review. This lab mapping is not a claim about the mappings of Winlogbeat, Elastic Defend or an employer's indices.", "",
              "| Synthetic control | Label | Baseline match after normalisation | Candidate match after normalisation |",
              "| --- | --- | --- | --- |"]
    for doc in docs:
        if doc["lab"]["provenance"] != "synthetic control":
            continue
        ref = doc["lab"]["ref"]
        lines.append(f"| {ref} | {doc['lab']['classification']} | {'yes' if ref in result['normalised_hits']['baseline'] else 'no'} | {'yes' if ref in result['normalised_hits']['candidate'] else 'no'} |")
    lines += ["", "C08 is deliberately a known-benign, fictional maintenance activity by an account outside the inventory-name filter. Both rules still match it. A syntactic hit does not prove malicious activity, and a name-based exception is not an approval system. This remaining false-positive example is a reason to keep the candidate unpromoted and review maintained approvals, script context and change records before operational use.", "",
              "## Reproduce", "",
              "Install the pinned requirements, then run from this folder:", "",
              "```powershell", "python elastic_backend_review.py --archive C:\\path\\to\\pinned-host.zip --credentials-file C:\\private\\elastic-credentials.json", "python -m unittest discover -s tests -v", "```", "",
              "The pinned host ZIP is the same source used by `captured_rule_review.py`. The credentials JSON stays outside this repository. The script accepts only a credential-free HTTP authority at 127.0.0.1 and uses the shared redirect/proxy restrictions from the local Elastic lab. It creates two new indices and refuses to overwrite existing names. A fresh `--index-prefix` allows a repeat without altering the earlier session-detection index or rule. No processes, credential-access tools, encoded commands, response actions or third-party connectors are executed.", "",
              "The [machine result](validation.json), [exact converted queries](queries.json) and [safe indexed projection](documents.json) make the claim reviewable. The search result must be complete, not truncated or shard-failed. The commands and user names in these files are captured public-lab context or explicitly fictional controls, not Rafael's local endpoint data. The saved result records execution time; no recent timestamp rebasing is needed for these search-only queries.", "",
              "**Interview explanation:** A parser check tells me a rule is structurally valid. I must also check field mapping and actual backend matching. This review recovered one abbreviated-switch capture, found case-sensitive field differences, and retained a known-benign maintenance hit instead of claiming the candidate was production-ready.", "",
              "Execution was performed by the assistant in Rafael's authorised local lab. Rafael's independent replay and explanation remain pending; the resume was not changed.", "",
              "Sources: [SigmaHQ Elasticsearch backend](https://github.com/SigmaHQ/pySigma-backend-elasticsearch), [Elastic keyword normalizers](https://www.elastic.co/docs/reference/elasticsearch/mapping-reference/normalizer), [earlier captured review](../captured_rule_review.md).", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--credentials-file", type=Path, required=True)
    parser.add_argument("--endpoint", default="http://127.0.0.1:9200")
    parser.add_argument("--index-prefix", default="soc-sigma-process-review-v1")
    args = parser.parse_args()
    endpoint = local_endpoint(args.endpoint)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,90}", args.index_prefix):
        parser.error("use a simple lowercase index prefix")
    rule = load_rules()["01_encoded_powershell"]
    docs = project_capture(source_records(args.archive), rule) + controls()
    queries = compile_queries(rule)
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    version = request(endpoint, auth, "GET", "/")["version"]["number"]
    result = {"executed_at_utc": datetime.now(timezone.utc).isoformat(),
              "elasticsearch_version": version, "pysigma_version": importlib.metadata.version("pysigma"),
              "backend_version": importlib.metadata.version("pysigma-backend-elasticsearch"),
              "source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256,
              "json_sha256": JSON_SHA256, "rule_sha256": hashlib.sha256(RULE_PATH.read_bytes()).hexdigest(),
              "queries": queries, "captured_rows": 16, "synthetic_controls": 8,
              "indices": {"raw": args.index_prefix + "-raw", "normalised": args.index_prefix + "-normalised"},
              "expected_hits": expected_hits(docs, rule), "index_source_verified": False}
    for normalised in (False, True):
        index = args.index_prefix + ("-normalised" if normalised else "-raw")
        request(endpoint, auth, "PUT", f"/{index}", mapping(normalised))
        payload = []
        for doc in docs:
            payload.extend([json.dumps({"create": {"_index": index, "_id": doc["lab"]["ref"]}}), json.dumps(doc)])
        bulk = request(endpoint, auth, "POST", "/_bulk?refresh=wait_for",
                       ("\n".join(payload) + "\n").encode(), "application/x-ndjson")
        if bulk.get("errors"):
            raise ValueError("bulk index rejected one or more documents")
        all_rows = request(endpoint, auth, "POST", f"/{index}/_search", {
            "query": {"match_all": {}}, "size": 1000, "track_total_hits": True})
        validate_index(all_rows, docs, index)
        outcomes = {}
        for name, query in queries.items():
            response = request(endpoint, auth, "POST", f"/{index}/_search", {
                "query": {"query_string": {"query": query}}, "size": 1000, "track_total_hits": True})
            outcomes[name] = validate_query_hits(response, docs, index)
        result["normalised_hits" if normalised else "raw_hits"] = outcomes
    result["index_source_verified"] = True
    result["passed"] = result["normalised_hits"] == result["expected_hits"]
    validate_saved(result, docs, queries, rule)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, value in (("validation.json", result), ("documents.json", docs), ("queries.json", queries)):
        (OUT / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    (OUT / "case.md").write_text(report(result, docs), encoding="utf-8")
    print(json.dumps({"passed": result["passed"], "raw_hits": result["raw_hits"],
                      "normalised_hits": result["normalised_hits"], "source_rows_verified": len(docs)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
