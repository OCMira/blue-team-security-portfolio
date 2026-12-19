"""Normalize selected safe fields from captured logs and synthetic email fixtures."""

import argparse
import csv
import hashlib
import io
import json
import re
import urllib.request
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
BASE = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic"
SOURCES = {
    "windows": {"url": BASE + "/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip",
                "zip_sha256": "89bf86818a94eb093c8cc22482ea768b2595a807e86f8d557a44ce4c71bbe8c1",
                "inner_sha256": "3133461c34c154c854fde13b440c83b0b457955d13c58c828a137bc2499f733f"},
    "aws": {"url": BASE + "/aws/collection/ec2_proxy_s3_exfiltration.zip",
            "zip_sha256": "83cc349afa5672ae46fc38a824946b470f2f3fa39f22889b59dce9fda43fe74d",
            "inner_sha256": "9cfc6675f59b666cee6e6f0bcb72b1034ea4bbcdaf19c0f02b3092317128289b"},
    "linux": {"url": BASE + "/linux/discovery/host/sh_arp_cache.zip",
              "zip_sha256": "6527c420ed81314c1580542decb6a996e312673434e9fed2389035b06a3430b1",
              "inner_sha256": "6a938e0a94f2f26c153e4c8a37ef0df960b2cb46147407fda00d0344e8f375fc"},
}
AUDIT = re.compile(r"^type=(\w+) msg=audit\((\d+(?:\.\d+)?):(\d+)\): (.*)$")
COLUMNS = ["source", "record_id", "source_ref", "reported_time_utc", "event_kind", "origin", "time_quality"]
FOCUS_EVENTS = {
    "windows:76": "Security:4688",
    "windows:123": "Security:5156",
    "windows:1478": "Microsoft-Windows-Sysmon/Operational:1",
    "windows:2881": "Microsoft-Windows-Sysmon/Operational:3",
    "windows:9153": "Microsoft-Windows-Sysmon/Operational:11",
    "windows:12210": "Windows PowerShell:800",
}


def read_verified(name: str, path: Path | None = None) -> bytes:
    source = SOURCES[name]
    if path:
        archive = path.read_bytes()
    else:
        with urllib.request.urlopen(source["url"], timeout=30) as response:
            archive = response.read()
    if hashlib.sha256(archive).hexdigest() != source["zip_sha256"]:
        raise ValueError(f"{name} archive SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        names = bundle.namelist()
        if len(names) != 1:
            raise ValueError(f"{name} archive must have one file")
        raw = bundle.read(names[0])
    if hashlib.sha256(raw).hexdigest() != source["inner_sha256"]:
        raise ValueError(f"{name} inner SHA-256 mismatch")
    return raw


def iso_utc(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("missing timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def offset_quality(seconds: float) -> str:
    minutes = round(seconds / 60)
    if abs(seconds - minutes * 60) > 5:
        return "utc_time_irregular"
    hours, leftover = divmod(abs(minutes), 60)
    sign = "+" if minutes >= 0 else "-"
    suffix = f"{hours}h" + (f"{leftover:02d}m" if leftover else "")
    return f"utc_time_offset_{sign}{suffix}"


def windows_rows(raw: bytes) -> list[dict]:
    rows = []
    for line_no, line in enumerate(raw.splitlines(), 1):
        event = json.loads(line)
        reported = iso_utc(event["@timestamp"])
        flag = "exported_timestamp_only"
        if "UtcTime" in event:
            try:
                inner = datetime.strptime(event["UtcTime"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
                outer = datetime.fromisoformat(reported.replace("Z", "+00:00"))
                flag = offset_quality((inner - outer).total_seconds())
            except ValueError:
                flag = "utc_time_unparseable"
        rows.append({"source": "windows", "record_id": f"windows:{line_no}", "source_ref": f"JSON line {line_no}",
                     "reported_time_utc": reported, "event_kind": f"{event['Channel']}:{event['EventID']}",
                     "origin": event.get("Hostname", ""), "time_quality": flag})
    return rows


def aws_rows(raw: bytes) -> tuple[list[dict], dict]:
    rows, seen = [], set()
    credential_responses = 0
    for line_no, line in enumerate(raw.splitlines(), 1):
        event = json.loads(line)
        event_id = event["eventID"]
        if event_id in seen:
            raise ValueError(f"duplicate AWS eventID: {event_id}")
        seen.add(event_id)
        credential_responses += bool((event.get("responseElements") or {}).get("credentials"))
        rows.append({"source": "aws", "record_id": f"aws:{event_id}", "source_ref": f"JSON line {line_no}",
                     "reported_time_utc": iso_utc(event["@timestamp"]), "event_kind": event["eventName"],
                     "origin": event.get("eventSource", ""), "time_quality": "exported_timestamp_only"})
    return rows, {"credential_response_records_omitted": credential_responses,
                  "source_order_time_inversions": sum(rows[i]["reported_time_utc"] < rows[i - 1]["reported_time_utc"] for i in range(1, len(rows)))}


def linux_rows(raw: bytes) -> tuple[list[dict], dict]:
    groups = defaultdict(list)
    for line_no, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        match = AUDIT.fullmatch(line)
        if not match:
            raise ValueError(f"unparseable audit line {line_no}")
        kind, epoch, serial, payload = match.groups()
        groups[(epoch, serial)].append((line_no, kind, payload))
    rows = []
    for (epoch, serial), parts in sorted(groups.items(), key=lambda item: (float(item[0][0]), int(item[0][1]))):
        kinds = {kind for _, kind, _ in parts}
        syscall = next((payload for _, kind, payload in parts if kind == "SYSCALL"), "")
        comm = re.search(r'\bcomm="([^"]+)"', syscall)
        flag = "audit_epoch_complete" if {"SYSCALL", "EXECVE", "PROCTITLE"} <= kinds else "audit_multipart_incomplete"
        stamp = datetime.fromtimestamp(float(epoch), timezone.utc).isoformat().replace("+00:00", "Z")
        rows.append({"source": "linux", "record_id": f"linux:{epoch}:{serial}",
                     "source_ref": ",".join(str(number) for number, _, _ in parts), "reported_time_utc": stamp,
                     "event_kind": "auditd:execve", "origin": comm.group(1) if comm else "unknown", "time_quality": flag})
    return rows, {"raw_audit_lines": sum(len(group) for group in groups.values()), "audit_groups": len(groups)}


def email_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for path in paths:
        raw = path.read_bytes()
        message = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
        header_time = parsedate_to_datetime(message["Date"])
        if header_time.tzinfo is None:
            raise ValueError(f"email Date lacks timezone: {path.name}")
        digest = hashlib.sha256(raw).hexdigest()
        rows.append({"source": "email_synthetic", "record_id": f"email:{digest}",
                     "source_ref": path.name, "reported_time_utc": header_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                     "event_kind": "email_message", "origin": "synthetic fixture", "time_quality": "untrusted_email_date_header"})
    return rows


def validate(rows: list[dict]) -> dict:
    ids = [row["record_id"] for row in rows]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate normalized record ID")
    for row in rows:
        if list(row) != COLUMNS:
            raise ValueError("normalized schema mismatch")
        iso_utc(row["reported_time_utc"])
    return {"normalized_records": len(rows), "unique_record_ids": len(set(ids)),
            "source_counts": dict(sorted(Counter(row["source"] for row in rows).items())),
            "time_quality_counts": dict(sorted(Counter(row["time_quality"] for row in rows).items())),
            "time_quality_by_source": {source: dict(sorted(Counter(row["time_quality"] for row in rows if row["source"] == source).items()))
                                       for source in sorted({row["source"] for row in rows})},
            "rejected_records": 0}


def focus_case(rows: list[dict]) -> list[dict]:
    """Project the source rows already joined in the packet-to-host case."""
    by_id = {row["record_id"]: row for row in rows}
    selected = []
    for record_id, kind in FOCUS_EVENTS.items():
        row = by_id.get(record_id)
        if row is None or row["event_kind"] != kind or row["source_ref"] != f"JSON line {record_id.split(':')[1]}":
            raise ValueError(f"focus case source reference mismatch: {record_id}")
        selected.append({"record_id": record_id, "source_ref": row["source_ref"],
                         "event_kind": kind, "origin": row["origin"], "time_quality": row["time_quality"]})
    if len({row["origin"] for row in selected}) != 1:
        raise ValueError("focus case host mismatch")
    return selected


def render(summary: dict) -> str:
    counts = summary["source_counts"]
    quality = summary["time_quality_by_source"]["windows"]
    case_rows = {row["record_id"]: row for row in summary["focus_case"]}
    focus_lines = ["| Source row | Event kind | Time quality |", "| --- | --- | --- |"]
    for row in summary["focus_case"]:
        focus_lines.append(f"| {row['source_ref']} | `{row['event_kind']}` | `{row['time_quality']}` |")
    focus_offsets_conflict = (case_rows["windows:1478"]["time_quality"] == "utc_time_offset_+19h" and
                              case_rows["windows:9153"]["time_quality"] == "utc_time_offset_+19h" and
                              case_rows["windows:2881"]["time_quality"] == "utc_time_offset_-14h41m")
    focus_assessment = ("The linked Sysmon 1 and 11 rows carry `+19h` flags, while the linked Sysmon 3 row carries `-14h41m`. "
                        "The [host/packet case](../../network-traffic-investigation/public_capture/build/host_network_case.md) checks their common process GUID and connection fields. "
                        "This seven-column export omits those join fields, so the linkage is sourced to that separate case, not inferred from this CSV. "
                        "A global time correction would distort at least one part of this process sequence."
                        if focus_offsets_conflict else
                        "The selected Sysmon rows do not show conflicting time-quality flags in this run; no within-process clock-conflict claim is established.")
    return f"""# Security event ingestion quality review

This reproducible ingestion run read three [OTRF public lab archives](https://github.com/OTRF/Security-Datasets) under the [repository MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE), plus two clearly labelled synthetic `.eml` fixtures. The [source manifest](manifest.json) pins every archive and fixture hash. The [normalized event export](events.csv) contains only selected safe fields; no PowerShell commands, message bodies, STS tokens, access key IDs, or AWS response objects are copied.

| Source | Normalized records | Time handling |
| --- | ---: | --- |
| Captured Windows event export | {counts['windows']:,} | Retains reported `@timestamp`; flags conflicting Sysmon `UtcTime`. |
| Captured AWS API export | {counts['aws']} | Retains reported `@timestamp`; native `eventTime` is absent. |
| Captured Linux auditd log | {counts['linux']} | Groups multipart lines by audit epoch and serial. |
| Synthetic `.eml` fixtures | {counts['email_synthetic']} | Converts the untrusted Date header to UTC. |

All {summary['normalized_records']:,} records passed the minimal schema and timestamp parser, and normalized IDs are unique. This says nothing about upstream log completeness. The AWS source has {summary['aws_source_order_time_inversions']} time reversals in file order; records must be sorted before building a timeline. Its {summary['aws_credential_response_records_omitted']} STS credential responses were intentionally omitted from the export.

The Windows source has two distinct Sysmon time-offset clusters: {quality.get('utc_time_offset_+19h', 0):,} records are approximately 19 hours ahead in `UtcTime`, and {quality.get('utc_time_offset_-14h41m', 0):,} network/DNS records are approximately 14 hours 41 minutes behind the exported `@timestamp`. {quality.get('exported_timestamp_only', 0):,} other Windows records have only the exported time field. The pipeline does **not** apply a global time correction, because these offsets conflict. The [host/packet correlation case](../../network-traffic-investigation/public_capture/build/host_network_case.md) uses a specific checked anchor for its own limited join.

### Clock quality inside one investigated process

The source references below come from the already investigated packet-to-host case. They are selected by local record ID and checked against event kind, source line, and a common host (`{summary['focus_case'][0]['origin']}`); no command content is exported.

{chr(10).join(focus_lines)}

{focus_assessment}

The Linux source has {summary['linux_raw_audit_lines']} lines forming {summary['linux_audit_groups']} complete execution groups. Joining `SYSCALL`, `EXECVE`, and `PROCTITLE` by audit serial avoids counting each line as a separate process. The email records are synthetic; their Date headers are sender-controlled and are not treated as trusted delivery timestamps.

## Data contract and limitations

The seven exported columns are `source`, `record_id`, `source_ref`, `reported_time_utc`, `event_kind`, `origin`, and `time_quality`. A record ID is an ingestion-local reference, not always a native event ID. `reported_time_utc` preserves the source time after parsing; `time_quality` states its limits. No event is discarded silently. The [validation summary](validation.json) reports zero rejected records for these verified inputs; malformed and duplicate controls in the tests demonstrate the failure path.

The output is suitable for provenance review and parser testing. It is not a SIEM deployment, production telemetry, or proof of incident activity. An operational pipeline would add trusted delivery timestamps, schema versioning, source permissions, retention policy, and replay/backfill checks before enabling detections.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Normalize captured lab logs and synthetic mail headers")
    for name in SOURCES:
        parser.add_argument(f"--{name}-archive", type=Path, help=f"local pinned {name} ZIP")
    args = parser.parse_args()
    windows = windows_rows(read_verified("windows", args.windows_archive))
    aws, aws_extra = aws_rows(read_verified("aws", args.aws_archive))
    linux, linux_extra = linux_rows(read_verified("linux", args.linux_archive))
    email_paths = sorted((REPO / "mailshield-phishing-triage" / "samples").glob("*.eml"))
    mail = email_rows(email_paths)
    rows = windows + aws + linux + mail
    summary = validate(rows)
    summary.update({f"aws_{key}": value for key, value in aws_extra.items()})
    summary.update({f"linux_{key}": value for key, value in linux_extra.items()})
    summary["focus_case"] = focus_case(rows)
    manifest = {"sources": SOURCES, "email_fixtures": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in email_paths}}
    out = ROOT / "build"
    out.mkdir(parents=True, exist_ok=True)
    with (out / "events.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out / "validation.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (out / "case.md").write_text(render(summary), encoding="utf-8")
    print(f"{len(rows)} normalized events; {len(rows) - summary['unique_record_ids']} duplicate IDs; {summary['rejected_records']} rejects")


if __name__ == "__main__":
    main()
