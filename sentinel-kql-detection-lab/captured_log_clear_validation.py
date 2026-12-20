"""Run unchanged Security 1102 KQL on safe fields from a pinned OTRF capture."""

import argparse
import csv
import hashlib
import io
import json
import re
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from validate_demo import evidence, execute


ROOT = Path(__file__).resolve().parent
SOURCE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip"
ARCHIVE_SHA256 = "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae"
JSON_SHA256 = "264d9048698e79bb7dbca12a770edd9ed947ea8a518965af747ed64e57f176e5"
EXPECTED = {"L036"}


def load_capture(path: Path | None = None) -> list[tuple[int, dict]]:
    if path:
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("host ZIP SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != 1 or not names[0].endswith(".json"):
            raise ValueError("unexpected host archive contents")
        raw = archive.read(names[0])
    if hashlib.sha256(raw).hexdigest() != JSON_SHA256:
        raise ValueError("host JSON SHA-256 mismatch")
    return [(number, json.loads(line)) for number, line in enumerate(raw.splitlines(), 1)]


def clear_account(message: str) -> str:
    """Extract only the actor label; never export the human-formatted 1102 message."""
    if not isinstance(message, str) or "Subject:" not in message:
        return "[unavailable]"
    subject = message.split("Subject:", 1)[1]
    values = {}
    for label in ("Account Name", "Domain Name"):
        found = re.findall(rf"(?m)^[ \t]*{label}:[ \t]*([^\r\n]+)", subject)
        if len(found) != 1:
            return "[unavailable]"
        values[label] = found[0].strip()
    return f"{values['Domain Name']}\\{values['Account Name']}"


def project_events(records: list[tuple[int, dict]]) -> list[dict]:
    rows = []
    for number, event in records:
        if event.get("Channel") != "Security":
            continue
        account = (clear_account(event.get("Message", "")) if event.get("EventID") == 1102 else
                   f"{event.get('SubjectDomainName', '')}\\{event.get('SubjectUserName', '')}".strip("\\"))
        rows.append({"source_line": number, "source_timestamp": event.get("TimeCreated", ""),
                     "event_record_id": f"L{number:03d}", "event_id": event["EventID"],
                     "computer": event.get("Hostname", ""), "account": account})
    return rows


def build_query(rows: list[dict]) -> str:
    if not rows:
        raise ValueError("no captured Security records")
    values = []
    for row in rows:
        fields = [str(row["event_id"]), json.dumps(row["event_record_id"]),
                  json.dumps(row["computer"]), json.dumps(row["account"])]
        values.append("  " + ", ".join(fields))
    fixture = ("// Safe projection of pinned public Security event rows.\n"
               "// TimeGenerated is synthetic so the unchanged query's 24-hour filter can run today.\n"
               "let SecurityEvent = datatable(EventID:int, EventRecordId:string, Computer:string, Account:string)\n"
               "[\n" + ",\n".join(values) + "\n]\n| extend TimeGenerated = now() - 1m;\n")
    return fixture + (ROOT / "queries" / "08_security_log_clear.kql").read_text(encoding="utf-8")


def render(result: dict) -> str:
    return f"""# Captured audit-log clear in the public KQL engine

The [pinned OTRF credential-access host archive]({SOURCE_URL}) is distributed under the [OTRF MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). Its ZIP and inner JSON hashes were verified before selecting {result['captured_security_rows']} Security records from {result['host_records_scanned']} captured lab events. Only event ID, source-line reference, host, and account label were sent to Microsoft's [public Log Analytics demo API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api). The original 1102 message, command lines, logon ID, and LSASS evidence were not sent or published in this projection.

The unchanged [Security log-clear query](../queries/08_security_log_clear.kql) returned {', '.join(result['observed_evidence']) or 'no rows'}; the expected source row was {', '.join(result['expected_evidence'])}. Result: **{'PASS' if result['passed'] else 'FAIL'}**. The other {result['captured_security_rows'] - len(result['observed_evidence'])} Security rows were not returned because they have different event IDs; they are not independently labelled benign. The [credential-access case](../../public-telemetry-credential-access/build/demo/case.md) separately checks whether this log-clear actor shares a session with later process and handle events. This KQL run alone only finds Event 1102; it does not establish motive or compromise.

`TimeGenerated` was set to `now() - 1m` solely to exercise the unchanged query's 24-hour filter. Original source times remain in the [safe projected rows](../build/captured_log_clear_rows.csv). This is query execution on a derived public-lab projection, not raw ingestion, a configured Sentinel connector, or a deployed analytics rule. The [machine result](../build/captured_log_clear_validation.json) records returned IDs and columns.

**Reproduce:** run `python captured_log_clear_validation.py` or pass `--archive PATH` for the pinned ZIP, then `python -m unittest discover -s tests -v`.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Security 1102 KQL on safe captured fields")
    parser.add_argument("--archive", type=Path, help="local pinned host ZIP")
    args = parser.parse_args()
    records = load_capture(args.archive)
    rows = project_events(records)
    columns, returned = execute(build_query(rows))
    observed = evidence(columns, returned)
    result = {"executed_at_utc": datetime.now(timezone.utc).isoformat(),
              "source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256, "json_sha256": JSON_SHA256,
              "host_records_scanned": len(records), "captured_security_rows": len(rows),
              "query": "08_security_log_clear.kql", "data": "Safe derived Security fields; synthetic TimeGenerated; public KQL demo engine",
              "expected_evidence": sorted(EXPECTED), "observed_evidence": sorted(observed),
              "columns": columns, "result_rows": returned, "passed": observed == EXPECTED}
    output = ROOT / "build"
    output.mkdir(parents=True, exist_ok=True)
    with (output / "captured_log_clear_rows.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "captured_log_clear_validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (ROOT / "docs" / "captured-log-clear-kql-review.md").write_text(render(result), encoding="utf-8")
    print(f"{len(records)} host records; {len(rows)} Security rows; KQL returned {sorted(observed)}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
