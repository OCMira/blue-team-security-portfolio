"""Run the existing encoded-PowerShell KQL on safe fields from a pinned host capture."""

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
SOURCE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip"
ARCHIVE_SHA256 = "89bf86818a94eb093c8cc22482ea768b2595a807e86f8d557a44ce4c71bbe8c1"
JSON_SHA256 = "3133461c34c154c854fde13b440c83b0b457955d13c58c828a137bc2499f733f"
EXPECTED = {"H00076"}
SWITCH = re.compile(r"(?:^|\s)-(enc|encodedcommand)([ \t]+)", re.IGNORECASE)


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


def project_events(records: list[tuple[int, dict]]) -> list[dict]:
    """Drop raw command payloads before saving rows or sending a demo query."""
    rows = []
    for number, event in records:
        if event.get("Channel") != "Security" or event.get("EventID") != 4688:
            continue
        match = SWITCH.search(event.get("CommandLine") or "")
        shape = f"-{match.group(1).lower()}{match.group(2)}[redacted]" if match else "[redacted]"
        rows.append({"source_line": number, "source_timestamp": event.get("@timestamp", ""),
                     "event_record_id": f"H{number:05d}", "computer": event.get("Hostname", ""),
                     "new_process_name": event.get("NewProcessName", ""), "switch_shape": shape})
    return rows


def build_query(rows: list[dict]) -> str:
    if not rows:
        raise ValueError("no captured Security 4688 records")
    values = []
    for row in rows:
        fields = ["4688", json.dumps(row["event_record_id"]), json.dumps(row["computer"]),
                  json.dumps("[redacted]"), json.dumps(row["new_process_name"]),
                  json.dumps(row["switch_shape"])]
        values.append("  " + ", ".join(fields))
    fixture = ("// Safe switch-shape projection of pinned public Security 4688 rows.\n"
               "// TimeGenerated is synthetic so the unchanged query's 24-hour filter can run today.\n"
               "let SecurityEvent = datatable(EventID:int, EventRecordId:string, Computer:string, Account:string, NewProcessName:string, CommandLine:string)\n"
               "[\n" + ",\n".join(values) + "\n]\n| extend TimeGenerated = now() - 1m;\n")
    return fixture + (ROOT / "queries" / "06_encoded_powershell.kql").read_text(encoding="utf-8")


def render(result: dict) -> str:
    return f"""# Captured Windows process evidence in the public KQL engine

The [pinned OTRF host archive]({SOURCE_URL}) is distributed under the [OTRF MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). Its ZIP and inner JSON hashes are checked before parsing. This run selected {result['captured_security_4688_rows']} Security 4688 records from {result['host_records_scanned']} host events, then sent only process image, host, a source-line reference, and a **redacted switch shape** to Microsoft's [public Log Analytics demo API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api). Raw command lines and encoded payloads were neither sent nor published.

The existing [encoded PowerShell query](../queries/06_encoded_powershell.kql) returned source line {', '.join(result['observed_evidence']) or 'none'}; the independently selected expected row was {', '.join(result['expected_evidence'])}. Result: **{'PASS' if result['passed'] else 'FAIL'}**. Host line 76 is Security 4688 for PowerShell PID 6448; the [companion host and packet case](../../network-traffic-investigation/public_capture/build/host_network_case.md) links its Sysmon process record at line 1478 to a network flow. The other 16 process rows were not returned, but they are not independently labelled benign, so this is not a precision estimate.

`TimeGenerated` was set to `now() - 1m` in the inline table solely to exercise the unchanged query's 24-hour filter. The original source timestamps remain in the [safe projected export](../build/captured_windows_rows.csv). This is KQL engine execution on a **derived public-lab projection**; it is not raw event ingestion, a Sentinel connector, analytics-rule deployment, or production detection. The projection proves the query handles the captured `-enc` switch shape, not the full command semantics or a real alert workflow.

**Reproduce:** run `python captured_windows_validation.py` or pass `--archive PATH` for the pinned ZIP, then `python -m unittest discover -s tests -v`. The [machine result](../build/captured_windows_validation.json) records returned columns and evidence IDs without command payloads.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate KQL on safe captured process fields")
    parser.add_argument("--archive", type=Path, help="local pinned host ZIP")
    args = parser.parse_args()
    records = load_capture(args.archive)
    rows = project_events(records)
    columns, returned = execute(build_query(rows))
    observed = evidence(columns, returned)
    result = {"executed_at_utc": datetime.now(timezone.utc).isoformat(),
              "source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256, "json_sha256": JSON_SHA256,
              "host_records_scanned": len(records), "captured_security_4688_rows": len(rows),
              "query": "06_encoded_powershell.kql", "data": "Safe derived switch shapes; synthetic TimeGenerated; public KQL demo engine",
              "expected_evidence": sorted(EXPECTED), "observed_evidence": sorted(observed),
              "columns": columns, "result_rows": returned, "passed": observed == EXPECTED}
    output = ROOT / "build"
    output.mkdir(parents=True, exist_ok=True)
    with (output / "captured_windows_rows.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "captured_windows_validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (ROOT / "docs" / "captured-windows-kql-review.md").write_text(render(result), encoding="utf-8")
    print(f"{len(records)} host records; {len(rows)} Security 4688; KQL returned {sorted(observed)}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
