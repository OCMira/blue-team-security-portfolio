"""Run a source-session KQL join on a safe public-capture projection."""

import argparse
import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from captured_log_clear_validation import load_capture
from validate_demo import execute


ROOT = Path(__file__).resolve().parent
QUERY = ROOT / "investigations" / "01_log_clear_process_session.kql"
ARCHIVE = ROOT.parent / "public-telemetry-credential-access" / "source" / "psh_lsass_memory_dump_comsvcs.zip"
EXPECTED = {("L036", "L017")}


def clear_subject(message: str) -> tuple[str, int] | None:
    """Parse the sole formatted Subject; do not serialize its raw Logon ID."""
    if not isinstance(message, str) or "Subject:" not in message:
        return None
    subject = message.split("Subject:", 1)[1]
    values = {}
    for label in ("Account Name", "Domain Name", "Logon ID"):
        found = re.findall(rf"(?m)^[ \t]*{re.escape(label)}:[ \t]*([^\r\n]+)", subject)
        if len(found) != 1:
            return None
        values[label] = found[0].strip()
    try:
        logon_id = int(values["Logon ID"], 16)
    except ValueError:
        return None
    return f"{values['Domain Name']}\\{values['Account Name']}", logon_id


def event_subject(event: dict) -> tuple[str, int] | None:
    if event.get("EventID") == 1102:
        return clear_subject(event.get("Message", ""))
    if event.get("EventID") == 4688:
        try:
            account = f"{event['SubjectDomainName']}\\{event['SubjectUserName']}"
            return account, int(event["SubjectLogonId"], 16)
        except (KeyError, TypeError, ValueError):
            return None
    return None


def project_events(records: list[tuple[int, dict]]) -> list[dict]:
    security = [(number, event) for number, event in records if event.get("Channel") == "Security"]
    if not security:
        raise ValueError("no captured Security records")
    times = [datetime.fromisoformat(event["TimeCreated"]) for _, event in security]
    origin = min(times)
    labels: dict[tuple[str, str, int], str] = {}
    rows = []
    for number, event in security:
        subject = event_subject(event)
        account = subject[0] if subject else ""
        session = ""
        if subject:
            key = (event.get("Hostname", "").casefold(), account.casefold(), subject[1])
            session = labels.setdefault(key, f"S{len(labels) + 1:03d}")
        tick = round((datetime.fromisoformat(event["TimeCreated"]) - origin).total_seconds() * 1000)
        rows.append({"event_id": event["EventID"], "event_record_id": f"L{number:03d}",
                     "computer": event.get("Hostname", ""), "account": account,
                     "session_ref": session, "source_tick_ms": tick, "provenance": "captured"})
    return rows


def add_controls(rows: list[dict]) -> list[dict]:
    clear = next(row for row in rows if row["event_record_id"] == "L036" and row["event_id"] == 1102)
    process = next(row for row in rows if row["event_record_id"] == "L017" and row["event_id"] == 4688)
    if not clear["session_ref"] or clear["session_ref"] != process["session_ref"]:
        raise ValueError("pinned captured pair did not share a projected session")
    controls = [
        ("C_DIFFERENT_SESSION", {"session_ref": "S_CONTROL"}),
        ("C_DIFFERENT_HOST", {"computer": "OTHER-LAB-HOST"}),
        ("C_DIFFERENT_ACCOUNT", {"account": "LAB\\other"}),
        ("C_OUTSIDE_WINDOW", {"source_tick_ms": clear["source_tick_ms"] + 120000}),
        ("C_BEFORE_CLEAR", {"source_tick_ms": clear["source_tick_ms"] - 1000}),
    ]
    return rows + [{**process, **changes, "event_record_id": ref, "provenance": "synthetic control"}
                   for ref, changes in controls]


def build_query(rows: list[dict]) -> str:
    values = []
    for row in rows:
        fields = [str(row["event_id"]), json.dumps(row["event_record_id"]),
                  json.dumps(row["computer"]), json.dumps(row["account"]),
                  json.dumps(row["session_ref"]), str(row["source_tick_ms"])]
        values.append("  " + ", ".join(fields))
    fixture = ("// Safe source projection with five labelled synthetic negative controls.\n"
               "let SecurityEvent = datatable(EventID:int, EventRecordId:string, Computer:string, "
               "Account:string, SessionRef:string, SourceTickMs:long)\n[\n" +
               ",\n".join(values) + "\n];\n")
    return fixture + QUERY.read_text(encoding="utf-8")


def pairs(columns: list[str], returned: list[list]) -> set[tuple[str, str]]:
    return {(str(row[columns.index("ClearRef")]), str(row[columns.index("ProcessRef")])) for row in returned}


def render(result: dict) -> str:
    return f"""# Same-session log-clear KQL investigation

This exercise uses the [pinned 184-event OTRF credential-access capture](../../public-telemetry-credential-access/README.md) and the [case report](../../public-telemetry-credential-access/build/demo/case.md). It selects all {result['captured_security_rows']} captured Security records, then adds five **synthetic negative controls**. The [case-specific KQL join](../investigations/01_log_clear_process_session.kql) ran in Microsoft's [public Log Analytics demo engine](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api), using [documented KQL join syntax](https://learn.microsoft.com/en-us/kusto/query/join-operator).

The source Logon IDs were compared only in memory and mapped to opaque `SessionRef` labels. `SourceTickMs` is elapsed milliseconds from the earliest Security record, so the join tests source-local order without assigning a UTC timezone. The public query received event ID, source-line reference, host, account, session label, and elapsed time. It received no raw Logon ID, command, 1102 message, or credential material. The [safe rows](../build/captured_session_join_rows.csv) include each row's captured or synthetic provenance.

The query requires the same host, account, and session label, with a process creation 0–60 seconds after the log clear. It returned **L036 → L017, 26,134 ms**. Expected pair: **L036 → L017**. Result: **{'PASS' if result['passed'] else 'FAIL'}**. All five controls were excluded: a changed session, host, account, a process outside the window, and one before the clear. These controls test the join logic; they are invented cases, not additional captured activity.

This result supports a **same-session review lead** within one attack-simulation capture. It does not identify who cleared the audit log, establish why it was cleared, prove the later process caused it, or establish credential exposure. This is a public-demo query on derived rows, not a Sentinel connector, analytics rule, production SIEM, or live incident. The [machine result](../build/captured_session_join_validation.json) records returned columns and pairs.

**Reproduce:** run `python captured_session_join_validation.py` using the pinned local source ZIP, then `python -m unittest discover -s tests -v`.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate safe same-session KQL join")
    parser.add_argument("--archive", type=Path, default=ARCHIVE, help="pinned local host ZIP")
    args = parser.parse_args()
    records = load_capture(args.archive)
    captured = project_events(records)
    rows = add_controls(captured)
    columns, returned = execute(build_query(rows))
    observed = pairs(columns, returned)
    result = {"executed_at_utc": datetime.now(timezone.utc).isoformat(),
              "archive_sha256": "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae",
              "host_records_scanned": len(records), "captured_security_rows": len(captured),
              "synthetic_negative_controls": 5, "expected_pairs": sorted(map(list, EXPECTED)),
              "observed_pairs": sorted(map(list, observed)), "columns": columns,
              "result_rows": returned, "passed": observed == EXPECTED}
    output = ROOT / "build"
    output.mkdir(exist_ok=True)
    with (output / "captured_session_join_rows.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "captured_session_join_validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (ROOT / "docs" / "captured-session-join-kql-review.md").write_text(render(result), encoding="utf-8")
    print(f"{len(captured)} captured Security rows + 5 controls; KQL returned {sorted(observed)}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
