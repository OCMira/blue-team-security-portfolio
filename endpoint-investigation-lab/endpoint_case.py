"""Investigate a small, synthetic Defender-style endpoint telemetry set."""

import argparse
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path, PureWindowsPath


def read_events(path: Path) -> list[dict]:
    events = []
    ids = set()
    processes = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event = json.loads(line)
        required = {"id", "scenario", "time", "host", "type", "process_guid", "user"}
        missing = required - event.keys()
        if missing:
            raise ValueError(f"line {line_number}: missing {sorted(missing)}")
        if event["id"] in ids:
            raise ValueError(f"duplicate event ID: {event['id']}")
        ids.add(event["id"])
        observed = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
        if observed.tzinfo is None or observed.utcoffset() is None:
            raise ValueError(f"line {line_number}: timezone required")
        if event["type"] == "process":
            key = (event["scenario"], event["process_guid"])
            if key in processes:
                raise ValueError(f"duplicate process GUID: {key}")
            processes[key] = event
        events.append(event)
    for event in events:
        key = (event["scenario"], event["process_guid"])
        if key not in processes:
            raise ValueError(f"orphan process reference: {event['id']}")
        if event["type"] == "process" and event.get("parent_guid"):
            parent = (event["scenario"], event["parent_guid"])
            if parent not in processes:
                raise ValueError(f"missing parent process: {event['id']}")
    return sorted(events, key=lambda event: datetime.fromisoformat(event["time"].replace("Z", "+00:00")))


def analyze(events: list[dict]) -> dict:
    by_scenario = defaultdict(list)
    for event in events:
        by_scenario[event["scenario"]].append(event)
    findings = []
    summaries = []
    for scenario, rows in sorted(by_scenario.items()):
        processes = {row["process_guid"]: row for row in rows if row["type"] == "process"}
        summary = {
            "scenario": scenario,
            "host": rows[0]["host"],
            "events": [row["id"] for row in rows],
            "process_tree": [
                {"event_id": row["id"], "process_guid": row["process_guid"], "parent_guid": row.get("parent_guid", ""), "process_name": row["process_name"]}
                for row in rows if row["type"] == "process"
            ],
            "persistence": [row["id"] for row in rows if row["type"] in {"registry", "scheduled_task", "service"}],
            "network": [{"event_id": row["id"], "destination": row["destination"]} for row in rows if row["type"] == "network"],
            "timeline": [
                {
                    "time": row["time"],
                    "event_id": row["id"],
                    "type": row["type"],
                    "detail": row.get("command_line") or row.get("destination") or row.get("registry_key") or row.get("task_command") or row.get("image_path", ""),
                }
                for row in rows
            ],
        }
        summaries.append(summary)
        for process in processes.values():
            guid = process["process_guid"]
            related = [row for row in rows if row["process_guid"] == guid]
            # This is an assumed fixture control, scoped to one process and its activity.
            # In a real case, a change ID must be independently checked before closure.
            change = process.get("approved_change")
            if change and all(row.get("approved_change") == change for row in related):
                continue
            network = [row for row in related if row["type"] == "network"]
            persistence = [row for row in related if row["type"] in {"registry", "scheduled_task", "service"}]
            parent = processes.get(process.get("parent_guid", ""), {})
            name = process["process_name"].lower()
            command = process.get("command_line", "").lower()
            rule = None
            if parent.get("process_name", "").lower() in {"winword.exe", "excel.exe"} and name in {"wscript.exe", "cscript.exe"} and network:
                rule = "office_script_network"
            elif name == "powershell.exe" and ("-enc " in command or "-encodedcommand " in command) and network and persistence:
                rule = "encoded_powershell_persistence"
            elif name == "sc.exe" and " create " in command and any(row["type"] == "service" and row.get("image_path", "").lower().startswith("c:\\users\\public\\") for row in related):
                rule = "user_writable_service"
            if rule:
                evidence = [process["id"]] + [row["id"] for row in network + persistence]
                if parent:
                    evidence.insert(0, parent["id"])
                if rule == "user_writable_service":
                    image_names = {PureWindowsPath(row["image_path"]).name.lower() for row in related if row["type"] == "service"}
                    for service_process in processes.values():
                        service_parent = processes.get(service_process.get("parent_guid", ""), {})
                        if service_process["process_name"].lower() in image_names and service_parent.get("process_name", "").lower() == "services.exe":
                            evidence.extend([service_parent["id"], service_process["id"]])
                            evidence.extend(row["id"] for row in rows if row["type"] == "network" and row["process_guid"] == service_process["process_guid"])
                findings.append({"rule": rule, "scenario": scenario, "host": process["host"], "process_guid": guid, "evidence": evidence, "priority": "high review"})
    return {"source": "Synthetic Defender-style endpoint telemetry; not Microsoft Defender telemetry", "event_count": len(events), "scenarios": summaries, "findings": findings}


def render_report(result: dict) -> str:
    lines = ["# Endpoint investigation report", "", result["source"], "", f"Events reviewed: {result['event_count']}; review leads: {len(result['findings'])}.", ""]
    for summary in result["scenarios"]:
        lines.extend([f"## {summary['scenario']} — {summary['host']}", "", "Process tree (parent GUID → process GUID):", ""])
        for process in summary["process_tree"]:
            lines.append(f"- `{process['parent_guid'] or '[root]'} → {process['process_guid']}` {process['process_name']} ({process['event_id']})")
        lines.extend(["", f"Persistence evidence: {', '.join(summary['persistence']) or 'none'}.", f"Network: {', '.join(item['event_id'] + ' ' + item['destination'] for item in summary['network']) or 'none'}.", ""])
        lines.extend(["Event timeline:", "", "| UTC time | ID | Type | Detail |", "| --- | --- | --- | --- |"])
        for event in summary["timeline"]:
            detail = event["detail"].replace("|", "\\|")
            lines.append(f"| {event['time']} | {event['event_id']} | {event['type']} | {detail} |")
        lines.append("")
        matches = [finding for finding in result["findings"] if finding["scenario"] == summary["scenario"]]
        if matches:
            for finding in matches:
                lines.append(f"**Lead:** {finding['rule']} ({finding['priority']}). Evidence: {', '.join(finding['evidence'])}.")
        else:
            lines.append("**Lead:** none from these three rules.")
        lines.append("")
    lines.extend(["## Escalation", "", "Validate the account owner, parent process, command content, destination, file signature, and change ticket. Preserve original event exports. Escalate if execution and persistence are unauthorized; do not contain a host solely from this synthetic rule output.", ""])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("build/demo"))
    args = parser.parse_args()
    result = analyze(read_events(args.input))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "findings.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (args.output / "report.md").write_text(render_report(result), encoding="utf-8")
    print(f"Reviewed {result['event_count']} events; {len(result['findings'])} high-review leads")


if __name__ == "__main__":
    main()
