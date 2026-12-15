"""Synthetic multi-source ransomware precursor hunt; no destructive commands run."""

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs timezone")
    return parsed.astimezone(timezone.utc)


def load_events(path: Path) -> list[dict]:
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = [item["id"] for item in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate event ID")
    for item in events:
        timestamp(item["time_utc"])
        if item.get("host") is None or item.get("source") is None:
            raise ValueError("host and source required")
    return sorted(events, key=lambda item: (timestamp(item["time_utc"]), item["id"]))


def category(event: dict) -> str | None:
    if event.get("result") != "success":
        return None
    if event["source"] == "process" and event.get("indicator") == "unusual_script_launch":
        return "suspicious_process"
    if event["source"] == "service" and event.get("service") in {"VSS", "BackupAgent"} and event.get("action") == "stop":
        return "backup_service_stopped"
    if event["source"] == "backup" and event.get("action") == "delete_snapshot":
        return "snapshot_deleted"
    if event["source"] == "file" and event.get("rename_count", 0) >= 100 and event.get("window_minutes", 99) <= 10:
        return "mass_rename"
    return None


def has_change(host: str, events: list[dict], changes: list[dict]) -> str | None:
    for change in changes:
        if change["host"] == host and change["purpose"] == "approved_backup_test" and all(
            timestamp(change["start_utc"]) <= timestamp(item["time_utc"]) <= timestamp(change["end_utc"]) for item in events
        ):
            return change["change_id"]
    return None


def hunt(events: list[dict], changes: list[dict]) -> dict:
    hosts = defaultdict(list)
    for item in events:
        hosts[item["host"]].append(item)
    findings, controls = [], []
    for host, group in sorted(hosts.items()):
        for start, first in enumerate(group):
            window = [item for item in group[start:] if timestamp(item["time_utc"]) - timestamp(first["time_utc"]) <= timedelta(minutes=20)]
            matches = {category(item): item for item in window if category(item)}
            needed = {"suspicious_process", "backup_service_stopped", "snapshot_deleted", "mass_rename"}
            if not needed <= set(matches):
                continue
            evidence = sorted((matches[key] for key in needed), key=lambda item: timestamp(item["time_utc"]))
            change = has_change(host, evidence, changes)
            if change:
                controls.append({"host": host, "change_id": change, "evidence_ids": [item["id"] for item in evidence], "reason": "separate approved backup-test window covers all four indicators"})
            else:
                findings.append({"host": host, "priority": "urgent review", "evidence_ids": [item["id"] for item in evidence],
                                 "categories": [category(item) for item in evidence], "first_utc": evidence[0]["time_utc"], "last_utc": evidence[-1]["time_utc"],
                                 "assessment": "four precursor categories in 20 minutes; ransomware intent and impact unverified",
                                 "next_check": "Preserve host and backup evidence; validate process parentage, change context, file impact, and recovery status before containment"})
            break
    return {"scope": "Synthetic precursor events only; no ransomware or destructive commands", "events_reviewed": len(events),
            "findings": findings, "approved_controls": controls}


def report(result: dict) -> str:
    lines = ["# Ransomware precursor hunt", "", "Synthetic process, service, backup, and file events. This is an investigation lead, not proof of ransomware or data loss.", "",
             f"- Events reviewed: {result['events_reviewed']}", f"- Review leads: {len(result['findings'])}", f"- Approved maintenance controls: {len(result['approved_controls'])}", ""]
    for item in result["findings"]:
        lines += [f"## {item['host']} — {item['priority']}", "", f"Window: {item['first_utc']} to {item['last_utc']}", "",
                  f"Evidence IDs: {', '.join(item['evidence_ids'])}", f"Sequence: {' → '.join(item['categories'])}",
                  f"Assessment: {item['assessment']}", f"Next check: {item['next_check']}", ""]
    lines += ["## Approved control", ""]
    for item in result["approved_controls"]:
        lines.append(f"- {item['host']}: {item['change_id']} covers {', '.join(item['evidence_ids'])}; {item['reason']}.")
    lines += ["", "## Limits", "", "The fixture does not model actual command execution, file contents, EDR telemetry, or backup state. Successful log events and change records require independent validation in a real incident. A partial sequence can still warrant human review even when this four-category rule does not alert.", ""]
    return "\n".join(lines)


def main() -> None:
    events = load_events(ROOT / "fixtures" / "events.jsonl")
    changes = json.loads((ROOT / "fixtures" / "changes.json").read_text(encoding="utf-8"))
    result = hunt(events, changes)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "findings.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(result), encoding="utf-8")
    print(f"{result['events_reviewed']} events; {len(result['findings'])} review lead(s); {len(result['approved_controls'])} approved control(s)")


if __name__ == "__main__":
    main()
