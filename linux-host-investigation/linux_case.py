"""Synthetic Linux auth/syslog, cron, and connection correlation exercise."""

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PREFIX = re.compile(r"^(?P<month>\w{3}) (?P<day>\d{1,2}) (?P<clock>\d\d:\d\d:\d\d) (?P<host>\S+) (?P<body>.+)$")
FAILED = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
ACCEPTED = re.compile(r"Accepted publickey for (?P<user>\S+) from (?P<ip>[\d.]+)")
SUDO = re.compile(r"sudo: (?P<user>\S+) : .*COMMAND=(?P<command>.+)$")


def time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs timezone")
    return parsed.astimezone(timezone.utc)


def parse_auth(path: Path, year: int = 2026) -> list[dict]:
    result = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = PREFIX.match(line)
        if not match:
            raise ValueError(f"auth line {number}: bad syslog prefix")
        when = datetime.strptime(f"{year} {match['month']} {match['day']} {match['clock']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        body = match["body"]
        failed, accepted, sudo = FAILED.search(body), ACCEPTED.search(body), SUDO.search(body)
        base = {"id": f"AUTH-{number:03d}", "time_utc": when.isoformat(), "host": match["host"], "raw": line}
        if failed:
            result.append({**base, "kind": "ssh_failed", "user": failed["user"], "ip": failed["ip"]})
        elif accepted:
            result.append({**base, "kind": "ssh_accepted", "user": accepted["user"], "ip": accepted["ip"]})
        elif sudo:
            result.append({**base, "kind": "sudo", "user": sudo["user"], "command": sudo["command"]})
    return result


def load_other(path: Path) -> list[dict]:
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for item in records:
        time(item["time_utc"])
        if item["kind"] not in {"cron_write", "outbound_connection"}:
            raise ValueError("unexpected structured event kind")
    return records


def change_for(host: str, ip: str, evidence: list[dict], changes: list[dict]) -> str | None:
    for change in changes:
        if change["host"] == host and change["source_ip"] == ip and change["purpose"] == "authorized_security_exercise" and all(
            time(change["start_utc"]) <= time(item["time_utc"]) <= time(change["end_utc"]) for item in evidence
        ):
            return change["change_id"]
    return None


def investigate(events: list[dict], changes: list[dict]) -> dict:
    ids = [item["id"] for item in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate event ID")
    events = sorted(events, key=lambda item: (time(item["time_utc"]), item["id"]))
    leads, controls = [], []
    for accepted in [item for item in events if item["kind"] == "ssh_accepted"]:
        host, user, ip = accepted["host"], accepted["user"], accepted["ip"]
        login_time = time(accepted["time_utc"])
        failures = [item for item in events if item["kind"] == "ssh_failed" and item["host"] == host and item["ip"] == ip and
                    login_time - timedelta(minutes=10) <= time(item["time_utc"]) < login_time]
        if len({item["user"] for item in failures}) < 3:
            continue
        later = [item for item in events if item["host"] == host and item.get("user") == user and
                 login_time < time(item["time_utc"]) <= login_time + timedelta(minutes=15)]
        sudo = next((item for item in later if item["kind"] == "sudo"), None)
        cron = next((item for item in later if item["kind"] == "cron_write" and item.get("result") == "success" and item.get("path", "").startswith("/etc/cron.d/")), None)
        connection = next((item for item in later if item["kind"] == "outbound_connection" and item.get("result") == "established"), None)
        if not all((sudo, cron, connection)):
            continue
        evidence = sorted(failures + [accepted, sudo, cron, connection], key=lambda item: time(item["time_utc"]))
        change = change_for(host, ip, evidence, changes)
        if change:
            controls.append({"host": host, "source_ip": ip, "change_id": change, "evidence_ids": [item["id"] for item in evidence]})
        else:
            leads.append({"host": host, "account": user, "source_ip": ip, "evidence_ids": [item["id"] for item in evidence],
                          "first_utc": evidence[0]["time_utc"], "last_utc": evidence[-1]["time_utc"],
                          "reason": "multi-user SSH failures followed by accepted key, sudo, cron write, and outbound connection",
                          "next_check": "Verify key ownership, command effect, cron content, destination context, and change authorization before containment"})
    return {"scope": "Synthetic Linux host records only; compromise unverified", "events_reviewed": len(events), "leads": leads, "approved_controls": controls}


def report(result: dict, events: list[dict]) -> str:
    source = {item["id"]: item for item in events}
    lines = ["# Linux host compromise review", "", "Synthetic syslog and structured host events. The linked sequence is a review lead, not proof of compromise.", "",
             f"- Events reviewed: {result['events_reviewed']}", f"- Leads: {len(result['leads'])}", f"- Approved controls: {len(result['approved_controls'])}", ""]
    for lead in result["leads"]:
        lines += [f"## {lead['host']} / {lead['account']}", "", f"Source IP: `{lead['source_ip']}`", f"Reason: {lead['reason']}",
                  f"Next check: {lead['next_check']}", "", "| Time (UTC) | Event | Kind | Account |", "| --- | --- | --- | --- |"]
        for event_id in lead["evidence_ids"]:
            item = source[event_id]
            lines.append(f"| {item['time_utc']} | {event_id} | {item['kind']} | {item.get('user', 'unknown')} |")
        lines.append("")
    lines += ["## Approved exercise control", ""]
    for item in result["approved_controls"]:
        lines.append(f"- {item['host']} / {item['source_ip']}: {item['change_id']} covers {', '.join(item['evidence_ids'])}.")
    lines += ["", "## Limits", "", "Syslog timestamps do not carry a year or timezone; the parser assigns 2026 UTC for this fixture. An accepted SSH key does not identify a human, and the logs do not prove that a cron job executed or an outbound connection transferred data. A partial sequence can still need investigation. No host is accessed or changed.", ""]
    return "\n".join(lines)


def main() -> None:
    events = parse_auth(ROOT / "fixtures" / "auth.log") + load_other(ROOT / "fixtures" / "host_events.jsonl")
    changes = json.loads((ROOT / "fixtures" / "changes.json").read_text(encoding="utf-8"))
    result = investigate(events, changes)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "findings.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(result, events), encoding="utf-8")
    print(f"{len(events)} events; {len(result['leads'])} lead(s); {len(result['approved_controls'])} control(s)")


if __name__ == "__main__":
    main()
