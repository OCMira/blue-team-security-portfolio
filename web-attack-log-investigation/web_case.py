"""Offline web-log investigation using synthetic request records and change context."""

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(timezone.utc)


def load_jsonl(path: Path) -> list[dict]:
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = [item["id"] for item in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate event ID")
    for item in events:
        for key in ("id", "time_utc", "source_ip", "method", "path", "status"):
            if key not in item:
                raise ValueError(f"{item.get('id', 'unknown')}: missing {key}")
        parse_time(item["time_utc"])
        if not isinstance(item["status"], int) or not 100 <= item["status"] <= 599:
            raise ValueError(f"{item['id']}: invalid HTTP status")
    return sorted(events, key=lambda item: (parse_time(item["time_utc"]), item["id"]))


def approved_scan(event: dict, changes: list[dict]) -> bool:
    time = parse_time(event["time_utc"])
    return any(change["source_ip"] == event["source_ip"] and
               parse_time(change["start_utc"]) <= time <= parse_time(change["end_utc"]) and
               change["purpose"] == "authorized_scan" for change in changes)


def within_window(events: list[dict], minutes: int) -> list[list[dict]]:
    windows = []
    for start in range(len(events)):
        anchor = parse_time(events[start]["time_utc"])
        windows.append([item for item in events[start:] if parse_time(item["time_utc"]) - anchor <= timedelta(minutes=minutes)])
    return windows


def investigate(events: list[dict], changes: list[dict]) -> list[dict]:
    by_ip = defaultdict(list)
    for event in events:
        by_ip[event["source_ip"]].append(event)
    findings = []
    for ip, group in sorted(by_ip.items()):
        for window in within_window(group, 10):
            failures = [item for item in window if item["method"] == "POST" and item["path"] == "/login" and item["status"] in {401, 403}]
            users = {item.get("username") for item in failures if item.get("username")}
            if len(users) >= 4:
                later = [item for item in window if item["method"] == "POST" and item["path"] == "/login" and item["status"] == 200 and parse_time(item["time_utc"]) >= parse_time(failures[-1]["time_utc"])]
                evidence = failures + later[:1]
                findings.append({"rule": "MULTI_ACCOUNT_LOGIN_FAILURES", "priority": "high review" if later else "medium review", "source_ip": ip,
                                 "evidence_ids": [item["id"] for item in evidence], "reason": f"{len(users)} distinct usernames failed login within 10 minutes" + ("; later 200 response needs session validation" if later else ""),
                                 "next_check": "Check trusted identity outcomes, rate controls, session issuance, and account-owner reports"})
                break
        for window in within_window(group, 10):
            probes = [item for item in window if item["method"] == "GET" and item["status"] == 404 and
                      item["path"].startswith(("/admin", "/config", "/backup", "/.git", "/wp-admin"))]
            paths = {item["path"] for item in probes}
            if len(paths) >= 4 and not all(approved_scan(item, changes) for item in probes):
                findings.append({"rule": "SENSITIVE_PATH_PROBING", "priority": "medium review", "source_ip": ip,
                                 "evidence_ids": [item["id"] for item in probes], "reason": f"{len(paths)} distinct sensitive paths returned 404 within 10 minutes",
                                 "next_check": "Verify change window, WAF context, later successful access, and source ownership"})
                break
        uploads = [item for item in group if item["method"] == "POST" and item["path"] == "/upload" and item["status"] in {200, 201} and
                   str(item.get("uploaded_path", "")).lower().endswith((".php", ".aspx", ".jsp"))]
        for upload in uploads:
            invocation = next((item for item in group if item["method"] in {"GET", "POST"} and item["path"] == upload["uploaded_path"] and
                               parse_time(upload["time_utc"]) < parse_time(item["time_utc"]) <= parse_time(upload["time_utc"]) + timedelta(minutes=10)), None)
            if invocation:
                findings.append({"rule": "EXECUTABLE_UPLOAD_THEN_REQUEST", "priority": "high review", "source_ip": ip,
                                 "evidence_ids": [upload["id"], invocation["id"]],
                                 "reason": f"Successful upload recorded path {upload['uploaded_path']} followed by a request for that path",
                                 "next_check": "Confirm app upload handling, file content and execution safely; preserve server and EDR evidence"})
    return sorted(findings, key=lambda item: min(next(parse_time(e["time_utc"]) for e in events if e["id"] == event_id) for event_id in item["evidence_ids"]))


def report(events: list[dict], findings: list[dict], changes: list[dict]) -> str:
    by_id = {item["id"]: item for item in events}
    lines = ["# Web attack log investigation", "", "Synthetic request and change records only. Findings are review leads, not evidence of compromise or script execution.", "",
             f"- Requests reviewed: {len(events)}", f"- Review leads: {len(findings)}", ""]
    for item in findings:
        lines += [f"## {item['rule']} — {item['priority']}", "", f"- Source IP: `{item['source_ip']}`", f"- Reason: {item['reason']}",
                  f"- Next check: {item['next_check']}", "", "| Time (UTC) | Event | Method | Path | Status |", "| --- | --- | --- | --- | ---: |"]
        for event_id in item["evidence_ids"]:
            event = by_id[event_id]
            lines.append(f"| {event['time_utc']} | {event_id} | {event['method']} | {event['path']} | {event['status']} |")
        lines.append("")
    approved = [item["id"] for item in events if approved_scan(item, changes)]
    lines += ["## Controls and limits", "", f"Approved-scan request IDs: {', '.join(approved) or 'none'}.",
              "A separate change record, not a request header, supplies scan approval. Account-level block rules and other network controls are not modeled. HTTP 200 does not prove authentication or code execution; the analyst must verify session and server evidence. Request logs may be incomplete, spoofed through proxies, or missing application context.", ""]
    return "\n".join(lines)


def main() -> None:
    events = load_jsonl(ROOT / "fixtures" / "requests.jsonl")
    changes = json.loads((ROOT / "fixtures" / "changes.json").read_text(encoding="utf-8"))
    findings = investigate(events, changes)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "findings.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(events, findings, changes), encoding="utf-8")
    print(f"Reviewed {len(events)} requests; {len(findings)} leads")


if __name__ == "__main__":
    main()
