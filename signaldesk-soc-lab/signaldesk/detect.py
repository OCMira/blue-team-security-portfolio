"""Five explainable detections with evidence links and benign controls."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from typing import Any

from .model import Alert, parse_time, validate_event


RULES = {
    "SD-001": {"title": "Possible password spraying", "technique": "T1110.003", "severity": "high"},
    "SD-002": {"title": "Repeated failures followed by success", "technique": "T1078", "severity": "high"},
    "SD-003": {"title": "Encoded PowerShell command", "technique": "T1059.001", "severity": "medium"},
    "SD-004": {"title": "Privileged group membership change", "technique": "T1098.007", "severity": "high"},
    "SD-005": {"title": "Windows event log cleared", "technique": "T1685.005", "severity": "high"},
}


def _alert(rule_id: str, event: dict[str, Any], evidence: list[dict[str, Any]],
           summary: str, recommendation: str) -> Alert:
    rule = RULES[rule_id]
    return Alert(
        rule_id=rule_id,
        title=rule["title"],
        severity=rule["severity"],
        technique=rule["technique"],
        anchor_event_id=event["id"],
        event_ids=tuple(e["id"] for e in evidence),
        timestamp=event["timestamp"],
        summary=summary,
        recommendation=recommendation,
        host=event["host"],
        user=event.get("user", ""),
        src_ip=event.get("src_ip", ""),
    )


def detect(events: list[dict[str, Any]], config: dict[str, Any] | None = None) -> list[Alert]:
    """Return alerts in time order. Inputs are normalized JSON event objects."""
    config = config or {}
    trusted_ips = set(config.get("trusted_ips", []))
    approved_actors = set(config.get("approved_privilege_actors", []))
    privileged_groups = {g.casefold() for g in config.get("privileged_groups", ["Domain Admins", "Administrators"])}
    window = timedelta(minutes=int(config.get("correlation_window_minutes", 10)))
    spray_min_users = int(config.get("spray_min_users", 5))
    failure_min_count = int(config.get("failure_min_count", 4))
    if window.total_seconds() <= 0 or spray_min_users < 2 or failure_min_count < 1:
        raise ValueError("invalid detection thresholds")

    seen: set[str] = set()
    ordered = []
    for event in events:
        validate_event(event)
        if event["id"] in seen:
            raise ValueError(f"duplicate event id: {event['id']}")
        seen.add(event["id"])
        ordered.append(event)
    ordered.sort(key=lambda e: (parse_time(e["timestamp"]), e["id"]))

    failures_by_ip: dict[str, deque] = defaultdict(deque)
    failures_by_ip_user: dict[tuple[str, str], deque] = defaultdict(deque)
    spray_last_alert: dict[str, Any] = {}
    alerts: list[Alert] = []

    for event in ordered:
        now = parse_time(event["timestamp"])
        kind = event["event_type"]
        ip = event.get("src_ip", "")
        user = event.get("user", "")

        if kind == "auth_failure" and ip and user:
            if ip not in trusted_ips:
                bucket = failures_by_ip[ip]
                bucket.append(event)
                while bucket and now - parse_time(bucket[0]["timestamp"]) > window:
                    bucket.popleft()
                distinct_users = {e.get("user") for e in bucket}
                last_alert = spray_last_alert.get(ip)
                if len(distinct_users) >= spray_min_users and (last_alert is None or now - last_alert > window):
                    alerts.append(_alert(
                        "SD-001", event, list(bucket),
                        f"{len(distinct_users)} accounts had failed sign-ins from {ip} within {int(window.total_seconds() / 60)} minutes.",
                        "Validate the source and affected accounts; review subsequent successes and apply account or network controls as appropriate.",
                    ))
                    spray_last_alert[ip] = now
            key = (ip, user)
            user_bucket = failures_by_ip_user[key]
            user_bucket.append(event)
            while user_bucket and now - parse_time(user_bucket[0]["timestamp"]) > window:
                user_bucket.popleft()

        elif kind == "auth_success" and ip and user and ip not in trusted_ips:
            key = (ip, user)
            user_bucket = failures_by_ip_user[key]
            while user_bucket and now - parse_time(user_bucket[0]["timestamp"]) > window:
                user_bucket.popleft()
            if len(user_bucket) >= failure_min_count:
                evidence = list(user_bucket) + [event]
                alerts.append(_alert(
                    "SD-002", event, evidence,
                    f"Account {user} signed in from {ip} after {len(user_bucket)} failed attempts.",
                    "Verify the sign-in with the account owner, inspect activity after login, and revoke sessions if unauthorized.",
                ))
                user_bucket.clear()

        elif kind == "process_start":
            process = event.get("process", "").casefold()
            command = event.get("command_line", "").casefold()
            if "powershell" in process and any(marker in command for marker in ("-encodedcommand", "-enc ", "-e ")):
                alerts.append(_alert(
                    "SD-003", event, [event],
                    "A PowerShell process was launched with an encoded command argument.",
                    "Review the decoded command and parent process; establish whether this was authorized administration.",
                ))

        elif kind == "group_membership_added":
            actor = event.get("actor", "")
            group = event.get("target_group", "")
            if group.casefold() in privileged_groups and actor not in approved_actors:
                alerts.append(_alert(
                    "SD-004", event, [event],
                    f"Actor {actor or 'unknown'} added {user or 'an account'} to privileged group {group}.",
                    "Confirm the change ticket and actor identity; remove unauthorized membership and review related account activity.",
                ))

        elif kind == "event_log_cleared":
            alerts.append(_alert(
                "SD-005", event, [event],
                f"Event log {event.get('log_name', 'unknown')} was cleared on {event['host']}.",
                "Preserve central logs, verify administrator activity, and assess whether visibility was impaired.",
            ))

    return alerts
