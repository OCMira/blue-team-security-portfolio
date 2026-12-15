"""Deterministic, harmless security telemetry for a reproducible SOC demo."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


BASE = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def _event(event_id: str, minute: int, source: str, host: str,
           event_type: str, **extra: Any) -> dict[str, Any]:
    return {
        "id": event_id,
        "timestamp": (BASE + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z"),
        "source": source,
        "host": host,
        "event_type": event_type,
        **extra,
    }


def build_fixture() -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, Any]]:
    """Return events, expected alert labels, and analyst-controlled tuning."""
    events: list[dict[str, Any]] = [
        _event("N01", 0, "windows_security", "ws-01", "auth_success", user="alex", src_ip="10.0.0.12"),
        _event("N02", 1, "linux_auth", "web-01", "auth_failure", user="dev", src_ip="198.51.100.33"),
        _event("N03", 2, "windows_security", "ws-01", "process_start", user="alex", process="powershell.exe", command_line="powershell.exe Get-Process"),
        _event("N04", 3, "windows_security", "dc-01", "group_membership_added", user="backup-svc", actor="change-admin", target_group="Domain Admins"),
    ]

    # A legitimate test/migration source is explicitly approved by config.
    for index, user in enumerate(("alex", "blair", "casey", "drew", "erin"), start=1):
        events.append(_event(f"C{index:02}", 5 + index, "windows_security", "idp-01",
                             "auth_failure", user=user, src_ip="198.51.100.5"))

    # Scenario 1: one source fails across five accounts, consistent with spraying.
    for index, user in enumerate(("alex", "blair", "casey", "drew", "erin"), start=1):
        events.append(_event(f"S{index:02}", 20 + index, "windows_security", "idp-01",
                             "auth_failure", user=user, src_ip="203.0.113.10"))

    # Scenario 2: a different source fails repeatedly, then signs in.
    for index in range(1, 5):
        events.append(_event(f"B{index:02}", 40 + index, "linux_auth", "web-01",
                             "auth_failure", user="rpatel", src_ip="203.0.113.20"))
    events.append(_event("B05", 45, "linux_auth", "web-01", "auth_success",
                         user="rpatel", src_ip="203.0.113.20"))

    # These are log records only; no command is run or account is modified.
    events.extend([
        _event("P01", 60, "windows_security", "ws-02", "process_start",
               user="rpatel", process="powershell.exe",
               command_line="powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgAGwAYQBiAA=="),
        _event("G01", 75, "windows_security", "dc-01", "group_membership_added",
               user="svc-temp", actor="svc-temp", target_group="Domain Admins"),
        _event("L01", 90, "windows_security", "dc-01", "event_log_cleared",
               user="svc-temp", log_name="Security"),
        _event("N05", 92, "linux_auth", "web-01", "auth_success",
               user="dev", src_ip="10.0.0.18"),
    ])

    labels = [
        {"rule_id": "SD-001", "anchor_event_id": "S05", "scenario": "Password spraying"},
        {"rule_id": "SD-002", "anchor_event_id": "B05", "scenario": "Failures followed by successful login"},
        {"rule_id": "SD-003", "anchor_event_id": "P01", "scenario": "Encoded PowerShell"},
        {"rule_id": "SD-004", "anchor_event_id": "G01", "scenario": "Privileged group change"},
        {"rule_id": "SD-005", "anchor_event_id": "L01", "scenario": "Event log clearing"},
    ]
    config = {
        "correlation_window_minutes": 10,
        "spray_min_users": 5,
        "failure_min_count": 4,
        "trusted_ips": ["198.51.100.5"],
        "approved_privilege_actors": ["change-admin"],
        "privileged_groups": ["Domain Admins", "Administrators"],
    }
    return sorted(events, key=lambda e: e["timestamp"]), labels, config
