"""Validation and representation of normalized security events and alerts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


REQUIRED = {"id", "timestamp", "source", "host", "event_type"}


def parse_time(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def validate_event(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("event must be a JSON object")
    missing = sorted(REQUIRED - raw.keys())
    if missing:
        raise ValueError(f"missing required fields: {', '.join(missing)}")
    for field in ("id", "source", "host", "event_type"):
        if not isinstance(raw[field], str) or not raw[field].strip():
            raise ValueError(f"{field} must be a nonempty string")
    parse_time(raw["timestamp"])
    for field in ("user", "src_ip", "actor", "target_group", "process", "command_line"):
        if field in raw and not isinstance(raw[field], str):
            raise ValueError(f"{field} must be a string")
    return raw


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: str
    technique: str
    anchor_event_id: str
    event_ids: tuple[str, ...]
    timestamp: str
    summary: str
    recommendation: str
    host: str
    user: str
    src_ip: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "technique": self.technique,
            "anchor_event_id": self.anchor_event_id,
            "event_ids": list(self.event_ids),
            "timestamp": self.timestamp,
            "summary": self.summary,
            "recommendation": self.recommendation,
            "host": self.host,
            "user": self.user,
            "src_ip": self.src_ip,
        }
