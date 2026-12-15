"""Correlate synthetic email, endpoint, and cloud evidence for analyst review."""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path


SOURCES = {"email", "endpoint", "cloud"}
CLOUD_ACTIONS = {"CreateAccessKey", "AttachUserPolicy", "StopLogging"}
WINDOW = timedelta(hours=4)
DOMAIN_WINDOW = timedelta(hours=2)


def parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid event timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"Event timestamp lacks a UTC offset: {value!r}")
    return parsed.astimezone(timezone.utc)


def load_events(path: Path) -> list[dict]:
    events = []
    seen = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Line {line_number}: invalid JSON") from exc
        if not isinstance(event, dict):
            raise ValueError(f"Line {line_number}: expected a JSON object")
        for field in ("id", "timestamp", "source", "kind", "user", "details"):
            if field not in event:
                raise ValueError(f"Line {line_number}: missing {field}")
        if not all(isinstance(event[key], str) and event[key].strip() for key in ("id", "timestamp", "source", "kind", "user")):
            raise ValueError(f"Line {line_number}: id, timestamp, source, kind, and user must be nonempty strings")
        if event["id"] in seen:
            raise ValueError(f"Line {line_number}: duplicate event ID {event['id']}")
        if event["source"] not in SOURCES or not isinstance(event["details"], dict):
            raise ValueError(f"Line {line_number}: invalid source or details")
        seen.add(event["id"])
        event["user"] = event["user"].lower()
        event["timestamp"] = parse_time(event["timestamp"]).isoformat().replace("+00:00", "Z")
        events.append(event)
    return sorted(events, key=lambda item: (item["timestamp"], item["id"]))


def event_time(event: dict) -> datetime:
    return parse_time(event["timestamp"])


def suspicious_mail(event: dict) -> bool:
    if event["source"] != "email" or event["kind"] != "message_delivered":
        return False
    details = event["details"]
    return details.get("dmarc") == "fail" or details.get("reply_to_mismatch") is True


def suspicious_process(event: dict) -> bool:
    if event["source"] != "endpoint" or event["kind"] != "process_create":
        return False
    details = event["details"]
    image = str(details.get("image", "")).replace("/", "\\").split("\\")[-1].lower()
    return image in {"powershell.exe", "pwsh.exe"} and details.get("encoded_command") is True


def sensitive_cloud(event: dict) -> bool:
    return (
        event["source"] == "cloud"
        and event["kind"] in CLOUD_ACTIONS
        and event["details"].get("approved_change") is not True
    )


def domain_links(mail: list[dict], events: list[dict]) -> list[dict]:
    links = []
    for message in mail:
        host = str(message["details"].get("url_host", "")).lower()
        if not host:
            continue
        for event in events:
            if event["source"] != "endpoint" or event["kind"] != "network_connection":
                continue
            if str(event["details"].get("domain", "")).lower() != host:
                continue
            delta = event_time(event) - event_time(message)
            if timedelta(0) <= delta <= DOMAIN_WINDOW:
                links.append({"mail_event_id": message["id"], "network_event_id": event["id"], "domain": host})
    return links


def build_cases(events: list[dict]) -> list[dict]:
    by_user = defaultdict(list)
    for event in events:
        by_user[event["user"]].append(event)

    candidates = []
    for user, history in by_user.items():
        mail = [event for event in history if suspicious_mail(event)]
        processes = [event for event in history if suspicious_process(event)]
        if not mail and not processes:
            continue
        start = min(event_time(event) for event in mail + processes)
        window = [event for event in history if start <= event_time(event) <= start + WINDOW]
        mail = [event for event in window if suspicious_mail(event)]
        processes = [event for event in window if suspicious_process(event)]
        cloud = [event for event in window if sensitive_cloud(event)]
        links = domain_links(mail, window)
        stages = [stage for stage, present in (("email", mail), ("endpoint", processes or links), ("cloud", cloud)) if present]
        if len(stages) < 2:
            continue

        evidence_ids = {event["id"] for event in mail + processes + cloud}
        for link in links:
            evidence_ids.add(link["network_event_id"])
        case_events = [event for event in window if event["id"] in evidence_ids]
        findings = []
        if mail:
            findings.append({"title": "Suspicious delivered email", "evidence_ids": [event["id"] for event in mail]})
        if processes:
            findings.append({"title": "Encoded PowerShell execution", "evidence_ids": [event["id"] for event in processes]})
        if links:
            findings.append({"title": "Email URL host observed in endpoint network telemetry", "evidence_ids": sorted({item for link in links for item in (link["mail_event_id"], link["network_event_id"])})})
        if cloud:
            findings.append({"title": "Unapproved sensitive cloud actions for the same user", "evidence_ids": [event["id"] for event in cloud]})

        severity = "high" if len(stages) == 3 and any(event["kind"] == "StopLogging" for event in cloud) else "medium"
        candidates.append({
            "user": user,
            "start_utc": start.isoformat().replace("+00:00", "Z"),
            "end_utc": max(event_time(event) for event in case_events).isoformat().replace("+00:00", "Z"),
            "severity": severity,
            "status": "analyst_review_required",
            "confidence": "medium" if links and cloud else "low",
            "stages": stages,
            "domain_links": links,
            "evidence_ids": [event["id"] for event in case_events],
            "findings": findings,
            "assessment": "Events share a user and time window; the data does not prove the email caused endpoint or cloud activity.",
            "recommended_actions": [
                "Preserve source records and verify timestamps and account ownership.",
                "Confirm with the user and change owner whether the actions were authorized.",
                "Review sessions, endpoint process ancestry, and cloud key use before containment decisions.",
            ],
        })

    candidates.sort(key=lambda case: (case["start_utc"], case["user"]))
    for index, case in enumerate(candidates, 1):
        case["case_id"] = f"CW-{index:03d}"
    return candidates


def render_report(cases: list[dict], events: list[dict], source_hash: str) -> str:
    by_id = {event["id"]: event for event in events}
    lines = [
        "# CaseWeaver analyst report", "",
        "Synthetic training data only. These are leads for analyst validation, not confirmed incidents.", "",
        f"Source SHA-256: `{source_hash}`", "",
        f"Events reviewed: {len(events)}; cases requiring review: {len(cases)}.", "",
    ]
    for case in cases:
        lines.extend([
            f"## {case['case_id']} — {case['user']}", "",
            f"**Priority:** {case['severity']} | **Confidence:** {case['confidence']} | **Status:** {case['status']}", "",
            f"**Window:** {case['start_utc']} to {case['end_utc']}", "",
            f"**Observed stages:** {', '.join(case['stages'])}", "",
            "### Evidence", "",
        ])
        for event_id in case["evidence_ids"]:
            event = by_id[event_id]
            lines.append(f"- `{event_id}` — {event['timestamp']} — {event['source']} / {event['kind']}")
        lines.extend(["", "### Findings", ""])
        for finding in case["findings"]:
            refs = ", ".join(f"`{item}`" for item in finding["evidence_ids"])
            lines.append(f"- {finding['title']} ({refs}).")
        lines.extend(["", "### Assessment and next actions", "", case["assessment"], ""])
        lines.extend(f"- {action}" for action in case["recommended_actions"])
        lines.append("")
    lines.extend([
        "## Limitations", "",
        "- User/time/domain matches are correlations, not proof of causation or account compromise.",
        "- The demo uses small synthetic fixtures and does not measure production detection accuracy.",
        "- Source completeness, clock skew, and alternate telemetry must be checked in a real investigation.",
        "- No response action is executed by this tool.", "",
    ])
    return "\n".join(lines)


def run(input_path: Path, output_dir: Path) -> list[dict]:
    source_hash = sha256(input_path.read_bytes()).hexdigest()
    events = load_events(input_path)
    cases = build_cases(events)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "cases.json").write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    (output_dir / "timeline.json").write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")
    (output_dir / "report.md").write_text(render_report(cases, events, source_hash), encoding="utf-8")
    return cases


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="UTF-8 JSONL evidence file")
    parser.add_argument("--output", type=Path, default=Path("build/demo"))
    args = parser.parse_args()
    result = run(args.input, args.output)
    print(f"Reviewed {args.input}; wrote {len(result)} analyst cases to {args.output}")
