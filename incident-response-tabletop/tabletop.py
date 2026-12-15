"""Validate a scripted incident-response desk exercise against source evidence."""

import csv
import hashlib
import json
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "caseweaver-incident-capstone" / "samples" / "synthetic_events.jsonl"
CASE_IDS = {"M-001", "E-001", "E-002", "C-001", "C-002", "C-003"}


def parse_time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError(f"timezone required: {value}")
    return result


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def source_events(path: Path = SOURCE) -> dict[str, dict]:
    events = load_jsonl(path)
    ids = [event["id"] for event in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate source event ID")
    return {event["id"]: event for event in events}


def validate(injects: list[dict], decisions: list[dict], events: dict[str, dict]) -> dict:
    inject_map = {item["id"]: item for item in injects}
    if len(inject_map) != len(injects):
        raise ValueError("duplicate inject ID")
    decision_map = {item["id"]: item for item in decisions}
    if len(decision_map) != len(decisions):
        raise ValueError("duplicate decision ID")
    for row in injects:
        parse_time(row["at"])
        if not set(row["evidence_ids"]) <= events.keys():
            raise ValueError(f"unknown inject evidence: {row['id']}")
    preserved = {}
    approvals = {}
    simulated_containment = False
    previous = None
    for row in decisions:
        at = parse_time(row["at"])
        if previous and at < previous:
            raise ValueError("decisions must be chronological")
        previous = at
        inject = inject_map.get(row["inject_id"])
        if not inject or at < parse_time(inject["at"]):
            raise ValueError(f"invalid inject reference or timing: {row['id']}")
        if not set(row["evidence_ids"]) <= events.keys():
            raise ValueError(f"unknown decision evidence: {row['id']}")
        revealed = {event_id for item in injects if parse_time(item["at"]) <= at for event_id in item["evidence_ids"]}
        if not set(row["evidence_ids"]) <= revealed:
            raise ValueError(f"evidence used before facilitator inject: {row['id']}")
        if row["action"] == "preserve_evidence":
            for event_id in row["evidence_ids"]:
                preserved.setdefault(event_id, {"decision_id": row["id"], "at": row["at"], "actor_role": row["actor_role"]})
        elif row["action"] == "approve_containment":
            if row["actor_role"] != "exercise_incident_lead":
                raise ValueError("containment approval requires incident lead")
            approvals[row["id"]] = at
        elif row["action"] == "simulate_containment":
            approval = row.get("approval_id")
            if approval not in approvals or approvals[approval] > at:
                raise ValueError("containment requires prior incident-lead approval")
            if not CASE_IDS <= preserved.keys():
                raise ValueError("all case evidence must be preserved before containment")
            simulated_containment = True
    if not CASE_IDS <= preserved.keys():
        raise ValueError("case evidence missing from register")
    if not any(row["action"] == "escalate" for row in decisions):
        raise ValueError("exercise lacks escalation")
    if not any(row["action"] == "request_recovery_validation" for row in decisions):
        raise ValueError("exercise lacks recovery validation")
    if not simulated_containment:
        raise ValueError("exercise lacks approved simulated containment")
    return {"preserved": preserved, "approval_ids": sorted(approvals), "inject_count": len(injects), "decision_count": len(decisions)}


def evidence_register(events: dict[str, dict], preserved: dict) -> list[dict]:
    register = []
    for event_id in sorted(preserved):
        data = (json.dumps(events[event_id], sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        receipt = preserved[event_id]
        register.append({
            "evidence_id": event_id,
            "source": events[event_id]["source"],
            "source_time": events[event_id]["timestamp"],
            "preserved_at": receipt["at"],
            "custodian_role": receipt["actor_role"],
            "decision_id": receipt["decision_id"],
            "sha256_canonical_json": hashlib.sha256(data).hexdigest(),
            "storage_note": f"build/demo/evidence_items/{event_id}.json (synthetic canonical copy)",
        })
    return register


def situation_report(decisions: list[dict], result: dict) -> str:
    escalate = next(row for row in decisions if row["action"] == "escalate")
    approval = next(row for row in decisions if row["action"] == "approve_containment")
    return "\n".join([
        "# Situation report — scripted desk exercise",
        "",
        "**Case:** CW-001, fictional Northstar organisation. **Status:** suspected incident in simulation; no real containment performed.",
        "**Source event window:** 1 December 2026, 09:00–09:30 UTC. **Exercise time:** 15 December 2026, 09:00–09:40 UTC.",
        "",
        "## Assessment",
        "",
        "A delivered phishing-style email (M-001), encoded PowerShell (E-001), matching destination (E-002), and sensitive cloud actions (C-001–C-003) form a high-priority review lead. Shared user and timing do not prove one actor or causality. A facilitator's statement about a missing change ticket is unverified exercise context.",
        "",
        "## Decisions and handoff",
        "",
        f"- Escalation recorded at {escalate['at']} ({escalate['id']}).",
        f"- All six case records preserved in the simulated register before containment.",
        f"- Incident-lead approval recorded at {approval['at']} ({approval['id']}); D09 records simulated containment only.",
        "- Incident lead to verify business impact, account owner, key use, policy change, log collection, and endpoint scope. Recovery requires restored logging, credential/key review, endpoint assessment, and enhanced monitoring.",
        "",
        f"**Exercise control checks:** {result['inject_count']} injects, {result['decision_count']} decisions, {len(result['preserved'])} evidence receipts, {len(result['approval_ids'])} approval.",
        "",
    ])


def after_action(decisions: list[dict]) -> str:
    start = parse_time("2026-12-15T09:00:00Z")
    escalation = parse_time(next(row["at"] for row in decisions if row["action"] == "escalate"))
    approval = parse_time(next(row["at"] for row in decisions if row["action"] == "approve_containment"))
    return "\n".join([
        "# After-action review — scripted desk exercise",
        "",
        f"- Time from first inject to escalation: {int((escalation - start).total_seconds() // 60)} minutes in the scripted timeline.",
        f"- Time from first inject to containment approval: {int((approval - start).total_seconds() // 60)} minutes in the scripted timeline.",
        "- Strength: all source records are referenced by ID and have canonical JSON hashes before simulated containment.",
        "- Gap: the exercise contains no actual account-owner interview, change-system lookup, endpoint image, cloud key-use log, or tested business continuity decision.",
        "- Improvement 1: add a real change-approval lookup and named system-owner contact to the playbook; re-run the scenario with a human participant.",
        "- Improvement 2: test evidence export and storage permissions in an authorized lab; record transfer events in a real chain-of-custody log.",
        "- Improvement 3: rehearse restoration of logging and heightened monitoring as a separate recovery inject before declaring closure.",
        "",
        "No real team tabletop, containment, or forensic acquisition took place.",
        "",
    ])


def main() -> None:
    events = source_events()
    injects = load_jsonl(ROOT / "exercise" / "injects.jsonl")
    decisions = load_jsonl(ROOT / "exercise" / "decisions.jsonl")
    result = validate(injects, decisions, events)
    build = ROOT / "build" / "demo"
    build.mkdir(parents=True, exist_ok=True)
    register = evidence_register(events, result["preserved"])
    items = build / "evidence_items"
    items.mkdir(exist_ok=True)
    for receipt in register:
        event_id = receipt["evidence_id"]
        data = (json.dumps(events[event_id], sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if hashlib.sha256(data).hexdigest() != receipt["sha256_canonical_json"]:
            raise ValueError(f"evidence hash mismatch: {event_id}")
        (items / f"{event_id}.json").write_bytes(data)
    with (build / "evidence_register.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=register[0].keys())
        writer.writeheader()
        writer.writerows(register)
    with (build / "incident_log.csv").open("w", newline="", encoding="utf-8") as target:
        fields = ("id", "at", "inject_id", "actor_role", "action", "evidence_ids", "approval_id", "rationale")
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        for row in decisions:
            writer.writerow({**row, "evidence_ids": ";".join(row["evidence_ids"])})
    with (build / "incident_register.csv").open("w", newline="", encoding="utf-8") as target:
        fields = ("case_id", "occurred_at_utc", "discovered_at_utc", "description", "status", "actions", "reported_to")
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        writer.writerow({
            "case_id": "CW-001",
            "occurred_at_utc": "2026-12-01T09:00:00Z",
            "discovered_at_utc": "2026-12-15T09:00:00Z",
            "description": "Synthetic email, endpoint, and cloud review sequence",
            "status": "suspected incident in scripted exercise",
            "actions": "evidence preserved; escalated; simulated containment approved; recovery checks requested",
            "reported_to": "exercise_incident_lead",
        })
    (build / "situation_report.md").write_text(situation_report(decisions, result), encoding="utf-8")
    (build / "after_action.md").write_text(after_action(decisions), encoding="utf-8")
    print(f"Validated {len(injects)} injects, {len(decisions)} decisions, {len(register)} evidence receipts")


if __name__ == "__main__":
    main()
