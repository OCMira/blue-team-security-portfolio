"""Offline SOAR desk exercise; all tickets and containment actions are simulated."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def load_jsonl(name: str) -> list[dict]:
    return [json.loads(line) for line in (ROOT / "fixtures" / name).read_text(encoding="utf-8").splitlines() if line.strip()]


def validate_utc(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def verify_audit(audit: list[dict]) -> bool:
    previous = "0" * 64
    for sequence, entry in enumerate(audit, 1):
        payload = {key: value for key, value in entry.items() if key != "entry_hash"}
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if entry["sequence"] != sequence or entry["previous_hash"] != previous or entry["entry_hash"] != digest:
            return False
        previous = digest
    return True


def run(alerts: list[dict], context: dict, decisions: list[dict], reversals: list[dict]) -> dict:
    """Produce immutable-style audit events from external, explicit decisions."""
    alert_ids = [item["alert_id"] for item in alerts]
    if len(alert_ids) != len(set(alert_ids)):
        raise ValueError("duplicate alert ID")
    approvals = {item["alert_id"]: item for item in decisions}
    if len(approvals) != len(decisions):
        raise ValueError("duplicate decision")
    reverse = {item["alert_id"]: item for item in reversals}
    if len(reverse) != len(reversals):
        raise ValueError("duplicate reversal")
    if set(approvals) - set(alert_ids) or set(reverse) - set(alert_ids):
        raise ValueError("decision references unknown alert")
    audit, tickets = [], []

    def log(alert_id: str, event: str, detail: str) -> None:
        previous_hash = audit[-1]["entry_hash"] if audit else "0" * 64
        entry = {"sequence": len(audit) + 1, "alert_id": alert_id, "event": event,
                 "detail": detail, "previous_hash": previous_hash}
        entry["entry_hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        audit.append(entry)

    for alert in sorted(alerts, key=lambda item: (validate_utc(item["time_utc"]), item["alert_id"])):
        alert_id = alert["alert_id"]
        log(alert_id, "alert_received", f"source={alert['source']}; priority={alert['priority']}")
        intel = context.get(alert.get("source_ip"), {"assessment": "unknown", "source": "no fixture match"})
        log(alert_id, "enrichment", f"IP={alert.get('source_ip', 'unknown')}; assessment={intel['assessment']}; source={intel['source']}")
        ticket = {"ticket_id": f"SIM-{len(tickets) + 1:03d}", "alert_id": alert_id,
                  "priority": alert["priority"], "owner": "SOC queue", "status": "open",
                  "evidence": [alert_id], "context": intel["assessment"], "proposed_action": None,
                  "action_state": "none"}
        tickets.append(ticket)
        log(alert_id, "ticket_created", ticket["ticket_id"])
        proposal = alert.get("proposed_action")
        if proposal:
            ticket["proposed_action"] = proposal
            ticket["action_state"] = "awaiting_approval"
            log(alert_id, "action_proposed", proposal)
            decision = approvals.get(alert_id)
            if decision is None:
                log(alert_id, "approval_missing", "No simulation action executed")
            else:
                if not decision.get("reviewer") or not decision.get("reason") or decision["reviewer"] == alert.get("actor"):
                    raise ValueError(f"{alert_id}: approval requires independent reviewer and reason")
                if decision.get("approved") is True:
                    ticket["action_state"] = "simulated_active"
                    log(alert_id, "action_approved", f"reviewer={decision['reviewer']}; reason={decision['reason']}")
                    log(alert_id, "simulation_executed", proposal)
                else:
                    ticket["action_state"] = "rejected"
                    log(alert_id, "action_rejected", f"reviewer={decision['reviewer']}; reason={decision['reason']}")
        if alert_id in reverse:
            request = reverse[alert_id]
            if ticket["action_state"] != "simulated_active":
                raise ValueError(f"{alert_id}: reversal requires active simulated action")
            if not request.get("reviewer") or not request.get("reason"):
                raise ValueError(f"{alert_id}: reversal requires reviewer and reason")
            ticket["action_state"] = "simulated_rolled_back"
            log(alert_id, "simulation_rolled_back", f"reviewer={request['reviewer']}; reason={request['reason']}")
    if not verify_audit(audit):
        raise ValueError("audit chain failed verification")
    return {"scope": "Offline simulation; no external tickets or response actions", "audit": audit, "tickets": tickets,
            "metrics": {"tickets": len(tickets), "simulated_active": sum(item["action_state"] == "simulated_active" for item in tickets),
                        "awaiting_approval": sum(item["action_state"] == "awaiting_approval" for item in tickets),
                        "rejected": sum(item["action_state"] == "rejected" for item in tickets),
                        "rolled_back": sum(item["action_state"] == "simulated_rolled_back" for item in tickets)}}


def report(result: dict) -> str:
    lines = ["# Approval-gated SOAR desk exercise", "", "All tickets and response actions below are simulated. The evidence and decisions are fictional fixtures.", "",
             "## Ticket register", "", "| Ticket | Alert | Priority | Context | Proposed action | State |", "| --- | --- | --- | --- | --- | --- |"]
    for ticket in result["tickets"]:
        lines.append(f"| {ticket['ticket_id']} | {ticket['alert_id']} | {ticket['priority']} | {ticket['context']} | {ticket['proposed_action'] or 'none'} | {ticket['action_state']} |")
    lines += ["", "## Audit trail", "", "| Seq | Alert | Event | Detail |", "| ---: | --- | --- | --- |"]
    for item in result["audit"]:
        lines.append(f"| {item['sequence']} | {item['alert_id']} | {item['event']} | {item['detail']} |")
    lines += ["", "## Analyst interpretation", "", "A proposed containment action remains pending without an independent, reasoned approval. The rollback exercise records why a simulated action was reversed after new context. These fixtures do not model real ticket APIs, permissions, concurrency, or business impact.", ""]
    return "\n".join(lines)


def main() -> None:
    result = run(load_jsonl("alerts.jsonl"), json.loads((ROOT / "fixtures" / "ip_context.json").read_text(encoding="utf-8")),
                 load_jsonl("approvals.jsonl"), load_jsonl("reversals.jsonl"))
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "simulation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(result), encoding="utf-8")
    print(f"Simulated {len(result['tickets'])} tickets and {len(result['audit'])} audit events")


if __name__ == "__main__":
    main()
