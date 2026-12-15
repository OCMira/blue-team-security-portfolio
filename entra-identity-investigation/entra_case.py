"""Correlate a synthetic Entra-like sign-in and audit timeline for SOC triage."""

import argparse
import json
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path


AUDIT_STAGES = {
    "Admin deleted security info": "security_info_reset",
    "User registered security info": "security_info",
    "Admin registered security info": "security_info",
    "Add member to role": "role_grant",
    "Consent to application": "app_consent",
    "Add delegated permission grant": "delegated_grant",
}


def observed_at(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"timezone required: {value}")
    return parsed


def read_events(path: Path) -> list[dict]:
    events = []
    ids = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event = json.loads(line)
        required = {"id", "time", "source", "identity", "result"}
        if not required <= event.keys():
            raise ValueError(f"missing required fields on line {number}")
        if event["id"] in ids:
            raise ValueError(f"duplicate event ID: {event['id']}")
        ids.add(event["id"])
        observed_at(event["time"])
        if event["source"] not in {"sign_in", "audit"}:
            raise ValueError(f"invalid source on line {number}")
        if event["result"] not in {"success", "failure"}:
            raise ValueError(f"invalid result on line {number}")
        if event["source"] == "audit" and not isinstance(event.get("details"), dict):
            raise ValueError(f"audit details required on line {number}")
        if event["source"] == "audit" and not {"actor", "target", "activity"} <= event.keys():
            raise ValueError(f"audit actor, target, and activity required on line {number}")
        if event["source"] == "sign_in" and not {"ip", "country", "risk"} <= event.keys():
            raise ValueError(f"sign-in IP, country, and risk required on line {number}")
        events.append(event)
    return sorted(events, key=lambda row: observed_at(row["time"]))


def investigate(events: list[dict]) -> dict:
    signins = [row for row in events if row["source"] == "sign_in"]
    audits = [row for row in events if row["source"] == "audit"]
    failures_by_ip = defaultdict(list)
    for row in signins:
        if row["result"] == "failure":
            failures_by_ip[row["ip"]].append(row)
    spray_leads = []
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda row: observed_at(row["time"]))
        for first in failures:
            window = [row for row in failures if timedelta(0) <= observed_at(row["time"]) - observed_at(first["time"]) <= timedelta(minutes=15)]
            if len({row["identity"] for row in window}) >= 3:
                spray_leads.append({"ip": ip, "users": sorted({row["identity"] for row in window}), "evidence": [row["id"] for row in window]})
                break
    cases = []
    for success in signins:
        if success["result"] != "success" or success["risk"] not in {"high", "medium"}:
            continue
        at = observed_at(success["time"])
        recent_failures = [row for row in signins if row["result"] == "failure" and row["identity"] == success["identity"] and row["ip"] == success["ip"] and timedelta(0) < at - observed_at(row["time"]) <= timedelta(minutes=30)]
        related = [row for row in audits if row["result"] == "success" and not row["details"].get("approved_change") and row["activity"] in AUDIT_STAGES and (row.get("target") == success["identity"] or row.get("actor") == success["identity"]) and timedelta(0) <= observed_at(row["time"]) - at <= timedelta(hours=1)]
        stages = sorted({AUDIT_STAGES[row["activity"]] for row in related})
        if len(recent_failures) < 2 or len(stages) < 2:
            continue
        evidence = recent_failures + [success] + related
        evidence.sort(key=lambda row: observed_at(row["time"]))
        cases.append({
            "case_id": f"ENTRA-{len(cases) + 1:03}",
            "identity": success["identity"],
            "priority": "high review",
            "assessment": "Correlated lead; account compromise and causality remain unverified",
            "stages": ["failures_then_risky_success"] + stages,
            "evidence": [row["id"] for row in evidence],
            "timeline": [{"id": row["id"], "time": row["time"], "source": row["source"], "activity": row.get("activity", row["result"]), "actor": row.get("actor", row["identity"]), "target": row.get("target", row["identity"]), "detail": (f"IP={row['ip']}; country={row['country']}; risk={row['risk']}" if row["source"] == "sign_in" else "; ".join(f"{key}={value}" for key, value in row["details"].items()))} for row in evidence],
        })
    return {"source": "Synthetic Entra-like normalized events, not a tenant export", "event_count": len(events), "spray_leads": spray_leads, "cases": cases}


def report(result: dict) -> str:
    lines = [
        "# Entra identity investigation — synthetic case",
        "",
        result["source"] + ".",
        f"Reviewed {result['event_count']} records; {len(result['spray_leads'])} password-spray lead; {len(result['cases'])} linked case requiring review.",
        "",
    ]
    for lead in result["spray_leads"]:
        lines.append(f"**Spray lead:** {lead['ip']} failed across {len(lead['users'])} users. Evidence: {', '.join(lead['evidence'])}. Shared IPs, user mistakes, and authorized testing need exclusion before alerting.")
        lines.append("")
    for case in result["cases"]:
        lines.extend([
            f"## {case['case_id']} — {case['identity']}",
            "",
            f"**Priority:** {case['priority']}. **Assessment:** {case['assessment']}.",
            f"**Stages:** {', '.join(case['stages'])}.",
            "",
            "| UTC time | ID | Source | Activity | Actor | Target | Detail |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for row in case["timeline"]:
            lines.append(f"| {row['time']} | {row['id']} | {row['source']} | {row['activity']} | {row['actor']} | {row['target']} | {row['detail']} |")
        lines.extend([
            "",
            "### Triage and containment recommendation",
            "",
            "Preserve original sign-in and audit exports with native IDs. Verify sign-in correlation/session IDs, MFA result, device, IP/ASN, account-owner statement, and the change record. Inspect the Global Administrator assignment and SyncBridge service principal, permissions, publisher, and token usage. Escalate to the incident lead and identity/cloud owner. If unauthorized activity is confirmed, seek approval under the response plan for session/key revocation, role removal, app consent revocation, and account recovery. Restore and monitor audit visibility. No response action is executed by this lab.",
            "",
        ])
    lines.extend([
        "## Controls and limits",
        "",
        "Erin's sign-in and approved-tagged security-info/app actions are a benign comparison; Kim has failed sign-ins and a failed consent event but no successful risky sign-in. Approval tags in real logs must be independently checked. The normalized fixture omits tenant-specific dynamic fields, Conditional Access outcomes, app IDs, session IDs, and licensing effects on risk fields. This report cannot prove an account takeover or malicious app consent.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, default=Path("build/demo"))
    args = parser.parse_args()
    result = investigate(read_events(args.input))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "findings.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (args.output / "case_report.md").write_text(report(result), encoding="utf-8")
    print(f"{result['event_count']} records; {len(result['spray_leads'])} spray lead; {len(result['cases'])} linked case")


if __name__ == "__main__":
    main()
