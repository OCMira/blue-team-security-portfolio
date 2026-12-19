"""Validate fictional evidence and summarize four selected ASD Essentials action areas.

The script does not assign official assessment ratings or certify an organisation.
"""

import argparse
import json
from datetime import date
from pathlib import Path


def analyse(data):
    as_of = date.fromisoformat(data["as_of"])
    scope = data["scope"]
    if len(scope) != len(set(scope)) or not scope:
        raise ValueError("Scope asset IDs must be unique and nonempty")
    sections = ("asset_discovery", "mfa", "restore_tests", "alert_triage")
    rows = [row for section in sections for row in data[section]]
    ids = [row["evidence_id"] for row in rows]
    if len(ids) != len(set(ids)) or not all(ids):
        raise ValueError("Evidence IDs must be unique and nonempty")
    if not set(row["asset"] for row in data["asset_discovery"]).issubset(scope):
        raise ValueError("Discovery evidence contains an out-of-scope asset")
    if len({row["asset"] for row in data["asset_discovery"]}) != len(data["asset_discovery"]):
        raise ValueError("Discovery has duplicate asset rows")
    if len({row["account"] for row in data["mfa"]}) != len(data["mfa"]):
        raise ValueError("MFA has duplicate account rows")

    max_age = data["exercise_thresholds"]["discovery_max_age_days"]
    discovery = {row["asset"]: row for row in data["asset_discovery"]}
    stale_assets = []
    for asset in scope:
        row = discovery.get(asset)
        if row is None:
            stale_assets.append((asset, "no discovery record"))
            continue
        age = (as_of - date.fromisoformat(row["last_seen"])).days
        if age < 0:
            raise ValueError("Discovery date is in the future")
        if age > max_age:
            stale_assets.append((asset, f"{age} days old, {row['evidence_id']}"))

    weak_mfa = [row for row in data["mfa"] if row["method"] not in ("FIDO2", "passkey", "PIV")]
    failed_restores = []
    for row in data["restore_tests"]:
        if row["system"] not in scope:
            raise ValueError("Restore test contains an out-of-scope system")
        if date.fromisoformat(row["test_date"]) > as_of:
            raise ValueError("Restore test is dated in the future")
        if row["actual_hours"] > row["rto_hours"] or row["actual_loss_minutes"] > row["rpo_minutes"]:
            failed_restores.append(row)

    thresholds = data["exercise_thresholds"]["triage_minutes"]
    late_alerts = []
    for row in data["alert_triage"]:
        if row["severity"] not in thresholds:
            raise ValueError("Unknown alert severity")
        if row["minutes_to_triage"] > thresholds[row["severity"]]:
            late_alerts.append(row)

    return {
        "scope_count": len(scope),
        "discovered_on_time": len(scope) - len(stale_assets),
        "stale_assets": stale_assets,
        "mfa_count": len(data["mfa"]),
        "resistant_mfa_count": len(data["mfa"]) - len(weak_mfa),
        "weak_mfa": weak_mfa,
        "restore_count": len(data["restore_tests"]),
        "passed_restores": len(data["restore_tests"]) - len(failed_restores),
        "failed_restores": failed_restores,
        "alert_count": len(data["alert_triage"]),
        "triaged_on_time": len(data["alert_triage"]) - len(late_alerts),
        "late_alerts": late_alerts,
    }


def report(data, result):
    stale = ", ".join(f"{asset} ({reason})" for asset, reason in result["stale_assets"]) or "none"
    weak = ", ".join(f"{r['account']} ({r['method']}, {r['evidence_id']})" for r in result["weak_mfa"]) or "none"
    restores = ", ".join(f"{r['system']} ({r['actual_hours']}h vs {r['rto_hours']}h RTO; {r['actual_loss_minutes']}m vs {r['rpo_minutes']}m RPO; {r['evidence_id']})" for r in result["failed_restores"]) or "none"
    late = ", ".join(f"{r['alert']} ({r['minutes_to_triage']}m; {r['evidence_id']})" for r in result["late_alerts"]) or "none"
    return f"""# Selected ASD Essentials evidence exercise

**Organisation:** {data['organisation']}  
**Evidence snapshot:** {data['as_of']}  
**Scope:** {', '.join(data['scope'])}

This is a personal exercise using invented records. It checks four selected action areas and local exercise thresholds. It is not a complete ASD Essentials assessment, an Essential Eight maturity rating, a certification, or a statement about a real organisation. Record counts are observations, not official effectiveness ratings.

| Selected action | Observed evidence | Gap requiring review |
| --- | --- | --- |
| IT.IDE-01.1, automated asset discovery | {result['discovered_on_time']}/{result['scope_count']} scoped assets seen within {data['exercise_thresholds']['discovery_max_age_days']} days | {stale} |
| IT.PRO-13.4, phishing resistant MFA | {result['resistant_mfa_count']}/{result['mfa_count']} sampled accounts use a listed phishing resistant method | {weak} |
| IT.PRO-10.3, tested backup restore | {result['passed_restores']}/{result['restore_count']} sampled restores met both local RTO and RPO | {restores} |
| IT.DET-03.1, timely alert triage | {result['triaged_on_time']}/{result['alert_count']} sampled alerts met local severity targets | {late} |

## Evidence request and remediation register

| Priority | Owner to involve | Request / action | Closure evidence |
| --- | --- | --- | --- |
| High | Identity lead | Verify the sampled SMS-only account and migrate it to approved phishing resistant MFA; examine unsampled accounts. | New method export and sign-in test for the affected account. |
| High | Backup owner | Investigate CRM restore duration and data loss against the agreed RTO/RPO; run another restore. | Dated restore log showing both targets met and owner sign-off. |
| Medium | Asset management | Reconcile any stale or absent asset discovery records with the inventory and collection source. | Current discovery export plus confirmed asset inventory entries. |
| Medium | SOC lead | Review A-003 queue/assignment timestamps and high-severity triage staffing. | Dated alert ticket and follow-up sample against the 30-minute exercise target. |

## Assessment limits

The JSON records are the complete exercise evidence and each has an `evidence_id`. There are no source screenshots, administrator attestations, configuration exports, interviews, or production logs. The MFA records are a sample, not the full population. Asset discovery uses a local exercise threshold; alert triage targets are illustrative organisation choices, not ASD-prescribed numbers. An assessor would need an agreed scope, applicability decision, evidence authenticity and currency checks, sampling plan, interviews, and further action coverage before assigning ASD assessment ratings. The sample has no basis for a whole-of-organisation verdict.
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, default=Path("fixtures/fictional_evidence.json"))
    parser.add_argument("--output", type=Path, default=Path("build/assessment_case.md"))
    args = parser.parse_args()
    data = json.loads(args.evidence.read_text(encoding="utf-8"))
    result = analyse(data)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(report(data, result), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
