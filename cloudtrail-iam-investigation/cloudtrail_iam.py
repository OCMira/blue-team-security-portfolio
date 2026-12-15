"""Offline AWS CloudTrail triage for an authorized JSONL export.

Findings are investigation hypotheses. The prototype uses event records only;
it cannot establish authorization, intent, or account-wide completeness.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path


ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP"}
ACCOUNT_IN_ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/")


def parse_time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("eventTime must include a timezone")
    return result.astimezone(timezone.utc)


def load_events(path: Path) -> list[dict]:
    events = []
    seen = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event = json.loads(line)
        for key in ("eventID", "eventTime", "eventName", "userIdentity"):
            if key not in event:
                raise ValueError(f"line {line_number}: missing {key}")
        if event["eventID"] in seen:
            raise ValueError(f"line {line_number}: duplicate eventID {event['eventID']}")
        seen.add(event["eventID"])
        parse_time(event["eventTime"])
        events.append(event)
    return sorted(events, key=lambda event: parse_time(event["eventTime"]))


def actor(event: dict) -> str:
    identity = event["userIdentity"]
    return identity.get("arn") or identity.get("userName") or identity.get("type", "unknown")


def open_sensitive_ports(event: dict) -> list[str]:
    findings = []
    parameters = event.get("requestParameters") or {}
    permissions = (parameters.get("ipPermissions") or {}).get("items") or []
    for permission in permissions:
        low, high = permission.get("fromPort"), permission.get("toPort")
        if not isinstance(low, int) or not isinstance(high, int):
            continue
        public = any(item.get("cidrIp") == "0.0.0.0/0" for item in
                     ((permission.get("ipRanges") or {}).get("items") or []))
        if public:
            for port, service in SENSITIVE_PORTS.items():
                if low <= port <= high:
                    findings.append(f"{service} TCP/{port} open to 0.0.0.0/0")
    return sorted(set(findings))


def policy_document(value: object) -> dict:
    """Decode CloudTrail policy text without treating malformed/omitted data as safe."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def statements(policy: dict) -> list[dict]:
    value = policy.get("Statement", [])
    return [item for item in (value if isinstance(value, list) else [value]) if isinstance(item, dict)]


def public_s3_read(policy: dict) -> bool:
    for statement in statements(policy):
        principal = statement.get("Principal")
        action = statement.get("Action", [])
        actions = action if isinstance(action, list) else [action]
        if (statement.get("Effect") == "Allow" and not statement.get("Condition")
                and (principal == "*" or isinstance(principal, dict) and principal.get("AWS") == "*")
                and any(item in {"s3:GetObject", "s3:*", "*"} for item in actions)):
            return True
    return False


def broad_kms_decrypt(policy: dict) -> bool:
    for statement in statements(policy):
        principal = statement.get("Principal")
        action = statement.get("Action", [])
        actions = action if isinstance(action, list) else [action]
        if (statement.get("Effect") == "Allow" and not statement.get("Condition")
                and (principal == "*" or isinstance(principal, dict) and principal.get("AWS") == "*")
                and any(item in {"kms:Decrypt", "kms:*", "*"} for item in actions)):
            return True
    return False


def detect(events: list[dict]) -> list[dict]:
    findings = []

    def add(event: dict, rule: str, severity: str, evidence: str, action: str) -> None:
        findings.append({"rule": rule, "severity": severity, "event_id": event["eventID"],
                         "time_utc": parse_time(event["eventTime"]).isoformat(),
                         "actor": actor(event), "source_ip": event.get("sourceIPAddress", "unknown"),
                         "evidence": evidence, "analyst_action": action})

    for event in events:
        if event.get("errorCode"):
            continue  # unsuccessful changes need their own rule, not a successful-change claim
        name = event["eventName"]
        parameters = event.get("requestParameters") or {}
        if name == "ConsoleLogin" and event["userIdentity"].get("type") == "Root":
            result = (event.get("responseElements") or {}).get("ConsoleLogin")
            mfa = (event.get("additionalEventData") or {}).get("MFAUsed")
            if result == "Success" and str(mfa).lower() == "no":
                add(event, "ROOT_LOGIN_NO_MFA", "critical", "Successful root console login with MFAUsed=No",
                    "Confirm account owner, source IP, session activity, and MFA configuration")
        elif name == "CreateAccessKey":
            add(event, "ACCESS_KEY_CREATED", "medium",
                f"CreateAccessKey for {parameters.get('userName', 'unknown user')}",
                "Confirm change ticket and key owner; check subsequent key use")
        elif name in {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"} and parameters.get("policyArn") == ADMIN_POLICY:
            target = parameters.get("userName") or parameters.get("roleName") or parameters.get("groupName") or "unknown"
            add(event, "ADMIN_POLICY_ATTACHED", "high", f"{name} attached AdministratorAccess to {target}",
                "Confirm authorization, affected principal, and subsequent API activity")
        elif name == "AuthorizeSecurityGroupIngress":
            ports = open_sensitive_ports(event)
            if ports:
                add(event, "PUBLIC_ADMIN_PORT", "high", "; ".join(ports),
                    "Verify intended source range and close exposure through approved change process")
        elif name == "StopLogging":
            add(event, "CLOUDTRAIL_STOP_LOGGING", "critical",
                f"StopLogging requested for trail {parameters.get('name', 'unknown')}",
                "Verify trail status, change approval, log coverage, and alternate telemetry")
        elif name == "DeleteTrail":
            add(event, "CLOUDTRAIL_DELETE_TRAIL", "critical",
                f"DeleteTrail requested for trail {parameters.get('name', 'unknown')}",
                "Verify deletion, organization trails, event coverage, and change approval")
        elif name == "PutEventSelectors":
            selectors = parameters.get("eventSelectors") or []
            if selectors and all(selector.get("includeManagementEvents") is False for selector in selectors):
                add(event, "MANAGEMENT_LOGGING_DISABLED", "high",
                    f"All supplied event selectors disable management events for {parameters.get('trailName', 'unknown trail')}",
                    "Verify effective trail selectors and alternate management-event coverage")
        elif name == "PutPublicAccessBlock":
            config = parameters.get("PublicAccessBlockConfiguration") or parameters.get("publicAccessBlockConfiguration") or {}
            if any(config.get(key) is False for key in ("BlockPublicPolicy", "RestrictPublicBuckets", "BlockPublicAcls", "IgnorePublicAcls")):
                add(event, "S3_PUBLIC_BLOCK_REDUCED", "high",
                    f"S3 public-access block setting disabled for {parameters.get('bucketName', 'unknown bucket')}",
                    "Check effective account and bucket public-access settings and any policy or ACL")
        elif name == "PutBucketPolicy" and public_s3_read(policy_document(parameters.get("bucketPolicy") or parameters.get("policy"))):
            add(event, "S3_PUBLIC_READ_POLICY", "high",
                f"Unconditional public-read policy submitted for {parameters.get('bucketName', 'unknown bucket')}",
                "Verify effective access with S3 controls; API event alone does not prove public exposure")
        elif name == "PutKeyPolicy" and broad_kms_decrypt(policy_document(parameters.get("policy"))):
            add(event, "KMS_BROAD_DECRYPT_POLICY", "high",
                f"Broad decrypt permission submitted for key {parameters.get('keyId', 'unknown')}",
                "Review effective key policy, grants, caller IAM permissions, and change approval")
        elif name == "AssumeRole":
            role_arn = parameters.get("roleArn", "")
            target = ACCOUNT_IN_ROLE_ARN.match(role_arn)
            caller = event["userIdentity"].get("accountId")
            if target and caller and caller != target.group(1):
                add(event, "CROSS_ACCOUNT_ASSUME_ROLE", "medium",
                    f"Caller account {caller} assumed role in account {target.group(1)}: {role_arn}",
                    "Confirm trust policy, session owner, role purpose, and subsequent API activity")
    return findings


def timeline(events: list[dict], findings: list[dict]) -> list[dict]:
    flagged = {finding["event_id"] for finding in findings}
    return [{"time_utc": parse_time(event["eventTime"]).isoformat(), "event_id": event["eventID"],
             "actor": actor(event), "event_name": event["eventName"],
             "flagged": event["eventID"] in flagged} for event in events]


def render_case(events: list[dict], findings: list[dict]) -> str:
    lines = ["# CloudTrail IAM investigation", "", f"- Events reviewed: {len(events)}",
             f"- Findings: {len(findings)}", "", "## Findings", ""]
    for finding in findings:
        lines += [f"### {finding['rule']} — {finding['severity']}", "",
                  f"- Event ID: `{finding['event_id']}`",
                  f"- Time (UTC): {finding['time_utc']}",
                  f"- Actor: `{finding['actor']}`", f"- Source IP: `{finding['source_ip']}`",
                  f"- Evidence: {finding['evidence']}",
                  f"- Next step: {finding['analyst_action']}", ""]
    lines += ["## Full event timeline", "", "| Time (UTC) | Event ID | Actor | API event | Flagged |",
              "| --- | --- | --- | --- | --- |"]
    for item in timeline(events, findings):
        lines.append(f"| {item['time_utc']} | {item['event_id']} | {item['actor']} | {item['event_name']} | {item['flagged']} |")
    lines += ["", "## Scope and limits", "", "These findings are leads, not proof of malicious activity. Validate change tickets, principal ownership, IP context, and trail coverage. The JSONL export may be incomplete. This project does not make AWS API calls."]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline CloudTrail IAM and logging investigation")
    parser.add_argument("input", type=Path, help="CloudTrail JSONL export")
    parser.add_argument("--output", type=Path, default=Path("build/cloudtrail-iam"))
    args = parser.parse_args()
    events = load_events(args.input)
    findings = detect(events)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "findings.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
    (args.output / "timeline.json").write_text(json.dumps(timeline(events, findings), indent=2) + "\n", encoding="utf-8")
    (args.output / "case.md").write_text(render_case(events, findings), encoding="utf-8")
    print(f"Reviewed {len(events)} events; generated {len(findings)} findings")


if __name__ == "__main__":
    main()
