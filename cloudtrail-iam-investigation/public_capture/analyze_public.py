"""Analyze a pinned public AWS CloudTrail-style lab export without publishing tokens."""

import argparse
import csv
import hashlib
import io
import json
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/aws/collection/ec2_proxy_s3_exfiltration.zip"
ARCHIVE_SHA256 = "83cc349afa5672ae46fc38a824946b470f2f3fa39f22889b59dce9fda43fe74d"
JSON_SHA256 = "9cfc6675f59b666cee6e6f0bcb72b1034ea4bbcdaf19c0f02b3092317128289b"


def load_source(path: Path | None = None) -> list[dict]:
    if path:
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("source ZIP SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != 1 or not names[0].endswith(".json"):
            raise ValueError("unexpected archive contents")
        raw = archive.read(names[0])
    if hashlib.sha256(raw).hexdigest() != JSON_SHA256:
        raise ValueError("inner JSON SHA-256 mismatch")
    return [json.loads(line) for line in raw.splitlines()]


def agent_family(value: str) -> str:
    if "aws-cli/" in value and "Darwin/" in value:
        return "aws-cli (Darwin user-agent)"
    if value == "ec2.amazonaws.com":
        return "EC2 service"
    if value == "console.ec2.amazonaws.com":
        return "EC2 console"
    return "other"


def safe_rows(source: list[dict]) -> list[dict]:
    rows = []
    for number, event in enumerate(source, 1):
        identity = event.get("userIdentity") or {}
        session_context = identity.get("sessionContext") or {}
        issuer = session_context.get("sessionIssuer") or {}
        request = event.get("requestParameters") or {}
        rows.append({"source_line": number, "timestamp": event.get("@timestamp", ""),
                     "event_id": event.get("eventID", ""), "event_name": event.get("eventName", ""),
                     "event_source": event.get("eventSource", ""), "identity_type": identity.get("type", ""),
                     "identity_arn": identity.get("arn", ""), "role_arn": request.get("roleArn", ""),
                     "identity_account_id": identity.get("accountId", ""),
                     "identity_principal_id": identity.get("principalId", ""),
                     "session_issuer_arn": issuer.get("arn", ""),
                     "session_issuer_account_id": issuer.get("accountId", ""),
                     "session_issuer_principal_id": issuer.get("principalId", ""),
                     "session_creation": (session_context.get("attributes") or {}).get("creationDate", ""),
                     "recipient_account_id": event.get("recipientAccountId", ""),
                     "role_session": request.get("roleSessionName", ""),
                     "source_ip": event.get("sourceIPAddress", ""), "agent_family": agent_family(event.get("userAgent", "")),
                     "bucket": request.get("bucketName", ""), "object_key": request.get("key", ""),
                     "error_code": event.get("errorCode", ""),
                     "response_null": event.get("responseElements") is None})
    return rows


def role_and_session(identity_arn: str) -> tuple[str, str]:
    marker = ":assumed-role/"
    if marker not in identity_arn:
        return "", ""
    remainder = identity_arn.split(marker, 1)[1]
    parts = remainder.split("/", 1)
    return tuple(parts) if len(parts) == 2 else ("", "")


def parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def credential_key_join(source: list[dict], matching_assume_lines: list[int]) -> dict:
    """Compare access key IDs in memory; return counts and source lines only."""
    allowed = set(matching_assume_lines)
    response_keys = {}
    s3_keys = []
    for number, event in enumerate(source, 1):
        if number in allowed:
            key = ((event.get("responseElements") or {}).get("credentials") or {}).get("accessKeyId")
            if key:
                response_keys.setdefault(key, []).append(number)
        if event.get("eventSource") == "s3.amazonaws.com":
            s3_keys.append(((event.get("userIdentity") or {}).get("accessKeyId") or ""))
    matched_keys = {key for key in s3_keys if key and key in response_keys}
    return {"s3_event_count": len(s3_keys),
            "s3_events_with_key_id": sum(bool(key) for key in s3_keys),
            "s3_events_matching_matched_sts_response": sum(key in response_keys for key in s3_keys if key),
            "matched_sts_response_source_lines": sorted({line for key in matched_keys for line in response_keys[key]}),
            "all_s3_events_match_one_response_key": bool(s3_keys and len(set(s3_keys)) == 1 and matched_keys)}


def assess(rows: list[dict], credential_response_count: int) -> dict:
    ids = [row["event_id"] for row in rows]
    timestamps = [row["timestamp"] for row in rows]
    s3 = [row for row in rows if row["event_source"] == "s3.amazonaws.com"]
    roles = {row["identity_arn"] for row in s3}
    s3_role = next(iter(roles)) if len(roles) == 1 else ""
    role, session = role_and_session(s3_role)
    accounts = {row["identity_account_id"] for row in s3}
    account = next(iter(accounts)) if len(accounts) == 1 else ""
    issuer_arns = {row["session_issuer_arn"] for row in s3}
    issuer_arn = next(iter(issuer_arns)) if len(issuer_arns) == 1 else ""
    issuer_ids = {row["session_issuer_principal_id"] for row in s3}
    issuer_id = next(iter(issuer_ids)) if len(issuer_ids) == 1 else ""
    creation_dates = {row["session_creation"] for row in s3}
    creation = next(iter(creation_dates)) if len(creation_dates) == 1 else ""
    principal_consistent = bool(s3 and role and session and account and issuer_id and creation and
                                len(roles) == len(accounts) == len(issuer_arns) == len(issuer_ids) == len(creation_dates) == 1 and
                                s3_role == f"arn:aws:sts::{account}:assumed-role/{role}/{session}" and
                                issuer_arn == f"arn:aws:iam::{account}:role/{role}" and
                                all(row["identity_type"] == "AssumedRole" and
                                    row["identity_principal_id"] == f"{issuer_id}:{session}" and
                                    row["session_issuer_account_id"] == account for row in s3))
    assume = [row for row in rows if row["event_name"] == "AssumeRole" and row["event_source"] == "sts.amazonaws.com"]
    first_s3_time = min((parse_utc(row["timestamp"]) for row in s3), default=None)
    matching_assume = [row for row in assume if principal_consistent and
                       row["role_arn"] == issuer_arn and row["role_session"] == session and
                       row["recipient_account_id"] == account and row["identity_type"] == "AWSService" and
                       not row["error_code"] and parse_utc(row["timestamp"]) == parse_utc(creation) and
                       parse_utc(row["timestamp"]) <= first_s3_time]
    get = [row for row in s3 if row["event_name"] == "GetObject"]
    human = [row for row in rows if row["identity_type"] == "IAMUser"]
    return {"source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256, "json_sha256": JSON_SHA256,
            "record_count": len(rows), "unique_event_id_count": len(set(ids)),
            "source_order_time_inversions": sum(timestamps[i] < timestamps[i - 1] for i in range(1, len(timestamps))),
            "first_timestamp": min(timestamps), "last_timestamp": max(timestamps),
            "identity_type_counts": dict(sorted(Counter(row["identity_type"] for row in rows).items())),
            "assume_role_count": len(assume), "matching_instance_role_assume_count": len(matching_assume),
            "matching_instance_role_assume_lines": [int(row["source_line"]) for row in matching_assume],
            "other_role_assume_count": len(assume) - len(matching_assume),
            "s3_event_count": len(s3), "s3_action_counts": dict(sorted(Counter(row["event_name"] for row in s3).items())),
            "s3_role_name": role, "s3_role_session": session, "s3_principal_consistent": principal_consistent,
            "s3_principal_count": len(roles),
            "s3_session_issuer_arn": issuer_arn if principal_consistent else "",
            "s3_session_creation": creation if principal_consistent else "",
            "s3_agent_families": sorted({row["agent_family"] for row in s3}),
            "get_object_keys": sorted({row["object_key"] for row in get}),
            "get_object_lines": [int(row["source_line"]) for row in get],
            "get_object_no_error_code": bool(get) and all(not row["error_code"] for row in get),
            "get_object_response_null": bool(get) and all(row["response_null"] in (True, "True") for row in get),
            "shared_source_ip_between_iam_user_and_role": bool({row["source_ip"] for row in human} & {row["source_ip"] for row in s3}),
            "credential_response_records_excluded_from_export": credential_response_count}


def report(result: dict, rows: list[dict]) -> str:
    selected = [row for row in rows if row["event_name"] in ("AssumeRole", "ListBuckets", "ListObjects", "GetObject")]
    selected.sort(key=lambda row: (row["timestamp"], int(row["source_line"])))
    lines = ["# Captured AWS role and S3 access review", "",
             f"Source: [OTRF AWS Cloud Bank Breach S3 lab export]({SOURCE_URL}), distributed under the [repository MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The source filename says exfiltration, but this case is limited to events actually present in the verified archive.", "",
             f"- Source ZIP SHA-256: `{ARCHIVE_SHA256}`", f"- Inner JSON SHA-256: `{JSON_SHA256}`",
             f"- Captured records: {result['record_count']}; unique `eventID` values: {result['unique_event_id_count']}",
             f"- Export order has {result['source_order_time_inversions']} timestamp reversals; the timeline below is sorted by exported `@timestamp`.",
             f"- Identity types: {result['identity_type_counts'].get('IAMUser', 0)} IAM-user, {result['identity_type_counts'].get('AssumedRole', 0)} assumed-role, and {result['identity_type_counts'].get('AWSService', 0)} AWS-service records.", "", "## Evidence timeline", "",
             "| UTC (exported) | JSON line | Event ID | Action | Identity / target |", "| --- | ---: | --- | --- | --- |"]
    for row in selected:
        if row["event_name"] == "AssumeRole":
            target = row["role_arn"].rsplit("/", 1)[-1] + " / " + row["role_session"]
        elif row["event_name"] == "GetObject":
            target = row["bucket"] + "/" + row["object_key"]
        elif row["event_name"] == "ListObjects":
            target = row["bucket"]
        else:
            target = role_and_session(row["identity_arn"])[0] + " role"
        lines.append(f"| {row['timestamp']} | {row['source_line']} | `{row['event_id']}` | {row['event_name']} | {target} |")
    lines += ["", "## Analyst assessment", "",
              f"{result['assume_role_count']} `AssumeRole` records appear. {result['s3_event_count']} S3 records include {result['s3_action_counts'].get('ListBuckets', 0)} `ListBuckets`, {result['s3_action_counts'].get('ListObjects', 0)} `ListObjects`, and {result['s3_action_counts'].get('GetObject', 0)} `GetObject` calls."]
    if result["s3_principal_consistent"]:
        lines.append(f"All S3 records agree on one assumed-role ARN, account, principal ID, session issuer ARN, and session creation time `{result['s3_session_creation']}`. {result['matching_instance_role_assume_count']} prior EC2-service STS role-assumption records match the full issuer ARN, session, account, and creation time; {result['other_role_assume_count']} name another role/session. These fields establish role/session context independently of the credential-ID comparison below.")
    else:
        lines.append(f"The S3 records have {result['s3_principal_count']} distinct ARN value(s), but the ARN, account, principal ID, or session issuer/creation fields do not support a single valid assumed-role/session chain. Review each principal separately.")
    key_join = result.get("credential_key_join")
    if key_join and key_join["all_s3_events_match_one_response_key"]:
        lines.append(f"An in-memory comparison found that all {key_join['s3_event_count']} S3 records use one access key ID matching the STS credential response at source line(s) {', '.join(map(str, key_join['matched_sts_response_source_lines']))}. No access key ID, token, or key hash is published. This supports credential continuity within this selected capture, but does not show how the CLI obtained the credentials or who operated it.")
    elif key_join:
        lines.append(f"Only {key_join['s3_events_matching_matched_sts_response']} of {key_join['s3_event_count']} S3 records have an access key ID matching a role/session-linked STS response in this capture. Do not claim a complete credential chain.")
    if result["s3_agent_families"] == ["aws-cli (Darwin user-agent)"]:
        lines.append("All S3 records carry an AWS CLI Darwin user-agent; this field alone does not establish how the CLI obtained credentials.")
    else:
        lines.append("S3 user-agent families: " + ", ".join(result["s3_agent_families"]) + ". Do not infer one client or credential path.")
    get_count = result["s3_action_counts"].get("GetObject", 0)
    if get_count:
        keys = ", ".join(f"`{key}`" for key in result["get_object_keys"])
        lines.append(f"The {get_count} `GetObject` records name {keys}. " +
                     ("None has an `errorCode`. " if result["get_object_no_error_code"] else "At least one has an `errorCode`. ") +
                     ("All have null `responseElements`. " if result["get_object_response_null"] else "Response fields are not uniformly null. ") +
                     "The export does not establish copied bytes or an off-account transfer.")
    else:
        lines.append("No `GetObject` record is present; this export does not support an object-access lead.")
    lines += ["",
              ("The same `sourceIPAddress` value occurs in IAM-user and assumed-role records, so it cannot distinguish the origin of the S3 activity in this export. " if result["shared_source_ip_between_iam_user_and_role"] else "The exported IAM-user and assumed-role source IPs do not overlap. ") +
              "An EC2 service assuming its instance role is not, by itself, proof of compromise. Verify instance profile ownership, role permissions, object access logs and any network or endpoint evidence before assigning intent.", "",
              "## Evidence handling and limits", "",
              f"The source contains {result['credential_response_records_excluded_from_export']} STS credential-response objects. The committed [safe event export](events.csv) excludes response bodies, session tokens, and access key IDs. It retains source line numbers and CloudTrail `eventID` references for reproduction. This is a selected public lab export with `@timestamp`, not a verified complete AWS account trail; event coverage, object contents, bytes, downstream destination, and authorization cannot be established here.", "",
              "For a permitted case, preserve authoritative CloudTrail data-event logs and S3 server access or request metrics, confirm the object version and request outcome, review instance telemetry and role credential use, and ask the account owner whether the CLI activity was approved. [AWS CloudTrail identity guidance](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) explains assumed-role ARN, account, principal ID, and session issuer fields; [AWS STS logging guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html) explains role-assumption request fields.", ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze a public captured AWS role/S3 sequence")
    parser.add_argument("--archive", type=Path, help="local pinned ZIP instead of a download")
    args = parser.parse_args()
    source = load_source(args.archive)
    credentials = sum(bool((event.get("responseElements") or {}).get("credentials")) for event in source)
    rows = safe_rows(source)
    result = assess(rows, credentials)
    result["credential_key_join"] = credential_key_join(source, result["matching_instance_role_assume_lines"])
    out = ROOT / "build"
    out.mkdir(parents=True, exist_ok=True)
    with (out / "events.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (out / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (out / "case.md").write_text(report(result, rows), encoding="utf-8")
    print(f"{len(rows)} events; {result['s3_event_count']} S3; {len(result['get_object_lines'])} GetObject; {credentials} credential responses excluded")


if __name__ == "__main__":
    main()
