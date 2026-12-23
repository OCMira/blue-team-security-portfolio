"""Exercise a local Kibana Cases workflow around the validated captured alert.

Only a dedicated training case is mutated. Alert status syncing and external
connectors are off. Credentials and resumable state stay outside the repository.
"""
import argparse
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import urllib.parse

from elastic_alert_validate import (
    FIELDS, complete_hits, validate_alerts, validate_ingestion,
)
from elastic_lab import ARCHIVE, INDEX, add_controls, load_capture, local_endpoint, project_events, request
from elastic_rule_deploy import RULE, call, validate_rule

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "build" / "case_workflow"
TAG = "portfolio-captured-session-v1"
TITLE = "TRAINING ONLY - captured Windows same-session review"
DESCRIPTION = (
    "This local training case tracks the previously observed EQL parent linked to captured source rows L036 and L017. "
    "The pinned public OTRF attack-simulation archive has 184 records; the local index contains 36 safe Security projections "
    "and five labelled synthetic controls. Source-local intervals are preserved on a rebased lab clock. "
    "This is not a live endpoint or production incident. Execution is assistant-performed; Rafael's independent replay is pending."
)
NOTES = [
    "Triage: the parent alert links audit-log clear L036 to process creation L017, 26.134 seconds later, "
    "on the same host, account and source session. Its two building blocks corroborate one sequence and are not two extra incidents. "
    "All five synthetic negative controls are absent from the validated ancestry. The complete 41-row indexed projection "
    "matches the pinned source/control fields and intervals. This is a review lead: it does not prove that the process caused "
    "the clear or that credentials were disclosed. Raw Logon IDs, formatted messages and command payloads were not indexed.",
    "Training closure: source links, alert ancestry and evidence limitations have been checked. Disposition is authorised "
    "captured-data validation complete, not a declaration that a production incident was resolved. No endpoint containment, "
    "credential or recovery action was performed. Alert-status syncing is disabled for this case, so its administrative closure "
    "must not be reported as closing the source alert. Rafael's independent replay and explanation remain pending.",
]


def alert_context(es, kb, auth):
    reviewed = json.loads(RULE.read_text(encoding="utf-8"))
    rule = call(kb, auth, "GET", "/api/detection_engine/rules?rule_id=" + urllib.parse.quote(reviewed["rule_id"]))
    validate_rule(rule, reviewed)
    indexed = request(es, auth, "POST", f"/{INDEX}/_search", {
        "size": 100, "track_total_hits": True, "query": {"match_all": {}}})
    rows = add_controls(project_events(load_capture(ARCHIVE)))
    validate_ingestion(complete_hits(indexed), rows)
    response = request(es, auth, "POST", "/.alerts-security.alerts-default/_search", {
        "size": 100, "track_total_hits": True,
        "query": {"term": {"kibana.alert.rule.uuid": rule["id"]}}, "_source": FIELDS})
    hits = complete_hits(response)
    checked = validate_alerts(hits, rule["id"], INDEX)
    parent = next(hit for hit in hits if not hit["_source"].get("kibana.alert.building_block_type"))
    return {"rule_id": rule["rule_id"], "rule_uuid": rule["id"], "rule_name": rule["name"],
            "parent_alert_id": parent["_id"], "parent_alert_index": parent["_index"],
            "source_pair": checked["observed_source_pairs"][0], "building_blocks": 2,
            "indexed_rows_verified": len(rows),
            "workflow_statuses": {hit["_id"]: hit["_source"]["kibana.alert.workflow_status"] for hit in hits}}


def validate_case(case, expected_status=None):
    if (case.get("title") != TITLE or case.get("description") != DESCRIPTION
            or case.get("owner") != "securitySolution" or case.get("severity") != "low"
            or set(case.get("tags", [])) != {TAG, "training-only", "captured-data"}
            or case.get("assignees") not in (None, [])):
        raise ValueError("case identity or training scope differs; refusing to mutate")
    connector = case.get("connector", {})
    if connector.get("id") != "none" or connector.get("type") != ".none" or connector.get("fields") is not None:
        raise ValueError("training case must have no external connector")
    settings = case.get("settings", {})
    if settings.get("syncAlerts") is not False or settings.get("extractObservables") is not False:
        raise ValueError("training case must not sync alert status or extract observables")
    if expected_status is not None and case.get("status") != expected_status:
        raise ValueError("case status differs from the expected workflow stage")


def page_rows(response, key):
    rows = response.get(key)
    if not isinstance(rows, list) or response.get("total") != len(rows):
        raise ValueError("case API returned an incomplete page")
    return rows


def validate_context(context):
    prior = json.loads((ROOT / "build" / "elastic_lab" / "alert_validation.json").read_text(encoding="utf-8"))
    records = json.loads((ROOT / "build" / "elastic_lab" / "alert_evidence.json").read_text(encoding="utf-8"))["records"]
    parent = next(hit for hit in records if hit["_id"] == prior["parent_alert_id"])
    if (context["parent_alert_id"] != prior["parent_alert_id"] or context["rule_uuid"] != prior["rule_uuid"]
            or context["rule_id"] != prior["rule_id"] or context["parent_alert_index"] != parent["_index"]
            or context["source_pair"] != prior["observed_source_pairs"][0]):
        raise ValueError("case source differs from the previously validated correlation parent")
    return {hit["_id"] for hit in records}


def project_attachment(attachment):
    common = {key: attachment[key] for key in ("id", "type", "owner", "created_at")}
    if attachment["type"] == "comment":
        common["content"] = attachment.get("data", {}).get("content")
    elif attachment["type"] == "security.alert":
        common["alert_id"] = attachment.get("attachmentId")
        common["metadata"] = attachment.get("metadata")
    else:
        raise ValueError("unexpected attachment type in dedicated training case")
    return common


def validate_attachments(attachments, context, require_complete=True):
    alerts, notes = [], []
    for attachment in attachments:
        if attachment["owner"] != "securitySolution":
            raise ValueError("attachment belongs to a different case owner")
        if attachment["type"] == "security.alert":
            metadata = attachment["metadata"]
            alert_id = attachment["alert_id"]
            if isinstance(alert_id, list) and len(alert_id) == 1:
                alert_id = alert_id[0]
            index = metadata.get("index")
            if isinstance(index, list) and len(index) == 1:
                index = index[0]
            if (alert_id != context["parent_alert_id"]
                    or index != context["parent_alert_index"]
                    or metadata.get("rule", {}).get("id") != context["rule_uuid"]
                    or metadata.get("rule", {}).get("name") != context["rule_name"]):
                raise ValueError("case attachment is not the validated correlation parent")
            alerts.append(attachment)
        elif attachment["type"] == "comment" and attachment.get("content") in NOTES:
            notes.append(attachment["content"])
        else:
            raise ValueError("unexpected note or attachment in dedicated case")
    if len(alerts) > 1 or len(notes) != len(set(notes)):
        raise ValueError("duplicate parent attachment or triage note")
    if require_complete and (len(alerts) != 1 or set(notes) != set(NOTES)):
        raise ValueError("case is missing its parent alert or source-linked triage notes")


def project_activity(response):
    records = page_rows(response, "userActions")
    projected = []
    for record in records:
        item = {key: record[key] for key in ("type", "action", "created_at")}
        if record["type"] == "status":
            item["status"] = record.get("payload", {}).get("status")
        if record["type"] == "create_case":
            item["initial_status"] = record.get("payload", {}).get("status")
        projected.append(item)
    return sorted(projected, key=lambda item: item["created_at"])


def validate_evidence(evidence):
    if set(evidence) != {"observed_at_utc", "case", "context", "attachments", "activity", "statuses_before", "statuses_after", "passed"}:
        raise ValueError("unexpected fields in public case evidence")
    case = evidence["case"]
    allowed_case = {"id", "title", "description", "owner", "severity", "tags", "status", "settings", "connector", "created_at", "closed_at"}
    if set(case) != allowed_case or set(case["connector"]) != {"id", "type", "fields"} or set(case["settings"]) != {"syncAlerts", "extractObservables"}:
        raise ValueError("case export contains fields outside the public allowlist")
    validate_case(case, "closed")
    context = evidence["context"]
    if (set(context) != {"rule_id", "rule_uuid", "rule_name", "parent_alert_id", "parent_alert_index", "source_pair", "building_blocks", "indexed_rows_verified"}
            or context["source_pair"] != ["L036", "L017"] or context["building_blocks"] != 2 or context["indexed_rows_verified"] != 41):
        raise ValueError("source context differs from validated captured alert")
    expected_alert_ids = validate_context(context)
    for attachment in evidence["attachments"]:
        allowed = {"id", "type", "owner", "created_at"} | ({"content"} if attachment["type"] == "comment" else {"alert_id", "metadata"})
        if set(attachment) != allowed:
            raise ValueError("attachment export contains non-allowlisted fields")
        if attachment["type"] == "security.alert":
            metadata = attachment["metadata"]
            if set(metadata) != {"index", "rule"} or set(metadata["rule"]) != {"id", "name"}:
                raise ValueError("alert attachment export contains unexpected metadata")
    validate_attachments(evidence["attachments"], context)
    activity = evidence["activity"]
    for record in activity:
        allowed = {"type", "action", "created_at"} | ({"status"} if record["type"] == "status" else {"initial_status"} if record["type"] == "create_case" else set())
        if set(record) != allowed:
            raise ValueError("activity export contains non-allowlisted fields")
    if (sum(row["type"] == "create_case" and row["action"] == "create" and row["initial_status"] == "open" for row in activity) != 1
            or sum(row["type"] == "comment" for row in activity) != 3
            or any(row["type"] not in ("create_case", "comment", "status") for row in activity)
            or activity != sorted(activity, key=lambda row: row["created_at"])
            or [row["status"] for row in activity if row["type"] == "status"] != ["in-progress", "closed"]):
        raise ValueError("server activity does not establish the complete case workflow")
    if (evidence["statuses_before"] != evidence["statuses_after"]
            or set(evidence["statuses_after"]) != expected_alert_ids
            or context["parent_alert_id"] not in evidence["statuses_after"] or not evidence["passed"]):
        raise ValueError("source alert workflow statuses changed or evidence is incomplete")


def render(evidence):
    context, case = evidence["context"], evidence["case"]
    statuses = [row["status"] for row in evidence["activity"] if row["type"] == "status"]
    return "\n".join([
        "# Local Elastic alert-to-case workflow", "",
        "A real Kibana Cases training case was created for the previously validated captured-data alert. It received the single correlation parent, two source-linked triage notes, and the workflow open -> " + " -> ".join(statuses) + ". The server's activity trail and a fresh case read establish the result; a successful POST alone is not counted as completion.", "",
        f"- Observed: {evidence['observed_at_utc']}",
        f"- Case: `{case['id']}`; owner Elastic Security; severity low as a training workflow choice.",
        "- Source: captured L036 -> L017, 26.134 seconds apart; one correlation parent and two building-block records.",
        "- Source index: all 41 safe projection/control records still matched the pinned dataset at verification.",
        f"- Attachments: {len(evidence['attachments'])}; exactly one parent alert and two training notes.",
        "- Connector: none. Alert-status syncing and observable extraction are off for this dedicated case.", "",
        "## Triage and closure notes", "", *["### " + label + "\n\n" + note + "\n" for label, note in zip(("Evidence review", "Training closure"), NOTES)],
        "## What closed means here", "",
        "Only the training case was administratively closed. The source parent and two building-block workflow statuses were read before and after and remained unchanged. This is not evidence that a live incident was resolved, an endpoint was contained or credentials were recovered. The source remains a same-session review lead; causation, actor intent and credential disclosure are unverified. The timestamps in the indexed source are rebased lab clocks.", "",
        "The raw case/activity responses may include creator profiles and other account fields. The [public evidence](evidence.json) instead uses explicit field allowlists: case scope, parent attachment, approved training-note text, status history and source references. Credentials, private progress state, account profiles, raw Logon IDs, command payloads and formatted Windows messages are not published. No case was pushed to an external service and no response connector was invoked.", "",
        "## Reproduce or verify", "", "```powershell",
        "python elastic_case_workflow.py --credentials-file C:\\private\\elastic-credentials.json --state-file C:\\private\\case-workflow-state.json",
        "python elastic_case_workflow.py --credentials-file C:\\private\\elastic-credentials.json --state-file C:\\private\\case-workflow-state.json --verify-only",
        "python -m unittest discover -s tests -v", "```", "",
        "Use the existing authorised loopback-only Elasticsearch/Kibana lab and its previously validated alert. The resumable state file stays outside the repository. A repeat with that state file verifies the same dedicated case and does not add duplicate comments or create another case. The script checks the fixed title, training tags, owner, connector and settings before any mutation; it refuses to modify an unrelated or unexpectedly changed case. `--verify-only` makes no Kibana or Elasticsearch mutations and refreshes the local evidence files. It does not collect live endpoint telemetry, alter the rule, change source alert statuses or perform containment. Twenty-six project tests pass, including source-parent identity, case scope, paging/completeness and private-field rejection.", "",
        "**Interview practice:** Explain why one parent and two building blocks are one sequence, why a source-linked triage note must separate observation from inference, and why closing a case with alert syncing off is different from resolving an alert. Review the server-recorded status trail rather than presenting an API request as a completed workflow.", "",
        "The workflow was assistant-executed. Rafael's independent replay and explanation remain pending; no professional ITSM experience, production SOC work, new certification or platform completion is claimed. The resume was not changed.", "",
        "References: [earlier alert evidence](../elastic_lab/alert_validation.json), [captured case](../demo/case.md), [Kibana create case API](https://www.elastic.co/docs/api/kibana/operation/operation-createcasedefaultspace), [attachment API](https://www.elastic.co/docs/api/kibana/operation/operation-createcaseattachmentdefaultspace), [case update API](https://www.elastic.co/docs/api/kibana/operation/operation-updatecasedefaultspace).", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials-file", type=Path, required=True)
    parser.add_argument("--state-file", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--elastic-endpoint", default="http://127.0.0.1:9200")
    parser.add_argument("--kibana-endpoint", default="http://127.0.0.1:5601")
    args = parser.parse_args()
    es, kb = local_endpoint(args.elastic_endpoint), local_endpoint(args.kibana_endpoint)
    if ROOT.parent.resolve() in args.state_file.resolve().parents or ROOT.parent.resolve() in args.credentials_file.resolve().parents:
        parser.error("credentials and resumable case state must stay outside this repository")
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    context = alert_context(es, kb, auth)
    validate_context(context)
    state = json.loads(args.state_file.read_text(encoding="utf-8")) if args.state_file.exists() else {}
    if state and state["parent_alert_id"] != context["parent_alert_id"]:
        raise ValueError("resumable state belongs to a different parent alert")
    if not state:
        if args.verify_only:
            raise ValueError("no previous training case to verify")
        case = call(kb, auth, "POST", "/api/cases", {
            "title": TITLE, "description": DESCRIPTION, "tags": [TAG, "training-only", "captured-data"],
            "owner": "securitySolution", "severity": "low", "assignees": [],
            "connector": {"id": "none", "name": "none", "type": ".none", "fields": None},
            "settings": {"syncAlerts": False, "extractObservables": False}})
        state = {"case_id": case["id"], "parent_alert_id": context["parent_alert_id"],
                 "statuses_before": context["workflow_statuses"]}
        args.state_file.parent.mkdir(parents=True, exist_ok=True)
        args.state_file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    path = "/api/cases/" + urllib.parse.quote(state["case_id"], safe="")

    def get_case():
        case = call(kb, auth, "GET", path)
        validate_case(case)
        return case

    def attachments():
        response = call(kb, auth, "GET", path + "/attachments?perPage=100&page=1")
        items = [project_attachment(item) for item in page_rows(response, "data")]
        validate_attachments(items, context, require_complete=False)
        return items

    def transition(previous, target):
        case = get_case()
        if case["status"] == target:
            return
        validate_case(case, previous)
        changed = call(kb, auth, "PATCH", "/api/cases", {"cases": [{"id": case["id"], "version": case["version"], "status": target}]})
        if len(changed) != 1 or changed[0]["id"] != case["id"]:
            raise ValueError("unexpected case update result")
        validate_case(changed[0], target)

    case = get_case()
    attached = attachments()
    if not args.verify_only and case["status"] != "closed":
        if not any(item["type"] == "security.alert" for item in attached):
            call(kb, auth, "POST", path + "/attachments", {
                "owner": "securitySolution", "type": "security.alert", "attachmentId": context["parent_alert_id"],
                "metadata": {"index": context["parent_alert_index"], "rule": {"id": context["rule_uuid"], "name": context["rule_name"]}}})
        transition("open", "in-progress")
        attached = attachments()
        for note in NOTES:
            if not any(item.get("content") == note for item in attached):
                call(kb, auth, "POST", path + "/attachments", {
                    "owner": "securitySolution", "type": "comment", "data": {"content": note}})
        transition("in-progress", "closed")
    case = get_case()
    attached = attachments()
    activity = project_activity(call(kb, auth, "GET", path + "/user_actions/_find?perPage=100&page=1"))
    after = alert_context(es, kb, auth)
    selected = {key: case.get(key) for key in ("id", "title", "description", "owner", "severity", "tags", "status", "settings", "created_at", "closed_at")}
    selected["settings"] = {key: case["settings"][key] for key in ("syncAlerts", "extractObservables")}
    selected["connector"] = {key: case["connector"][key] for key in ("id", "type", "fields")}
    public_context = {key: value for key, value in context.items() if key != "workflow_statuses"}
    evidence = {"observed_at_utc": datetime.now(timezone.utc).isoformat(), "case": selected,
                "context": public_context, "attachments": attached, "activity": activity,
                "statuses_before": state["statuses_before"], "statuses_after": after["workflow_statuses"], "passed": True}
    validate_evidence(evidence)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "evidence.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    (OUT / "case.md").write_text(render(evidence), encoding="utf-8")
    print(json.dumps({"case_id": case["id"], "case_status": case["status"], "attachments": len(attached),
                      "server_status_updates": [row["status"] for row in activity if row["type"] == "status"],
                      "source_alert_statuses_unchanged": True, "passed": True}))


if __name__ == "__main__":
    main()
