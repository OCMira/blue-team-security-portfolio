import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from elastic_alert_validate import complete_hits
from elastic_case_workflow import (
    NOTES, page_rows, project_activity, project_attachment, validate_case,
    validate_context, validate_evidence,
)


class LocalCaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.evidence = json.loads((ROOT / "build" / "case_workflow" / "evidence.json").read_text(encoding="utf-8"))

    def test_saved_workflow_attaches_one_parent_and_keeps_source_statuses(self):
        validate_evidence(self.evidence)
        self.assertEqual(self.evidence["case"]["status"], "closed")
        self.assertEqual(self.evidence["statuses_before"], self.evidence["statuses_after"])
        self.assertEqual([row["status"] for row in self.evidence["activity"] if row["type"] == "status"], ["in-progress", "closed"])
        self.assertEqual(sum(row["type"] == "security.alert" for row in self.evidence["attachments"]), 1)
        self.assertEqual({row["content"] for row in self.evidence["attachments"] if row["type"] == "comment"}, set(NOTES))

    def test_case_guard_rejects_external_connector_sync_assignment_or_other_case(self):
        for change in ("title", "connector", "sync", "extract", "assignee"):
            case = copy.deepcopy(self.evidence["case"])
            if change == "title": case["title"] = "another case"
            if change == "connector": case["connector"]["type"] = ".jira"
            if change == "sync": case["settings"]["syncAlerts"] = True
            if change == "extract": case["settings"]["extractObservables"] = True
            if change == "assignee": case["assignees"] = [{"uid": "someone"}]
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_case(case)

    def test_building_block_or_wrong_rule_cannot_be_relabelled_as_parent(self):
        for change in ("parent", "rule", "index", "source"):
            context = copy.deepcopy(self.evidence["context"])
            if change == "parent": context["parent_alert_id"] = next(value for value in self.evidence["statuses_after"] if value != context["parent_alert_id"])
            if change == "rule": context["rule_uuid"] = "another-rule"
            if change == "index": context["parent_alert_index"] = "another-index"
            if change == "source": context["source_pair"] = ["L017", "L036"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_context(context)

    def test_incomplete_pages_and_failed_searches_are_not_completion(self):
        self.assertEqual(page_rows({"total": 0, "data": []}, "data"), [])
        for response in ({"total": 0}, {"total": 2, "data": [{}]}):
            with self.assertRaises(ValueError): page_rows(response, "data")
        response = {"hits": {"total": {"relation": "eq", "value": 0}, "hits": []}}
        for key, value in (("timed_out", True), ("_shards", {"failed": 1})):
            changed = copy.deepcopy(response); changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): complete_hits(changed)

    def test_public_projection_omits_creator_profile_and_unrelated_payload(self):
        raw_attachment = {"id": "note", "type": "comment", "owner": "securitySolution", "created_at": "2026-12-23T00:00:00Z",
                          "created_by": {"email": "private@example.invalid", "profile_uid": "private-profile"},
                          "data": {"content": NOTES[0]}, "unknown_secret": "must not export"}
        projected = project_attachment(raw_attachment)
        self.assertEqual(set(projected), {"id", "type", "owner", "created_at", "content"})
        raw_activity = {"total": 1, "userActions": [{"type": "status", "action": "update", "created_at": "2026-12-23T00:00:00Z",
            "payload": {"status": "closed", "private_profile": "private"}, "created_by": {"email": "private@example.invalid"}}]}
        self.assertEqual(set(project_activity(raw_activity)[0]), {"type", "action", "created_at", "status"})

    def test_changed_attachment_note_history_status_or_private_export_rejects_claim(self):
        for change in ("attachment", "note", "history", "initial_status", "source_status", "profile", "pushed"):
            evidence = copy.deepcopy(self.evidence)
            if change == "attachment":
                next(row for row in evidence["attachments"] if row["type"] == "security.alert")["metadata"]["index"] = ["wrong-index"]
            if change == "note":
                next(row for row in evidence["attachments"] if row["type"] == "comment")["content"] = "production incident resolved"
            if change == "history": evidence["activity"] = [row for row in evidence["activity"] if row.get("status") != "in-progress"]
            if change == "initial_status": next(row for row in evidence["activity"] if row["type"] == "create_case")["initial_status"] = "closed"
            if change == "source_status": evidence["statuses_after"][evidence["context"]["parent_alert_id"]] = "closed"
            if change == "profile": evidence["case"]["created_by"] = {"email": "private@example.invalid"}
            if change == "pushed": evidence["activity"].append({"type": "pushed", "action": "push_to_service", "created_at": "2026-12-24T00:00:00Z"})
            with self.subTest(change=change), self.assertRaises(ValueError): validate_evidence(evidence)


if __name__ == "__main__":
    unittest.main()
