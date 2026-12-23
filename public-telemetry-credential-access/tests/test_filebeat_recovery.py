import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from elastic_lab import ARCHIVE, add_controls, load_capture, project_events
from filebeat_recovery import OUTPUT, validate_recovery_evidence


class FilebeatRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = add_controls(project_events(load_capture(ARCHIVE)))
        cls.saved = json.loads((OUTPUT / "evidence.json").read_text(encoding="utf-8"))

    def test_saved_run_has_source_linked_delivery_and_checkpoint_evidence(self):
        validate_recovery_evidence(self.saved, self.rows)

    def test_missing_repeated_rejected_or_overwritten_documents_withdraw_claim(self):
        changed = copy.deepcopy(self.saved)
        changed["forwarded_actions"].pop()
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)
        changed = copy.deepcopy(self.saved)
        changed["forwarded_actions"][-1] = changed["forwarded_actions"][0]
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)
        for field, value in (("status", 409), ("operation", "delete")):
            changed = copy.deepcopy(self.saved)
            changed["forwarded_actions"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_recovery_evidence(changed, self.rows)
        changed = copy.deepcopy(self.saved)
        changed["all_document_versions"] = [1, 2]
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)

    def test_wrong_checkpoint_stop_or_changed_registry_rejects_clean_restart(self):
        for field in ("first_checkpoint", "final_checkpoint"):
            changed = copy.deepcopy(self.saved)
            changed[field]["committed_offset"] -= 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_recovery_evidence(changed, self.rows)
        for field, value in (("exit_code", 1), ("stopped_message_observed", False),
                             ("dedicated_console_scope_verified", False)):
            changed = copy.deepcopy(self.saved)
            changed["graceful_stops"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_recovery_evidence(changed, self.rows)
        changed = copy.deepcopy(self.saved)
        changed["same_registry_and_input_id_reused"] = False
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)

    def test_indexing_during_outage_or_no_quiet_window_rejects_sequence(self):
        for field, value in (("unavailable_responses", 0), ("indexed_documents_while_unavailable", 1),
                             ("delivered_after_gate_restored", 39)):
            changed = copy.deepcopy(self.saved)
            changed["outage"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_recovery_evidence(changed, self.rows)
        changed = copy.deepcopy(self.saved)
        changed["outage"]["queued_snapshot"]["output_events_acked"] = 1
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)
        changed = copy.deepcopy(self.saved)
        changed["unchanged_file_observation_seconds"] = 0
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)

    def test_changed_source_private_metadata_or_wrong_pair_withdraws_result(self):
        for field, value in (("index", "another-index"), ("query", "any where true")):
            changed = copy.deepcopy(self.saved)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_recovery_evidence(changed, self.rows)
        for field, value in (("session", {"id": "wrong-session"}),
                             ("log", {"file": {"path": "private-host-path"}})):
            changed = copy.deepcopy(self.saved)
            changed["valid_records"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_recovery_evidence(changed, self.rows)
        changed = copy.deepcopy(self.saved)
        changed["observed_pairs"] = [["L036", self.rows[-1]["event_record_id"]]]
        with self.assertRaises(ValueError):
            validate_recovery_evidence(changed, self.rows)


if __name__ == "__main__":
    unittest.main()
