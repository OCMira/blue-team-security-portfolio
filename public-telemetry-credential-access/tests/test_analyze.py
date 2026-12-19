import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyze import ARCHIVE, analyze, load_capture, report


class PublicTelemetryTests(unittest.TestCase):
    def test_exact_evidence_chain_and_unmatched_access_events(self):
        result = analyze(load_capture())
        self.assertEqual(result["records_reviewed"], 184)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["evidence_ids"], ["R017", "R107", "R075", "R076", "R074"])
        self.assertEqual(result["findings"][0]["security_ids"], ["R017"])
        self.assertEqual(result["findings"][0]["access_ids"], ["R074", "R076"])
        self.assertEqual(result["findings"][0]["lsass_target_pid"], "756")
        self.assertEqual(result["findings"][0]["parent_creation_ids"], [])
        self.assertEqual(len(result["findings"][0]["parent_support_ids"]), 25)
        self.assertIn("comsvcs.dll", result["findings"][0]["access_details"][0]["trace_modules"])
        self.assertEqual(result["findings"][0]["access_details"][0]["granted_access"], "0x1fffff")
        self.assertEqual(result["findings"][0]["security_access_pairs"], [
            {"sysmon_access_id": "R074", "request_id": "R006", "use_ids": ["R005"],
             "handle_id": "0x170", "requested_mask": "0x1fffff"},
            {"sysmon_access_id": "R076", "request_id": "R009", "use_ids": ["R003"],
             "handle_id": "0x160", "requested_mask": "0x1410"},
        ])
        self.assertEqual(result["findings"][0]["audit_session_pairs"], [
            {"security_process_id": "R017", "request_id": "R006", "use_ids": ["R005"]},
            {"security_process_id": "R017", "request_id": "R009", "use_ids": ["R003"]},
        ])
        offsets = result["findings"][0]["core_sysmon_clock_offsets"]
        self.assertEqual({item["source_id"] for item in offsets}, {"R074", "R075", "R076", "R107"})
        self.assertTrue(all(57599.9 < item["utc_minus_timecreated_seconds"] < 57600.1 for item in offsets))
        self.assertEqual(result["other_process_access_events"], 66)
        self.assertEqual(result["security_log_clear_context_ids"], ["R036"])
        self.assertEqual(result["findings"][0]["log_clear_session_links"], [{
            "log_clear_id": "R036", "security_process_id": "R017", "seconds_before_process": 26.134,
            "matched_on": ["host", "account", "domain", "logon ID", "0-60 s source-local window"]}])
        self.assertGreater(result["clock_mismatch_count"], 0)

    def test_log_clear_session_claim_withdraws_when_actor_or_time_changes(self):
        for row, field, value in ((36, "Hostname", "OTHER-HOST"),
                                  (36, "TimeCreated", "2020-10-18 07:48:00.000"),
                                  (36, "Message", "The audit log was cleared; Subject unavailable"),
                                  (36, "Message", None),
                                  (17, "SubjectUserName", "different-user"),
                                  (17, "SubjectDomainName", "OTHER-DOMAIN"),
                                  (17, "SubjectLogonId", "0xdead")):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == row)[field] = value
            result = analyze(changed)
            with self.subTest(row=row, field=field):
                self.assertEqual(result["findings"][0]["log_clear_session_links"], [])
                self.assertIn("No same-session link", report(result, changed))
                self.assertNotIn("shared logon-session review lead", report(result, changed))

    def test_handle_audit_session_link_requires_process_creator_identity(self):
        for field, value in (("SubjectLogonId", "0xdead"),
                             ("SubjectUserName", "other-user"),
                             ("SubjectDomainName", "OTHER-DOMAIN")):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == 17)[field] = value
            result = analyze(changed)
            with self.subTest(field=field):
                self.assertEqual(result["findings"][0]["audit_session_pairs"], [])
                self.assertNotIn("extends the same-session observation", report(result, changed))
        changed = copy.deepcopy(load_capture())
        next(item for item in changed if item["source_row"] == 5)["SubjectUserName"] = "other-user"
        result = analyze(changed)
        self.assertEqual([pair["request_id"] for pair in result["findings"][0]["audit_session_pairs"]], ["R009"])

    def test_dump_file_or_process_guid_mismatch_breaks_chain(self):
        records = load_capture()
        missing_file = [item for item in records if item["source_row"] != 75]
        self.assertEqual(analyze(missing_file)["findings"], [])
        changed = copy.deepcopy(records)
        next(item for item in changed if item["source_row"] == 107)["ProcessGuid"] = "different-guid"
        self.assertEqual(analyze(changed)["findings"], [])

    def test_reused_pid_or_wrong_host_does_not_link_security_record(self):
        for field, value in (("Hostname", "OTHER-HOST"), ("CommandLine", "unrelated process"),
                             ("TimeCreated", "2020-10-18 08:50:05.910"), ("NewProcessName", "C:\\Other.exe")):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == 17)[field] = value
            evidence = analyze(changed)["findings"][0]["evidence_ids"]
            self.assertNotIn("R017", evidence, field)
            self.assertEqual(analyze(changed)["findings"][0]["security_ids"], [])
            self.assertIn("No independent Security 4688 record", report(analyze(changed), changed))

    def test_cross_host_access_and_file_do_not_link(self):
        changed = copy.deepcopy(load_capture())
        for item in changed:
            if item["source_row"] in {74, 76, 75}:
                item["Hostname"] = "OTHER-HOST"
        self.assertEqual(analyze(changed)["findings"], [])

    def test_wrong_channel_source_pid_or_file_image_cannot_complete_chain(self):
        for row, field, value in ((74, "Channel", "Security"),
                                  (76, "SourceProcessId", 9999),
                                  (75, "Channel", "Security"),
                                  (75, "Image", "C:\\Other.exe")):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == row)[field] = value
            findings = analyze(changed)["findings"]
            if row == 75:
                self.assertEqual(findings, [], f"{row} {field}")
            else:
                self.assertEqual(len(findings), 1, f"{row} {field}")
                self.assertNotIn(f"R{row:03d}", findings[0]["access_ids"])

    def test_conflicting_or_missing_lsass_identity_blocks_candidate(self):
        for field, value in (("TargetProcessGUID", "different-guid"),
                             ("TargetProcessGUID", None),
                             ("TargetProcessId", 9999),
                             ("TargetProcessId", None)):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == 76)[field] = value
            self.assertEqual(analyze(changed)["findings"], [], field)

    def test_non_sysmon_process_access_does_not_change_sysmon_count(self):
        changed = copy.deepcopy(load_capture())
        injected = copy.deepcopy(next(item for item in changed if item["source_row"] == 74))
        injected["source_row"] = 185
        injected["Channel"] = "Security"
        changed.append(injected)
        self.assertEqual(analyze(changed)["other_process_access_events"], 66)

    def test_security_handle_request_requires_process_object_and_matching_mask(self):
        for field, value in (("ProcessId", "0x9999"), ("Hostname", "OTHER-HOST"),
                             ("ObjectName", "\\Device\\HarddiskVolume2\\Windows\\System32\\other.exe"),
                             ("AccessMask", "0xdead")):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == 6)[field] = value
            pairs = analyze(changed)["findings"][0]["security_access_pairs"]
            self.assertEqual([pair["request_id"] for pair in pairs], ["R009"], field)

    def test_security_handle_use_requires_same_handle_and_actor(self):
        for field, value in (("HandleId", "0xffff"), ("SubjectLogonId", "0xffff"),
                             ("ProcessName", "C:\\Other.exe")):
            changed = copy.deepcopy(load_capture())
            next(item for item in changed if item["source_row"] == 5)[field] = value
            pairs = analyze(changed)["findings"][0]["security_access_pairs"]
            self.assertEqual(pairs[0]["request_id"], "R006")
            self.assertEqual(pairs[0]["use_ids"], [], field)

    def test_report_clock_range_changes_with_source_clock(self):
        changed = copy.deepcopy(load_capture())
        process = next(item for item in changed if item["source_row"] == 107)
        process["UtcTime"] = process["TimeCreated"]
        rendered = report(analyze(changed), changed)
        self.assertIn("ranges from 0.000 to 57599.969 seconds", rendered)
        self.assertIn("not assigned to a timezone", rendered)

    def test_archive_integrity_checked_before_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "changed.zip"
            target.write_bytes(ARCHIVE.read_bytes() + b"changed")
            with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
                load_capture(target)


if __name__ == "__main__":
    unittest.main()
