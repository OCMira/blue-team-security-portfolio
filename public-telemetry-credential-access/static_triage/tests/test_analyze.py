import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import yara
from analyze import ROOT, RULES, harmless_controls, validate_evidence


class StaticTriageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = json.loads((ROOT / "build/evidence.json").read_text(encoding="utf-8"))

    def test_saved_metadata_retains_provenance_and_actual_rule_observation(self):
        validate_evidence(self.saved)

    def test_wrong_package_binary_signature_or_publisher_withdraws_control_claim(self):
        for container, field, value in (("source", "binary_sha256", "0" * 64),
                                       ("signature_observation", "status", "UnknownError"),
                                       ("signature_observation", "signer_common_name", "Different Publisher"),
                                       ("signature_observation", "file_sha256", "0" * 64)):
            changed = copy.deepcopy(self.saved)
            changed[container][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_evidence(changed)
        changed = copy.deepcopy(self.saved)
        changed["source"]["archive"]["sha512"] = "0" * 128
        with self.assertRaises(ValueError):
            validate_evidence(changed)

    def test_string_presence_cannot_be_relabelled_as_an_import(self):
        changed = copy.deepcopy(self.saved)
        row = next(x for x in changed["selected_strings"] if x["value"] == "WriteProcessMemory")
        self.assertTrue(row["present"])
        self.assertFalse(row["in_selected_import_table"])
        row["in_selected_import_table"] = True
        with self.assertRaises(ValueError):
            validate_evidence(changed)

    def test_extra_private_fields_and_invalid_string_offsets_are_rejected(self):
        changed = copy.deepcopy(self.saved)
        changed["local_file_path"] = "private-host-path"
        with self.assertRaises(ValueError):
            validate_evidence(changed)
        changed = copy.deepcopy(self.saved)
        changed["selected_strings"][0]["adjacent_raw_string"] = "unreviewed-data"
        with self.assertRaises(ValueError):
            validate_evidence(changed)
        changed = copy.deepcopy(self.saved)
        changed["selected_strings"][0]["first_file_offset"] = -1
        with self.assertRaises(ValueError):
            validate_evidence(changed)

    def test_changed_rule_result_or_control_bytes_cannot_preserve_pass(self):
        for field, value in (("vendor_file_observed_rules", []), ("rules_sha256", "0" * 64)):
            changed = copy.deepcopy(self.saved)
            changed["yara"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_evidence(changed)
        for field, value in (("observed_rules", ["Demo_Common_Memory_API_Strings"]),
                             ("sha256", "0" * 64), ("provenance", "captured malware")):
            changed = copy.deepcopy(self.saved)
            changed["yara"]["controls"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_evidence(changed)

    def test_unsupported_malware_execution_or_build_date_claim_is_rejected(self):
        for field, value in (("malware_verdict", "malicious"), ("production_detection_proposed", True),
                             ("target_executed_in_this_stage", True), ("uploaded_to_external_scanners", True)):
            changed = copy.deepcopy(self.saved)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_evidence(changed)
        changed = copy.deepcopy(self.saved)
        changed["pe"]["header_timestamp_raw"] = 12345
        with self.assertRaises(ValueError):
            validate_evidence(changed)

    def test_actual_yara_engine_rejects_harmless_text_and_mz_only_controls(self):
        rules = yara.compile(filepath=str(RULES), includes=False, error_on_warning=True)
        for ref, (_, data) in harmless_controls(b"").items():
            if ref == "captured_header_prefix_4096":
                continue  # Raw vendor bytes are intentionally absent from CI.
            with self.subTest(control=ref):
                self.assertEqual(rules.match(data=data, timeout=10), [])


if __name__ == "__main__":
    unittest.main()
