"""Static-only review of one pinned vendor Filebeat binary and harmless controls.

No target binary is executed, modified, uploaded or copied into this repository.
Public output contains only explicitly selected metadata and known API strings.
The Windows trust observation is captured separately with capture_signature.ps1.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import mmap
from pathlib import Path
import sys
import zipfile

import pefile
import yara

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent
sys.path.insert(0, str(PROJECT))
from filebeat_ingestion import ARCHIVE_BYTES, ARCHIVE_NAME, DOWNLOAD_URL, SHA512, vendor_receipt  # noqa: E402

BINARY_SHA256 = "d2fbc7f958c5b7bb9bb27bc76a6bdc8c936037dc8919dae7b7aabf055563f9e4"
BINARY_BYTES = 186571040
PREFIX_SHA256 = "b232741b18583b5d591c1105a07270da830bcdde446e8583c27993dcb649b1a8"
RULES = ROOT / "rules.yar"
RULE_NAMES = ["Demo_Common_Memory_API_Strings", "Scoped_Filebeat_Build_Fingerprint"]
API_NAMES = ["VirtualAlloc", "VirtualProtect", "CreateThread", "WriteProcessMemory", "CreateRemoteThread"]
FINGERPRINT_STRINGS = ["github.com/elastic/beats/v7/filebeat", "input.filestream"]
EXPECTED_PRESENT = set(API_NAMES[:-1] + FINGERPRINT_STRINGS)
EXPECTED_IMPORTED = {"CreateThread", "VirtualAlloc"}
SIGNATURE_KEYS = {"observed_at_utc", "method", "file_sha256", "file_bytes", "status",
                  "signature_type", "signer_common_name", "timestamp_present"}


def digest_stream(stream) -> str:
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def validate_signature(signature: dict) -> None:
    if set(signature) != SIGNATURE_KEYS:
        raise ValueError("signature observation contains an unexpected field")
    if (signature["file_sha256"] != BINARY_SHA256 or signature["file_bytes"] != BINARY_BYTES
            or signature["method"] != "Windows Get-AuthenticodeSignature"
            or signature["status"] != "Valid" or signature["signature_type"] != "Authenticode"
            or signature["signer_common_name"] != "Elasticsearch, Inc."
            or signature["timestamp_present"] is not True):
        raise ValueError("observation does not support the pinned signed-vendor control")
    if datetime.fromisoformat(signature["observed_at_utc"].replace("Z", "+00:00")).utcoffset() is None:
        raise ValueError("signature observation needs an offset-aware time")


def verify_source(binary: Path, archive: Path, sidecar: Path) -> dict:
    receipt = vendor_receipt(archive, sidecar)
    if binary.stat().st_size != BINARY_BYTES:
        raise ValueError("binary size differs from the reviewed artifact")
    with binary.open("rb") as stream:
        binary_hash = digest_stream(stream)
    with zipfile.ZipFile(archive) as zipped:
        with zipped.open(ARCHIVE_NAME.removesuffix(".zip") + "/filebeat.exe") as stream:
            archive_entry_hash = digest_stream(stream)
    if binary_hash != BINARY_SHA256 or archive_entry_hash != binary_hash:
        raise ValueError("binary does not match both the pinned hash and verified vendor ZIP")
    return {"archive": receipt, "binary_sha256": binary_hash, "binary_bytes": BINARY_BYTES,
            "binary_matches_archive_member": True}


def pe_metadata(binary: Path) -> dict:
    image = pefile.PE(str(binary), fast_load=True)
    try:
        image.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        entries = getattr(image, "DIRECTORY_ENTRY_IMPORT", [])
        imported = {item.name.decode("ascii") for entry in entries for item in entry.imports if item.name}
        selected = sorted(imported & set(API_NAMES))
        return {"machine": hex(image.FILE_HEADER.Machine), "optional_header_magic": hex(image.OPTIONAL_HEADER.Magic),
                "subsystem": image.OPTIONAL_HEADER.Subsystem, "header_timestamp_raw": image.FILE_HEADER.TimeDateStamp,
                "section_count": len(image.sections), "imported_dll_count": len(entries),
                "imported_symbol_count": sum(len(entry.imports) for entry in entries),
                "imported_dll_names": sorted(entry.dll.decode("ascii") for entry in entries),
                "selected_imported_apis": selected,
                "certificate_directory_bytes": image.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size,
                "sections": [{"name": section.Name.rstrip(b"\0").decode("ascii"),
                    "raw_bytes": section.SizeOfRawData, "virtual_bytes": section.Misc_VirtualSize,
                    "executable": bool(section.Characteristics & 0x20000000),
                    "writable": bool(section.Characteristics & 0x80000000)} for section in image.sections]}
    finally:
        image.close()


def selected_strings(binary: Path, imported: list[str]) -> list[dict]:
    result = []
    with binary.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
        for value in API_NAMES + FINGERPRINT_STRINGS:
            offset = view.find(value.encode("ascii"))
            result.append({"value": value, "present": offset >= 0,
                           "first_file_offset": offset if offset >= 0 else None,
                           "in_selected_import_table": value in imported})
    return result


def harmless_controls(header: bytes) -> dict[str, tuple[str, bytes]]:
    return {
        "api_names_plain_text": ("Labelled synthetic text containing the five selected API names; no PE structure",
                                 ("\n".join(API_NAMES) + "\n").encode("ascii")),
        "filebeat_names_plain_text": ("Labelled synthetic text containing the selected product strings; no PE structure",
                                      ("\n".join(FINGERPRINT_STRINGS) + "\n").encode("ascii")),
        "mz_only_api_text": ("Labelled synthetic MZ prefix plus API text; not a valid PE image",
                             b"MZ\n" + "\n".join(API_NAMES).encode("ascii")),
        "captured_header_prefix_4096": ("Derived truncated prefix of the pinned vendor file; no complete executable or full payload",
                                        header),
    }


def scan(binary: Path) -> dict:
    compiled = yara.compile(filepath=str(RULES), includes=False, error_on_warning=True)
    with binary.open("rb") as stream:
        header = stream.read(4096)
    matches = sorted(match.rule for match in compiled.match(filepath=str(binary), timeout=30))
    controls = []
    for ref, (description, data) in harmless_controls(header).items():
        observed = sorted(match.rule for match in compiled.match(data=data, timeout=10))
        controls.append({"ref": ref, "provenance": description, "bytes": len(data),
                         "sha256": hashlib.sha256(data).hexdigest(), "observed_rules": observed})
    return {"rules_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(),
            "vendor_file_observed_rules": matches, "controls": controls}


def validate_evidence(result: dict) -> None:
    allowed = {"observed_at_utc", "source", "signature_observation", "analysis_tools", "pe", "selected_strings", "yara",
               "target_executed_in_this_stage", "uploaded_to_external_scanners", "binary_unchanged_after_analysis",
               "production_detection_proposed", "malware_verdict", "limitations", "passed"}
    if set(result) != allowed:
        raise ValueError("unexpected top-level public field")
    source = result["source"]
    receipt = {"url": DOWNLOAD_URL, "checksum_url": DOWNLOAD_URL + ".sha512", "sha512": SHA512,
               "archive_bytes": ARCHIVE_BYTES, "vendor_sidecar_matches": True}
    if (set(source) != {"archive", "binary_sha256", "binary_bytes", "binary_matches_archive_member"}
            or source["archive"] != receipt
            or source["binary_sha256"] != BINARY_SHA256 or source["binary_bytes"] != BINARY_BYTES
            or source["binary_matches_archive_member"] is not True
            or source["archive"]["vendor_sidecar_matches"] is not True):
        raise ValueError("vendor artifact provenance changed")
    validate_signature(result["signature_observation"])
    if result["analysis_tools"] != {"pefile": "2024.8.26", "yara-python": "4.5.4", "libyara": "4.5.4"}:
        raise ValueError("analysis version differs from the pinned observation")
    pe = result["pe"]
    pe_keys = {"machine", "optional_header_magic", "subsystem", "header_timestamp_raw", "section_count",
               "imported_dll_count", "imported_symbol_count", "imported_dll_names", "selected_imported_apis",
               "certificate_directory_bytes", "sections"}
    if (set(pe) != pe_keys or pe["machine"] != "0x8664" or pe["optional_header_magic"] != "0x20b" or pe["subsystem"] != 3
            or pe["header_timestamp_raw"] != 0 or pe["section_count"] != len(pe["sections"])
            or pe["section_count"] != 9 or pe["imported_dll_count"] != 1
            or pe["imported_symbol_count"] != 50
            or pe["imported_dll_names"] != ["kernel32.dll"]
            or pe["selected_imported_apis"] != sorted(EXPECTED_IMPORTED)
            or pe["certificate_directory_bytes"] != 1636128):
        raise ValueError("PE/import metadata differs from the reviewed control")
    if any(set(s) != {"name", "raw_bytes", "virtual_bytes", "executable", "writable"} for s in pe["sections"]):
        raise ValueError("unexpected section metadata field")
    strings = result["selected_strings"]
    if len(strings) != len(API_NAMES + FINGERPRINT_STRINGS) or {s["value"] for s in strings} != set(API_NAMES + FINGERPRINT_STRINGS):
        raise ValueError("string export exceeds or misses the allowlist")
    for entry in strings:
        if set(entry) != {"value", "present", "first_file_offset", "in_selected_import_table"}:
            raise ValueError("unexpected string metadata field")
        if entry["present"] != (entry["value"] in EXPECTED_PRESENT):
            raise ValueError("selected string presence changed")
        offset = entry["first_file_offset"]
        if ((entry["present"] and (not isinstance(offset, int) or not 0 <= offset < BINARY_BYTES))
                or (not entry["present"] and offset is not None)
                or entry["in_selected_import_table"] != (entry["value"] in EXPECTED_IMPORTED)):
            raise ValueError("static string/import distinction is inconsistent")
    yara_result = result["yara"]
    if (set(yara_result) != {"rules_sha256", "vendor_file_observed_rules", "controls"}
            or yara_result["rules_sha256"] != hashlib.sha256(RULES.read_bytes()).hexdigest()
            or yara_result["vendor_file_observed_rules"] != RULE_NAMES):
        raise ValueError("YARA rule identity or actual vendor matches changed")
    controls = yara_result["controls"]
    if {c["ref"] for c in controls} != set(harmless_controls(b"").keys()) or len(controls) != 4:
        raise ValueError("missing or duplicated labelled controls")
    if any(c["observed_rules"] for c in controls):
        raise ValueError("a harmless framing control unexpectedly matches")
    expected_controls = harmless_controls(b"")
    for control in controls:
        if set(control) != {"ref", "provenance", "bytes", "sha256", "observed_rules"}:
            raise ValueError("unexpected control metadata field")
        description, data = expected_controls[control["ref"]]
        expected_bytes, expected_hash = ((4096, PREFIX_SHA256) if control["ref"] == "captured_header_prefix_4096"
                                         else (len(data), hashlib.sha256(data).hexdigest()))
        if control["provenance"] != description or control["bytes"] != expected_bytes or control["sha256"] != expected_hash:
            raise ValueError("control identity or provenance changed")
    if (result["target_executed_in_this_stage"] is not False or result["uploaded_to_external_scanners"] is not False
            or result["binary_unchanged_after_analysis"] is not True
            or result["production_detection_proposed"] is not False
            or result["malware_verdict"] != "Not established by this static exercise"
            or result["passed"] is not True):
        raise ValueError("unsupported execution, deployment or malware conclusion")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--checksum", type=Path, required=True)
    parser.add_argument("--signature-observation", type=Path, required=True)
    args = parser.parse_args()
    if args.binary.resolve().is_relative_to(PROJECT.parent.resolve()):
        parser.error("keep the raw binary outside the public repository")
    source = verify_source(args.binary, args.archive, args.checksum)
    signature = json.loads(args.signature_observation.read_text(encoding="utf-8-sig"))
    validate_signature(signature)
    metadata = pe_metadata(args.binary)
    strings = selected_strings(args.binary, metadata["selected_imported_apis"])
    yara_result = scan(args.binary)
    with args.binary.open("rb") as stream:
        unchanged = digest_stream(stream) == BINARY_SHA256
    result = {"observed_at_utc": datetime.now(timezone.utc).isoformat(),
              "source": source, "signature_observation": signature,
              "analysis_tools": {"pefile": importlib.metadata.version("pefile"),
                                 "yara-python": importlib.metadata.version("yara-python"), "libyara": yara.YARA_VERSION},
              "pe": metadata, "selected_strings": strings, "yara": yara_result,
              "target_executed_in_this_stage": False, "uploaded_to_external_scanners": False,
              "binary_unchanged_after_analysis": unchanged, "production_detection_proposed": False,
              "malware_verdict": "Not established by this static exercise",
              "limitations": ["One pinned trusted-source vendor control; not a malware corpus or detection benchmark.",
                              "A Windows Valid signature observation and package match do not establish benign behaviour.",
                              "String presence is not an imported API, an executed call or process-injection evidence.",
                              "Absence from the static import table does not exclude dynamic API resolution.",
                              "The PE header timestamp is zero; it is not used as a build-date claim.",
                              "The product fingerprint is scoped to this artifact and is not an allow rule.",
                              "Only selected metadata is public; raw executables, arbitrary strings and local paths stay private.",
                              "Assistant-executed; Rafael's independent replay and explanation remain pending."],
              "passed": True}
    validate_evidence(result)
    output = ROOT / "build"
    output.mkdir(parents=True, exist_ok=True)
    (output / "evidence.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("PASS: pinned vendor file matches both triage/fingerprint rules; four harmless controls match neither; no execution or malware verdict")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
