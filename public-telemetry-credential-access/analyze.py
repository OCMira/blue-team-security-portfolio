"""Evidence-linked review of OTRF's public LSASS dump attack-simulation logs."""

import hashlib
import json
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ARCHIVE = ROOT / "source" / "psh_lsass_memory_dump_comsvcs.zip"
EXPECTED_SHA256 = "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae"
SOURCE_URL = "https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip"


def load_capture(path: Path = ARCHIVE) -> list[dict]:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != EXPECTED_SHA256:
        raise ValueError(f"archive SHA-256 differs from recorded source: {digest}")
    with zipfile.ZipFile(path) as bundle:
        names = bundle.namelist()
        if len(names) != 1 or not names[0].endswith(".json"):
            raise ValueError("unexpected archive structure")
        records = [json.loads(line) for line in bundle.read(names[0]).splitlines() if line.strip()]
    return [{"source_row": index, **record} for index, record in enumerate(records, 1)]


def source_id(record: dict) -> str:
    return f"R{record['source_row']:03d}"


def matches_security_process(security: dict, process: dict) -> bool:
    """Correlate 4688 with Sysmon 1 without relying on a reusable PID alone."""
    if security.get("Channel") != "Security" or security.get("EventID") != 4688:
        return False
    try:
        pid_matches = int(security.get("NewProcessId", ""), 16) == int(process["ProcessId"])
        seconds_apart = abs((datetime.fromisoformat(security["TimeCreated"]) -
                             datetime.fromisoformat(process["TimeCreated"])).total_seconds())
    except (TypeError, ValueError, KeyError):
        return False
    return (pid_matches and security.get("Hostname") == process.get("Hostname") and
            (security.get("NewProcessName") or "").lower() == (process.get("Image") or "").lower() and
            (security.get("CommandLine") or "").lower() == (process.get("CommandLine") or "").lower() and
            seconds_apart <= 5)


def analyze(records: list[dict]) -> dict:
    processes = [item for item in records if item.get("Channel") == "Microsoft-Windows-Sysmon/Operational" and item.get("EventID") == 1 and
                 item.get("Image", "").lower().endswith("\\rundll32.exe") and "comsvcs.dll" in item.get("CommandLine", "").lower() and
                 "minidump" in item.get("CommandLine", "").lower()]
    findings = []
    for process in processes:
        guid = process["ProcessGuid"]
        access = [item for item in records if item.get("Hostname") == process.get("Hostname") and
                  item.get("EventID") == 10 and item.get("SourceProcessGUID") == guid and
                  item.get("TargetImage", "").lower().endswith("\\lsass.exe")]
        files = [item for item in records if item.get("Hostname") == process.get("Hostname") and
                 item.get("EventID") == 11 and item.get("ProcessGuid") == guid and
                 item.get("TargetFilename", "").lower().endswith(".dmp")]
        if not access or not files:
            continue
        security = [item for item in records if matches_security_process(item, process)]
        evidence = sorted([process] + access + files + security, key=lambda item: (item["TimeCreated"], item["source_row"]))
        findings.append({"host": process["Hostname"], "account": process.get("User", "unknown"), "process_guid": guid,
                         "process_id": process["ProcessId"], "parent_image": process.get("ParentImage", "unknown"),
                         "command_line": process["CommandLine"], "target": "lsass.exe", "dump_path": files[0]["TargetFilename"],
                         "evidence_ids": [source_id(item) for item in evidence],
                         "security_ids": [source_id(item) for item in security],
                         "access_ids": [source_id(item) for item in access], "file_ids": [source_id(item) for item in files],
                         "assessment": "Process creation, LSASS access, and dump-file creation share a process GUID; dump contents and credential exposure are unverified"})
    event_counts = {f"{channel}:{event_id}": count for (channel, event_id), count in sorted(Counter(
        (item.get("Channel", "unknown"), item.get("EventID", "unknown")) for item in records).items())}
    clock_mismatches = []
    for item in records:
        if item.get("UtcTime") and item.get("TimeCreated"):
            delta = abs((datetime.fromisoformat(item["UtcTime"]) - datetime.fromisoformat(item["TimeCreated"])).total_seconds())
            if delta > 60:
                clock_mismatches.append(source_id(item))
    log_clear = [source_id(item) for item in records if item.get("Channel") == "Security" and item.get("EventID") == 1102]
    return {"source_url": SOURCE_URL, "archive_sha256": EXPECTED_SHA256, "records_reviewed": len(records), "event_counts": event_counts,
            "findings": findings, "other_process_access_events": sum(item.get("EventID") == 10 for item in records) - sum(len(item["access_ids"]) for item in findings),
            "security_log_clear_context_ids": log_clear, "clock_mismatch_count": len(clock_mismatches),
            "clock_mismatch_example_ids": clock_mismatches[:5],
            "time_basis": "TimeCreated source-local values for order only; timezone and UtcTime disagreement unresolved"}


def report(result: dict, records: list[dict]) -> str:
    by_id = {source_id(item): item for item in records}
    lines = ["# Public telemetry: credential-access investigation", "", "Source: [OTRF Security-Datasets attack-simulation capture](" + result["source_url"] + "). The source archive is MIT-licensed; attribution and licence are included. This is captured lab telemetry, not a production incident or a TryHackMe/HTB completion.", "",
             f"- Archive SHA-256: `{result['archive_sha256']}`", f"- Records reviewed: {result['records_reviewed']}",
             f"- Candidate process chains: {len(result['findings'])}", f"- Other Sysmon process-access events excluded by process GUID/target match: {result['other_process_access_events']}", ""]
    for finding in result["findings"]:
        lines += [f"## {finding['host']}: LSASS dump review lead", "", f"- Account: `{finding['account']}`",
                  f"- Parent: `{finding['parent_image']}`", f"- Process GUID: `{finding['process_guid']}`; PID {finding['process_id']}",
                  f"- Dump path recorded: `{finding['dump_path']}`", f"- Assessment: {finding['assessment']}", "",
                  "| TimeCreated (source-local) | Source row | Channel / Event ID | Observation |", "| --- | --- | --- | --- |"]
        for event_id in finding["evidence_ids"]:
            item = by_id[event_id]
            observation = ("rundll32 process creation" if item.get("EventID") in {1, 4688} else
                           "access to LSASS process" if item.get("EventID") == 10 else "dump file creation")
            lines.append(f"| {item['TimeCreated']} | {event_id} | {item['Channel']} / {item['EventID']} | {observation} |")
        if finding["security_ids"]:
            lines += ["", f"The Security 4688 and Sysmon 1 records match on host, PID {finding['process_id']}, image, command line, and a five-second source-local time window."]
        else:
            lines += ["", "No independent Security 4688 record passed the process join; this lead rests on Sysmon evidence alone."]
        lines += ["The Sysmon 10 and 11 events link through the process GUID and host, avoiding a broad claim based on `rundll32.exe` alone.", ""]
    lines += ["## Context and limits", "", f"A Security 1102 log-clear record appears at {', '.join(result['security_log_clear_context_ids']) or 'none'}. It predates the selected process chain and is context for review, not proven part of the same action.",
              f"{result['clock_mismatch_count']} records have a greater than one-minute difference between `TimeCreated` and `UtcTime`; example source rows: {', '.join(result['clock_mismatch_example_ids'])}. The report uses `TimeCreated` only to order records within this capture and does not assign an absolute UTC time.",
              "The capture records a `.dmp` file path and process access but does not include the file contents, prove valid credentials were recovered, or show who initiated the commands. Validate host image, process ancestry, file hash/content under safe handling, and related authentication activity in a real investigation.", ""]
    return "\n".join(lines)


def main() -> None:
    records = load_capture()
    result = analyze(records)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "analysis.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(result, records), encoding="utf-8")
    print(f"{len(records)} captured records; {len(result['findings'])} linked process chain(s)")


if __name__ == "__main__":
    main()
