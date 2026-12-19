"""Evidence-linked review of OTRF's public LSASS dump attack-simulation logs."""

import hashlib
import json
import re
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ARCHIVE = ROOT / "source" / "psh_lsass_memory_dump_comsvcs.zip"
EXPECTED_SHA256 = "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae"
SOURCE_URL = "https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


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


def call_trace_modules(record: dict) -> list[str]:
    """Return module names, excluding paths, offsets, and raw stack details."""
    return sorted({part.split("+", 1)[0].replace("/", "\\").rsplit("\\", 1)[-1].lower()
                   for part in record.get("CallTrace", "").split("|") if part})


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


def log_clear_subject(message: str | None) -> dict | None:
    """Read the sole Subject actor from this capture's human-formatted 1102 message."""
    if not isinstance(message, str) or "Subject:" not in message:
        return None
    subject = message.split("Subject:", 1)[1]
    fields = {}
    for label, key in (("Account Name", "account"), ("Domain Name", "domain"), ("Logon ID", "logon_id")):
        values = re.findall(rf"(?m)^[ \t]*{re.escape(label)}:[ \t]*([^\r\n]+)", subject)
        if len(values) != 1:
            return None
        fields[key] = values[0].strip()
    try:
        fields["logon_id"] = int(fields["logon_id"], 16)
    except ValueError:
        return None
    return fields


def log_clear_session_links(records: list[dict], security_processes: list[dict]) -> list[dict]:
    """Link 1102 and 4688 by host, actor, logon ID, and source-local proximity."""
    links = []
    for clear in records:
        if clear.get("Channel") != "Security" or clear.get("EventID") != 1102:
            continue
        actor = log_clear_subject(clear.get("Message", ""))
        if actor is None:
            continue
        for process in security_processes:
            try:
                seconds_before = (datetime.fromisoformat(process["TimeCreated"]) -
                                  datetime.fromisoformat(clear["TimeCreated"])).total_seconds()
                same_logon = actor["logon_id"] == int(process["SubjectLogonId"], 16)
            except (KeyError, TypeError, ValueError):
                continue
            if (0 <= seconds_before <= 60 and clear.get("Hostname") == process.get("Hostname") and
                    actor["account"].casefold() == (process.get("SubjectUserName") or "").casefold() and
                    actor["domain"].casefold() == (process.get("SubjectDomainName") or "").casefold() and
                    same_logon):
                links.append({"log_clear_id": source_id(clear), "security_process_id": source_id(process),
                              "seconds_before_process": round(seconds_before, 3),
                              "matched_on": ["host", "account", "domain", "logon ID", "0-60 s source-local window"]})
    return links


def security_access_pairs(records: list[dict], process: dict, access: list[dict]) -> list[dict]:
    """Corroborate Sysmon LSASS access with Security handle and use records."""
    pairs = []
    for sysmon in access:
        requests = []
        for event in records:
            if event.get("Channel") != "Security" or event.get("EventID") != 4656:
                continue
            try:
                same_pid = int(event.get("ProcessId", ""), 16) == int(process["ProcessId"])
                seconds_apart = abs((datetime.fromisoformat(event["TimeCreated"]) -
                                     datetime.fromisoformat(sysmon["TimeCreated"])).total_seconds())
            except (TypeError, ValueError, KeyError):
                continue
            if (same_pid and seconds_apart <= 5 and event.get("Hostname") == process.get("Hostname") and
                    (event.get("ProcessName") or "").lower() == (process.get("Image") or "").lower() and
                    event.get("ObjectType") == "Process" and
                    (event.get("ObjectName") or "").lower().endswith("\\lsass.exe") and
                    (event.get("AccessMask") or "").lower() == (sysmon.get("GrantedAccess") or "").lower() and
                    event.get("HandleId")):
                requests.append(event)
        for request in requests:
            uses = []
            for event in records:
                if event.get("Channel") != "Security" or event.get("EventID") != 4663:
                    continue
                try:
                    same_pid = int(event.get("ProcessId", ""), 16) == int(process["ProcessId"])
                    seconds_apart = abs((datetime.fromisoformat(event["TimeCreated"]) -
                                         datetime.fromisoformat(request["TimeCreated"])).total_seconds())
                except (TypeError, ValueError, KeyError):
                    continue
                if (same_pid and seconds_apart <= 5 and event.get("Hostname") == request.get("Hostname") and
                        (event.get("ProcessName") or "").lower() == (request.get("ProcessName") or "").lower() and
                        event.get("ObjectType") == request.get("ObjectType") and
                        (event.get("ObjectName") or "").lower() == (request.get("ObjectName") or "").lower() and
                        event.get("HandleId") == request.get("HandleId") and
                        event.get("SubjectLogonId") == request.get("SubjectLogonId")):
                    uses.append(source_id(event))
            pairs.append({"sysmon_access_id": source_id(sysmon), "request_id": source_id(request),
                          "use_ids": uses, "handle_id": request["HandleId"], "requested_mask": request["AccessMask"]})
    return pairs


def audit_session_pairs(records: list[dict], security_processes: list[dict], access_pairs: list[dict]) -> list[dict]:
    """Check that linked handle request/use events share the 4688 creator session."""
    by_id = {source_id(item): item for item in records}
    confirmed = []
    for process in security_processes:
        try:
            logon_id = int(process["SubjectLogonId"], 16)
            process_time = datetime.fromisoformat(process["TimeCreated"])
        except (KeyError, TypeError, ValueError):
            continue
        for pair in access_pairs:
            ids = [pair["request_id"], *pair["use_ids"]]
            if len(ids) < 2:
                continue
            def same_session(event_id: str) -> bool:
                event = by_id[event_id]
                try:
                    delta = (datetime.fromisoformat(event["TimeCreated"]) - process_time).total_seconds()
                    event_logon = int(event["SubjectLogonId"], 16)
                except (KeyError, TypeError, ValueError):
                    return False
                return (0 <= delta <= 5 and event_logon == logon_id and
                        event.get("Hostname") == process.get("Hostname") and
                        (event.get("SubjectUserName") or "").casefold() ==
                        (process.get("SubjectUserName") or "").casefold() and
                        (event.get("SubjectDomainName") or "").casefold() ==
                        (process.get("SubjectDomainName") or "").casefold())
            if all(same_session(event_id) for event_id in ids):
                confirmed.append({"security_process_id": source_id(process),
                                  "request_id": pair["request_id"], "use_ids": pair["use_ids"]})
    return confirmed


def analyze(records: list[dict]) -> dict:
    processes = [item for item in records if item.get("Channel") == SYSMON_CHANNEL and item.get("EventID") == 1 and
                 item.get("Image", "").lower().endswith("\\rundll32.exe") and "comsvcs.dll" in item.get("CommandLine", "").lower() and
                 "minidump" in item.get("CommandLine", "").lower()]
    findings = []
    for process in processes:
        guid = process["ProcessGuid"]
        access = [item for item in records if item.get("Channel") == SYSMON_CHANNEL and
                  item.get("Hostname") == process.get("Hostname") and item.get("EventID") == 10 and
                  item.get("SourceProcessGUID") == guid and item.get("SourceProcessId") == process.get("ProcessId") and
                  item.get("TargetImage", "").lower().endswith("\\lsass.exe")]
        files = [item for item in records if item.get("Channel") == SYSMON_CHANNEL and
                 item.get("Hostname") == process.get("Hostname") and item.get("EventID") == 11 and
                 item.get("ProcessGuid") == guid and item.get("Image", "").lower() == process.get("Image", "").lower() and
                 item.get("TargetFilename", "").lower().endswith(".dmp")]
        target_guids = {item.get("TargetProcessGUID") for item in access}
        target_pids = {item.get("TargetProcessId") for item in access}
        if not access or not files or None in target_guids or None in target_pids or len(target_guids) != 1 or len(target_pids) != 1:
            continue
        security = [item for item in records if matches_security_process(item, process)]
        access_pairs = security_access_pairs(records, process, access)
        parent_support = [item for item in records if item.get("Channel") == SYSMON_CHANNEL and
                          item.get("Hostname") == process.get("Hostname") and
                          item.get("ProcessGuid") == process.get("ParentProcessGuid") and
                          item.get("ProcessId") == process.get("ParentProcessId") and
                          item.get("Image", "").lower() == process.get("ParentImage", "").lower()]
        evidence = sorted([process] + access + files + security, key=lambda item: (item["TimeCreated"], item["source_row"]))
        core_sysmon_offsets = [{"source_id": source_id(item), "utc_minus_timecreated_seconds": round(
            (datetime.fromisoformat(item["UtcTime"]) - datetime.fromisoformat(item["TimeCreated"])).total_seconds(), 3)}
            for item in [process] + access + files if item.get("UtcTime") and item.get("TimeCreated")]
        findings.append({"host": process["Hostname"], "account": process.get("User", "unknown"), "process_guid": guid,
                         "process_id": process["ProcessId"], "parent_image": process.get("ParentImage", "unknown"),
                         "command_line": process["CommandLine"], "target": "lsass.exe", "dump_path": files[0]["TargetFilename"],
                         "evidence_ids": [source_id(item) for item in evidence],
                         "security_ids": [source_id(item) for item in security],
                         "access_ids": [source_id(item) for item in access], "file_ids": [source_id(item) for item in files],
                         "lsass_target_guid": next(iter(target_guids)), "lsass_target_pid": next(iter(target_pids)),
                         "access_details": [{"source_id": source_id(item), "granted_access": item.get("GrantedAccess"),
                                             "trace_modules": call_trace_modules(item)} for item in access],
                         "security_access_pairs": access_pairs,
                         "audit_session_pairs": audit_session_pairs(records, security, access_pairs),
                         "log_clear_session_links": log_clear_session_links(records, security),
                         "core_sysmon_clock_offsets": core_sysmon_offsets,
                         "parent_guid": process.get("ParentProcessGuid"),
                         "parent_support_ids": [source_id(item) for item in parent_support],
                         "parent_creation_ids": [source_id(item) for item in parent_support if item.get("EventID") == 1],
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
            "findings": findings, "other_process_access_events": sum(item.get("Channel") == SYSMON_CHANNEL and item.get("EventID") == 10 for item in records) - sum(len(item["access_ids"]) for item in findings),
            "security_log_clear_context_ids": log_clear, "clock_mismatch_count": len(clock_mismatches),
            "clock_mismatch_example_ids": clock_mismatches[:5],
            "time_basis": "TimeCreated source-local values for order only; timezone and UtcTime disagreement unresolved"}


def report(result: dict, records: list[dict]) -> str:
    by_id = {source_id(item): item for item in records}
    lines = ["# Public telemetry: credential-access investigation", "", "Source: [OTRF Security-Datasets attack-simulation capture](" + result["source_url"] + "). The source archive is MIT-licensed; attribution and licence are included. This is captured lab telemetry, not a production incident or a TryHackMe/HTB completion.", "",
             f"- Archive SHA-256: `{result['archive_sha256']}`", f"- Records reviewed: {result['records_reviewed']}",
             f"- Candidate process chains: {len(result['findings'])}", f"- Other Sysmon process-access events outside the selected chain: {result['other_process_access_events']}", ""]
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
        access_word = "record" if len(finding["access_ids"]) == 1 else "records"
        agree_word = "agrees" if len(finding["access_ids"]) == 1 else "agree"
        lines += [f"The {len(finding['access_ids'])} LSASS access {access_word} {agree_word} on target GUID `{finding['lsass_target_guid']}` and PID {finding['lsass_target_pid']}; the source PID also matches the selected rundll32 process.",
                  "The access records report these masks and call-trace modules (module names only; a reported stack is not proof of DLL integrity):", "",
                  "| Source row | GrantedAccess | Selected reported modules |", "| --- | --- | --- |"]
        for detail in finding["access_details"]:
            selected = [name for name in ("comsvcs.dll", "dbgcore.dll") if name in detail["trace_modules"]]
            lines.append(f"| {detail['source_id']} | `{detail['granted_access']}` | {', '.join(selected) or 'neither selected module reported'} |")
        lines += ["", "### Independent Security audit corroboration", "",
                  "[Security 4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) records request handles to a Process object named `lsass.exe`; [Security 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) records report use of those same handle IDs. The joins check host, hex/decimal PID, process image, object path, handle ID, logon ID, mask, and a five-second source-local window. The masks are reported values, not a claim that credential bytes were recovered.", "",
                  "| Sysmon 10 | Security 4656 | Security 4663 | Handle | Requested mask |",
                  "| --- | --- | --- | --- | --- |"]
        for pair in finding["security_access_pairs"]:
            lines.append(f"| {pair['sysmon_access_id']} | {pair['request_id']} | {', '.join(pair['use_ids']) or 'none'} | `{pair['handle_id']}` | `{pair['requested_mask']}` |")
        if finding["audit_session_pairs"]:
            pair_ids = [f"{pair['request_id']} / {', '.join(pair['use_ids'])}" for pair in finding["audit_session_pairs"]]
            creator_ids = sorted({pair["security_process_id"] for pair in finding["audit_session_pairs"]})
            lines += ["", f"The Security handle request/use pair(s) {', '.join(pair_ids)} also match process creator {', '.join(creator_ids)} on host, account, domain, Logon ID, and a five-second source-local window. This extends the same-session observation beyond process creation; it does not identify who operated the tools."]
        if not finding["security_access_pairs"]:
            lines += ["", "No Security 4656 record passed the independent corroboration join."]
        parent_note = ("No parent Sysmon Event 1 appears in this archive, so its creation time and full ancestry cannot be independently reconstructed here."
                       if not finding["parent_creation_ids"] else
                       f"Parent creation is recorded at {', '.join(finding['parent_creation_ids'])}; earlier ancestry still needs separate validation.")
        lines += ["", f"The child process records parent GUID `{finding['parent_guid']}`. {len(finding['parent_support_ids'])} other Sysmon records agree on that parent GUID, PID, host, and reported parent image (for example {', '.join(finding['parent_support_ids'][:3]) or 'none'}). {parent_note}", ""]
        if finding["core_sysmon_clock_offsets"]:
            offsets = finding["core_sysmon_clock_offsets"]
            low = min(item["utc_minus_timecreated_seconds"] for item in offsets)
            high = max(item["utc_minus_timecreated_seconds"] for item in offsets)
            lines += [f"For the {len(offsets)} core Sysmon records, `UtcTime` minus `TimeCreated` ranges from {low:.3f} to {high:.3f} seconds. The Security records have no `UtcTime` field, so the cross-channel joins use source-local `TimeCreated`; the offset is not assigned to a timezone.", ""]
    lines += ["## Context and limits", ""]
    clear_links = [link for finding in result["findings"] for link in finding["log_clear_session_links"]]
    if clear_links:
        for link in clear_links:
            lines.append(f"Security 1102 {link['log_clear_id']} reports the audit log was cleared {link['seconds_before_process']:.3f} seconds before Security 4688 {link['security_process_id']}. Its human-formatted Subject block matches the process creator's host, account, domain, and Logon ID. [Microsoft documents 1102 as a log-clear event](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) and [4688 Logon ID as a correlation field](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688). This supports a shared logon-session review lead, not proof that the rundll32 process cleared the log or that the clear was intended to conceal this activity.")
    else:
        lines.append(f"A Security 1102 log-clear record appears at {', '.join(result['security_log_clear_context_ids']) or 'none'}. No same-session link to the selected process passed the actor, host, Logon ID, and time checks.")
    lines += ["",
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
