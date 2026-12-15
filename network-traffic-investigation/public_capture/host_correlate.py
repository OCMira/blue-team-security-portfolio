"""Join the public PCAP's HTTP flow with its companion OTRF host telemetry."""

import argparse
import csv
import hashlib
import io
import json
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip"
ARCHIVE_SHA256 = "89bf86818a94eb093c8cc22482ea768b2595a807e86f8d557a44ce4c71bbe8c1"
JSON_SHA256 = "3133461c34c154c854fde13b440c83b0b457955d13c58c828a137bc2499f733f"
TARGET = r"C:\Windows\Temp\ntds-copy.dit"


def host_records(archive_path: Path | None = None) -> list[tuple[int, dict]]:
    if archive_path:
        data = archive_path.read_bytes()
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("host archive SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != 1 or not names[0].endswith(".json"):
            raise ValueError("unexpected host archive contents")
        raw = archive.read(names[0])
    if hashlib.sha256(raw).hexdigest() != JSON_SHA256:
        raise ValueError("host JSON SHA-256 mismatch")
    return [(number, json.loads(line)) for number, line in enumerate(raw.splitlines(), 1)]


def packet_rows() -> list[dict]:
    with (ROOT / "build" / "requests.csv").open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def choose(records: list[tuple[int, dict]], packets: list[dict]) -> list[dict]:
    first = packets[0]
    pair = (first["ip.src"], first["tcp.srcport"], first["ip.dst"], first["tcp.dstport"])
    wfp = [(n, e) for n, e in records if e.get("Channel") == "Security" and e.get("EventID") == 5156
           and (e.get("SourceAddress"), e.get("SourcePort"), e.get("DestAddress"), e.get("DestPort")) == pair]
    if len(wfp) != 1:
        raise ValueError(f"expected one matching WFP connection, got {len(wfp)}")
    pid = wfp[0][1]["ProcessID"]
    process = [(n, e) for n, e in records if e.get("EventID") == 1 and e.get("ProcessId") == pid
               and e.get("Image", "").lower().endswith("powershell.exe")]
    if len(process) != 1:
        raise ValueError(f"expected one matching process start, got {len(process)}")
    guid = process[0][1]["ProcessGuid"]
    network = [(n, e) for n, e in records if e.get("EventID") == 3 and e.get("ProcessGuid") == guid
               and (e.get("SourceIp"), e.get("SourcePort"), e.get("DestinationIp"), e.get("DestinationPort")) == pair]
    file_events = [(n, e) for n, e in records if e.get("EventID") == 11 and e.get("ProcessGuid") == guid
                   and e.get("TargetFilename", "").lower() == TARGET.lower()]
    commands = [(n, e) for n, e in records if e.get("EventID") == 800 and "Invoke-NinjaCopy" in e.get("Message", "")
                and "ntds.dit" in e.get("Message", "").lower() and "ntds-copy.dit" in e.get("Message", "").lower()]
    if any(len(group) != 1 for group in (network, file_events, commands)):
        raise ValueError("expected one network, file-create, and command event each")

    selected = []
    for kind, (line, event) in (("process_start", process[0]), ("wfp_connection", wfp[0]),
                                ("sysmon_connection", network[0]), ("file_create", file_events[0]),
                                ("powershell_command", commands[0])):
        selected.append({"kind": kind, "source_line": line, "channel": event["Channel"],
                         "event_id": event["EventID"], "exported_timestamp": event["@timestamp"],
                         "utc_time": event.get("UtcTime", ""), "process_id": event.get("ProcessId", event.get("ProcessID", "")),
                         "process_guid": event.get("ProcessGuid", ""), "image": event.get("Image", event.get("Application", "")),
                         "source_ip": event.get("SourceIp", event.get("SourceAddress", "")),
                         "source_port": event.get("SourcePort", ""),
                         "destination_ip": event.get("DestinationIp", event.get("DestAddress", "")),
                         "destination_port": event.get("DestinationPort", event.get("DestPort", "")),
                         "target_filename": event.get("TargetFilename", ""),
                         "source_path_named": kind == "powershell_command"})
    return selected


def assess(rows: list[dict], packets: list[dict], host_record_count: int) -> dict:
    by_kind = {row["kind"]: row for row in rows}
    process, wfp, network, file_row, command = (by_kind[k] for k in
        ("process_start", "wfp_connection", "sysmon_connection", "file_create", "powershell_command"))
    first = packets[0]
    packet_pair = (first["ip.src"], first["tcp.srcport"], first["ip.dst"], first["tcp.dstport"])
    wfp_pair = (wfp["source_ip"], wfp["source_port"], wfp["destination_ip"], wfp["destination_port"])
    sysmon_pair = (network["source_ip"], network["source_port"], network["destination_ip"], network["destination_port"])
    packet_time = datetime.fromtimestamp(float(first["frame.time_epoch"]), timezone.utc)
    wfp_time = datetime.fromisoformat(wfp["exported_timestamp"].replace("Z", "+00:00"))
    offset_seconds = (packet_time - wfp_time).total_seconds()
    offset_hours = round(offset_seconds / 3600)
    anchor_error = round(offset_seconds - offset_hours * 3600, 6)
    comments = [int(row["frame.number"]) for row in packets if row["frame.comment"] != f"PID={process['process_id']}"]
    process_guid = process["process_guid"]
    process_file_offset = []
    for row in (process, file_row):
        exported = datetime.fromisoformat(row["exported_timestamp"].replace("Z", "+00:00"))
        utc = datetime.strptime(row["utc_time"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        process_file_offset.append(round((utc - exported).total_seconds(), 3))
    network_exported = datetime.fromisoformat(network["exported_timestamp"].replace("Z", "+00:00"))
    network_utc = datetime.strptime(network["utc_time"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    network_offset = (network_utc - network_exported).total_seconds()
    return {"host_source_url": SOURCE_URL, "host_archive_sha256": ARCHIVE_SHA256, "host_json_sha256": JSON_SHA256,
            "host_record_count": host_record_count, "packet_request_count": len(packets), "packet_streams": sorted(set(row["tcp.stream"] for row in packets)),
            "packet_tuple_consistent": all((r["ip.src"], r["tcp.srcport"], r["ip.dst"], r["tcp.dstport"]) == packet_pair for r in packets),
            "wfp_tuple_matches_packet": wfp_pair == packet_pair,
            "sysmon_tuple_matches_packet": sysmon_pair == packet_pair,
            "process_guid_matches_file_and_network": process_guid == network["process_guid"] == file_row["process_guid"],
            "process_id": process["process_id"], "process_guid": process_guid,
            "pcap_first_http_frame": int(first["frame.number"]), "wfp_source_line": int(wfp["source_line"]),
            "inferred_export_to_packet_offset_hours": offset_hours,
            "wfp_packet_anchor_error_seconds": anchor_error,
            "sysmon_process_file_utc_offsets_seconds": process_file_offset,
            "sysmon_network_utc_time_disagrees": abs(network_offset - 19 * 3600) > 60,
            "conflicting_packet_pid_comment_frames": comments,
            "file_created": file_row["target_filename"].lower() == TARGET.lower(),
            "ninjacopy_command_logged": str(command["source_path_named"]).lower() == "true"}


def case(result: dict, rows: list[dict]) -> str:
    line = {row["kind"]: row["source_line"] for row in rows}
    return f"""# Correlating packet and host evidence

The [public PCAP review](case.md) establishes an HTTP flow but cannot identify its originating process or prove an NTDS copy. OTRF provides a [companion host capture]({SOURCE_URL}) under the same [MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). This analysis joins the two sources using the four endpoint fields, process ID, process GUID, and checked time anchors. The host file is downloaded only for reproduction; the repository publishes selected fields, never raw PowerShell content.

- Host ZIP SHA-256: `{ARCHIVE_SHA256}`
- Inner JSON SHA-256: `{JSON_SHA256}`
- Host records scanned: {result['host_record_count']:,}
- Packet requests on the same TCP stream: {result['packet_request_count']}; stream {', '.join(result['packet_streams'])}

| Evidence | Source reference | What it supports |
| --- | --- | --- |
| PCAP frame {result['pcap_first_http_frame']} | `requests.csv` | `192.168.1.4:59559 → 192.168.56.40:8888` HTTP GET. |
| Security 5156 | Host JSON line {line['wfp_connection']} | Windows Filtering Platform ties that tuple to PowerShell PID {result['process_id']}. |
| Sysmon 1 | Host JSON line {line['process_start']} | PID {result['process_id']} / process GUID `{result['process_guid']}` launched from `launcher.exe`. |
| Sysmon 3 | Host JSON line {line['sysmon_connection']} | Same process GUID and four endpoint fields; outbound TCP connection. |
| Sysmon 11 | Host JSON line {line['file_create']} | Same process GUID created `C:\\Windows\\Temp\\ntds-copy.dit`. |
| PowerShell 800 | Host JSON line {line['powershell_command']} | Logged an `Invoke-NinjaCopy` command naming source `ntds.dit` and the copy target. |

## Time and attribution quality

The first HTTP frame and the matching Security 5156 event differ by {result['inferred_export_to_packet_offset_hours']} hours plus {result['wfp_packet_anchor_error_seconds']:.6f} seconds when their exported timestamps are compared. Sysmon 1 and 11 `UtcTime` fields are also about 19 hours ahead of their `@timestamp` values ({', '.join(str(x) for x in result['sysmon_process_file_utc_offsets_seconds'])} seconds). This source has conflicting timestamp representations, so the case joins primarily on the tuple and process GUID, and treats the 19-hour adjustment as a dataset-specific alignment. The Sysmon 3 `UtcTime` is inconsistent even with that adjustment; it is not used for chronology.

The packet comments for frames {', '.join(map(str, result['conflicting_packet_pid_comment_frames']))} name PIDs other than {result['process_id']}, despite those requests sharing the same TCP stream and endpoint tuple. The WFP and Sysmon connection records support PID {result['process_id']} as the flow owner. Packet comments are annotations, not sufficient process-attribution evidence.

## Assessment and limits

The host command and file-create event strengthen the lead: this lab captured a command naming `ntds.dit` and the creation of its named target by the network-connected PowerShell process. No file hash or content verification was available, and neither source proves the copied bytes or an outbound transfer of that file. The large HTTP response in the PCAP should not be labelled exfiltration on size alone.

For an authorized investigation, preserve the file and hash it, inspect the PowerShell script block in a safe evidence environment, correlate server-side logs, and confirm time settings across sources before drawing a transfer conclusion.
"""


def main() -> None:
    parser = argparse.ArgumentParser(description="Correlate public OTRF host and packet evidence")
    parser.add_argument("--archive", type=Path, help="local host ZIP, instead of downloading the pinned source")
    args = parser.parse_args()
    packets = packet_rows()
    records = host_records(args.archive)
    rows = choose(records, packets)
    result = assess(rows, packets, len(records))
    out = ROOT / "build"
    with (out / "host_evidence.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (out / "host_network_validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (out / "host_network_case.md").write_text(case(result, rows), encoding="utf-8")
    print(f"Joined {len(rows)} host records to {len(packets)} HTTP requests; {len(result['conflicting_packet_pid_comment_frames'])} packet-comment conflicts")


if __name__ == "__main__":
    main()
