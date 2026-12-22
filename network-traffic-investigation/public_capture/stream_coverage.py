"""Check TCP byte coverage and HTTP framing in the pinned public lab capture.

Payloads are inspected in memory for framing only. No body bytes, cookies,
credentials, command content or body hashes are exported or executed.
"""
import argparse
import csv
import json
import re
import subprocess
import tempfile
from array import array
from datetime import datetime, timezone
from pathlib import Path

from run_public import ARCHIVE_SHA256, PCAP_SHA256, SOURCE_URL, read_capture

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "build" / "stream_coverage"
CLIENT = ("192.168.1.4", 59559)
SERVER = ("192.168.56.40", 8888)
MAX_SPAN = 16 * 1024 * 1024
TCP_FIELDS = ["frame.number", "frame.cap_len", "frame.len", "ip.src", "tcp.srcport",
              "ip.dst", "tcp.dstport", "tcp.seq_raw", "tcp.len", "tcp.flags.syn",
              "tcp.flags.fin", "ip.frag_offset", "ip.flags.mf", "tcp.payload"]
HTTP_FIELDS = ["frame.number", "http.request.method", "http.request.uri",
               "http.response.code", "http.content_length"]


def tshark_fields(pcap, display_filter, fields, wsl=False):
    path = str(pcap)
    command = ["tshark"]
    if wsl:
        resolved = pcap.resolve()
        if not resolved.drive or resolved.drive[1:] != ":":
            raise ValueError("WSL mode requires a Windows drive path")
        path = "/mnt/" + resolved.drive[0].lower() + resolved.as_posix()[2:]
        command = ["wsl.exe", "-e", "tshark"]
    command += ["-2", "-r", path, "-Y", display_filter, "-T", "fields", "-E", "separator=/t"]
    for field in fields:
        command += ["-e", field]
    text = subprocess.run(command, check=True, capture_output=True, text=True, timeout=90).stdout
    result = []
    for line in text.splitlines():
        values = line.split("\t")
        if len(values) != len(fields):
            raise ValueError("unexpected multi-layer or truncated field export")
        result.append(dict(zip(fields, values)))
    return result


def flag(value):
    return value.casefold() in ("1", "true")


def packet_rows(rows):
    result = []
    for row in rows:
        source = (row["ip.src"], int(row["tcp.srcport"]))
        dest = (row["ip.dst"], int(row["tcp.dstport"]))
        if (source, dest) == (CLIENT, SERVER):
            direction = "client_to_server"
        elif (source, dest) == (SERVER, CLIENT):
            direction = "server_to_client"
        else:
            raise ValueError("stream contains a different endpoint tuple")
        if int(row["ip.frag_offset"] or 0) or flag(row["ip.flags.mf"]):
            raise ValueError("fragmented IP packets require separate reassembly review")
        payload = bytes.fromhex(row["tcp.payload"].replace(":", ""))
        declared = int(row["tcp.len"])
        if len(payload) != declared or declared > int(row["frame.cap_len"]):
            raise ValueError("captured TCP payload is shorter or longer than declared")
        result.append({"frame": int(row["frame.number"]), "direction": direction,
                       "raw_sequence": int(row["tcp.seq_raw"]), "syn": flag(row["tcp.flags.syn"]),
                       "fin": flag(row["tcp.flags.fin"]), "payload": payload,
                       "captured_frame_bytes": int(row["frame.cap_len"]),
                       "reported_frame_bytes": int(row["frame.len"])})
    return result


def intervals(rows):
    spans = sorted((row["sequence_start"], row["sequence_start"] + row["payload_bytes"])
                   for row in rows if row["payload_bytes"])
    merged = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def assemble(packets, direction):
    selected = [packet for packet in packets if packet["direction"] == direction]
    syns = {packet["raw_sequence"] for packet in selected if packet["syn"]}
    if len(syns) != 1:
        raise ValueError("missing or ambiguous SYN: initial byte origin is unverified")
    origin = (next(iter(syns)) + 1) % (2**32)
    segments = []
    for packet in selected:
        if not packet["payload"]:
            continue
        start = (packet["raw_sequence"] + int(packet["syn"]) - origin) % (2**32)
        end = start + len(packet["payload"])
        if end > MAX_SPAN:
            raise ValueError("sequence span exceeds this bounded lab parser")
        segments.append({"frame": packet["frame"], "direction": direction,
                         "sequence_start": start, "payload_bytes": len(packet["payload"]),
                         "captured_frame_bytes": packet["captured_frame_bytes"],
                         "reported_frame_bytes": packet["reported_frame_bytes"],
                         "payload": packet["payload"]})
    extent = max((segment["sequence_start"] + segment["payload_bytes"] for segment in segments), default=0)
    data, present, owners = bytearray(extent), bytearray(extent), array("I", [0]) * extent
    overlap = 0
    for segment in sorted(segments, key=lambda item: item["frame"]):
        for offset, value in enumerate(segment["payload"], segment["sequence_start"]):
            if present[offset]:
                overlap += 1
                if data[offset] != value:
                    raise ValueError("conflicting bytes share a TCP sequence position")
            else:
                data[offset], present[offset], owners[offset] = value, 1, segment["frame"]
    if present.count(0):
        raise ValueError("missing TCP bytes within SYN-to-last-payload bounds")
    metadata = [{key: value for key, value in segment.items() if key != "payload"} for segment in segments]
    summary = {"direction": direction, "payload_segments": len(segments),
               "summed_segment_payload_bytes": sum(segment["payload_bytes"] for segment in segments),
               "unique_sequence_bytes": len(data), "overlapping_sequence_bytes": overlap,
               "missing_bytes_within_observed_bounds": 0, "fin_seen": any(packet["fin"] for packet in selected),
               "sequence_intervals": intervals(metadata)}
    return bytes(data), owners, summary, metadata


def http_messages(data, owners, role):
    messages, cursor = [], 0
    while cursor < len(data):
        split = data.find(b"\r\n\r\n", cursor, min(len(data), cursor + 65536))
        if split < 0:
            raise ValueError("incomplete or oversized HTTP header")
        header_end = split + 4
        lines = data[cursor:split].decode("latin-1").split("\r\n")
        record = {"ordinal": len(messages) + 1, "stream_start": cursor,
                  "header_bytes": header_end - cursor, "header_start_frame": owners[cursor]}
        if role == "request":
            match = re.fullmatch(r"(GET|POST) (/[^ ?#]*) HTTP/1\.[01]", lines[0])
            if not match:
                raise ValueError("request form outside this capture-specific parser")
            record.update(method=match[1], path=match[2])
        elif role == "response":
            match = re.fullmatch(r"HTTP/1\.[01] (200) .*", lines[0])
            if not match:
                raise ValueError("response form outside this capture-specific parser")
            record["status"] = int(match[1])
        else:
            raise ValueError("expected request or response role")
        headers = {}
        for line in lines[1:]:
            if ":" not in line or line.startswith((" ", "\t")):
                raise ValueError("unsupported HTTP header syntax")
            key, value = line.split(":", 1)
            key = key.casefold()
            if key in headers and key in ("content-length", "transfer-encoding"):
                raise ValueError("duplicate HTTP framing header")
            headers[key] = value.strip()
        if "transfer-encoding" in headers:
            raise ValueError("transfer coding requires a separate framing review")
        length = headers.get("content-length")
        if length is None:
            if role == "response" or record["method"] == "POST":
                raise ValueError("expected an explicit Content-Length")
            body_bytes = 0
        elif not re.fullmatch(r"[0-9]+", length):
            raise ValueError("invalid HTTP body length")
        else:
            body_bytes = int(length)
        end = header_end + body_bytes
        if end > len(data):
            raise ValueError("HTTP body is incomplete in the observed TCP bytes")
        record.update(body_bytes=body_bytes, stream_end=end,
                      header_end_frame=owners[header_end - 1],
                      message_end_frame=owners[end - 1],
                      completed_at_frame=max(owners[cursor:end]), body_complete_within_capture=True)
        messages.append(record)
        cursor = end
    return messages


def validate_dissector(requests, responses, tshark_http):
    request_rows = [row for row in tshark_http if row["http.request.method"]]
    response_rows = [row for row in tshark_http if row["http.response.code"]]
    if len(requests) != len(request_rows) or len(responses) != len(response_rows):
        raise ValueError("HTTP message count disagrees with independent tshark dissection")
    for message, row in zip(requests, request_rows):
        if (message["method"] != row["http.request.method"] or message["path"] != row["http.request.uri"]
                or message["completed_at_frame"] != int(row["frame.number"])
                or (row["http.content_length"] and message["body_bytes"] != int(row["http.content_length"]))):
            raise ValueError("request framing disagrees with tshark")
    for message, row in zip(responses, response_rows):
        if (message["status"] != int(row["http.response.code"])
                or message["body_bytes"] != int(row["http.content_length"])
                or message["completed_at_frame"] != int(row["frame.number"])):
            raise ValueError("response framing disagrees with tshark")


def validate_metadata(summary, messages, segments):
    summary_keys = {"executed_at_utc", "tshark_version", "source_url", "archive_sha256", "pcap_sha256",
                    "stream", "directions", "tshark_framing_agrees", "body_identity_verified", "payloads_exported"}
    segment_keys = {"frame", "direction", "sequence_start", "payload_bytes", "captured_frame_bytes", "reported_frame_bytes"}
    message_keys = {"ordinal", "stream_start", "header_bytes", "header_start_frame", "body_bytes", "stream_end",
                    "header_end_frame", "message_end_frame", "completed_at_frame", "body_complete_within_capture"}
    if (set(summary) != summary_keys or set(messages) != {"requests", "responses"}
            or any(set(row) != segment_keys for row in segments)
            or any(set(row) != message_keys | {"method", "path"} for row in messages["requests"])
            or any(set(row) != message_keys | {"status"} for row in messages["responses"])):
        raise ValueError("unexpected fields in metadata-only public output")
    if summary["source_url"] != SOURCE_URL or summary["archive_sha256"] != ARCHIVE_SHA256 or summary["pcap_sha256"] != PCAP_SHA256:
        raise ValueError("source digest drift")
    if summary["body_identity_verified"] or summary["payloads_exported"] or not summary["tshark_framing_agrees"]:
        raise ValueError("unsupported content identity or unverified framing claim")
    if (len(messages["requests"]) != 24 or len(messages["responses"]) != 24
            or len({row["frame"] for row in segments}) != len(segments)
            or any(row["direction"] not in ("client_to_server", "server_to_client")
                   or row["payload_bytes"] <= 0 or row["sequence_start"] < 0 for row in segments)):
        raise ValueError("unexpected message count or segment metadata")
    for direction in ("client_to_server", "server_to_client"):
        selected = [row for row in segments if row["direction"] == direction]
        checked = summary["directions"][direction]
        if set(checked) != {"direction", "payload_segments", "summed_segment_payload_bytes", "unique_sequence_bytes",
                            "overlapping_sequence_bytes", "missing_bytes_within_observed_bounds", "fin_seen",
                            "sequence_intervals", "http_header_bytes", "http_body_bytes"}:
            raise ValueError("unexpected fields in directional byte evidence")
        merged = intervals(selected)
        unique = sum(end - start for start, end in merged)
        summed = sum(row["payload_bytes"] for row in selected)
        if (merged != [[0, unique]] or checked["sequence_intervals"] != merged
                or checked["unique_sequence_bytes"] != unique or checked["summed_segment_payload_bytes"] != summed
                or checked["overlapping_sequence_bytes"] != summed - unique
                or checked["payload_segments"] != len(selected)):
            raise ValueError("byte coverage differs from per-frame sequence evidence")
        group = messages["requests" if direction == "client_to_server" else "responses"]
        owners = array("I", [0]) * unique
        for row in sorted(selected, key=lambda item: item["frame"]):
            for offset in range(row["sequence_start"], row["sequence_start"] + row["payload_bytes"]):
                if not owners[offset]:
                    owners[offset] = row["frame"]
        cursor = 0
        for message in group:
            if (message["stream_start"] != cursor or message["stream_end"] != cursor + message["header_bytes"] + message["body_bytes"]
                    or not message["body_complete_within_capture"]):
                raise ValueError("HTTP message bounds do not account for the stream")
            header_end = cursor + message["header_bytes"]
            if (message["header_start_frame"] != owners[cursor]
                    or message["header_end_frame"] != owners[header_end - 1]
                    or message["message_end_frame"] != owners[message["stream_end"] - 1]
                    or message["completed_at_frame"] != max(owners[cursor:message["stream_end"]])):
                raise ValueError("HTTP frame references disagree with sequence coverage")
            cursor = message["stream_end"]
        if cursor != unique or checked["http_header_bytes"] != sum(row["header_bytes"] for row in group) or checked["http_body_bytes"] != sum(row["body_bytes"] for row in group):
            raise ValueError("HTTP byte accounting differs from TCP coverage")


def render(summary, messages):
    lines = ["# TCP byte coverage and HTTP direction check", "",
             "The earlier case reports a large declared HTTP response and two impossible ARP frame lengths. This follow-up checks captured TCP payload bytes rather than adding reported frame lengths. It does not decode, execute, export or identify HTTP body content.", "",
             f"The pinned OTRF archive and PCAPNG hashes match `run_public.py`. Offline extraction used {summary['tshark_version']} on {summary['executed_at_utc']}. Only stream 0's known lab tuple, 192.168.1.4:59559 and 192.168.56.40:8888, is reassembled. Each direction starts at the observed SYN plus one sequence position; sequence arithmetic is modulo 2^32 and the parser refuses gaps, conflicting overlaps, IP fragmentation or oversized spans.", "",
             "| Direction relative to 192.168.1.4 | Payload segments | Summed segment bytes | Unique sequence bytes | Repeated sequence bytes | HTTP headers | HTTP bodies |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for key, label in (("client_to_server", "Outbound to server"), ("server_to_client", "Inbound from server")):
        row = summary["directions"][key]
        lines.append(f"| {label} | {row['payload_segments']} | {row['summed_segment_payload_bytes']} | {row['unique_sequence_bytes']} | {row['overlapping_sequence_bytes']} | {row['http_header_bytes']} | {row['http_body_bytes']} |")
    largest = max(messages["responses"], key=lambda row: row["body_bytes"])
    lines += ["", "## Largest response", "",
              f"Response {largest['ordinal']} has a declared body length of **{largest['body_bytes']:,} bytes**. Its headers begin in frame **{largest['header_start_frame']}**; the last required captured byte is available by frame **{largest['completed_at_frame']}**, where tshark displays the reassembled HTTP response. The sequence coverage contains that complete body length, followed by later parseable messages. It travels **server to client**, not out from the client. This supports a captured inbound HTTP-body byte count; it does not identify NTDS.dit, show a file was written, establish an operator or prove exfiltration.", "",
              f"The independent HTTP dissector agrees on all **{len(messages['requests'])} requests and {len(messages['responses'])} responses**: method/path or status, response Content-Length, and the completion-frame references. The capture-specific reader follows GET/POST and explicit Content-Length framing, rejecting transfer coding, repeated framing headers and incomplete bodies rather than guessing. Its scope is deliberately narrower than a general HTTP implementation.", "",
              "## Evidence and limits", "",
              "The [per-frame segment table](segments.csv) contains sequence offsets and lengths only. [Message metadata](messages.json) links HTTP bounds to header and completion frames. [Validation results](validation.json) separate summed segment payload, unique stream bytes, HTTP headers and HTTP bodies. Body bytes, body hashes, cookies and command content are omitted. The original pinned capture is read locally and is not republished.", "",
              "No holes were observed between each direction's observed SYN and last captured payload. That is a bounded capture observation, not proof that every future byte of the connection was captured or that an application saved a file. TCP flags, request timing, packet annotations and file names do not establish body provenance. Repeated sequence bytes can reflect retransmission or capture duplication; they must not be counted twice without reviewing the capture context. The earlier ARP `frame.len` anomalies remain and are excluded from TCP-payload accounting.", "",
              "## Reproduce", "", "```powershell",
              "python stream_coverage.py --archive C:\\path\\to\\pinned_capture.zip --wsl",
              "python -m unittest discover -s tests -v", "```", "",
              "Use `--wsl` only on Windows with the already-installed Ubuntu/tshark environment. On Linux, omit it and use tshark on PATH. All extraction is offline; there is no packet capture, live traffic generation, payload execution or endpoint action. Tests challenge missing and conflicting segments, wraparound, duplicate-byte accounting, HTTP truncation and mismatched dissector evidence.", "",
              "**Interview explanation:** First distinguish a packet's reported length, observed TCP payload, unique sequence bytes and HTTP body length. Then identify direction. A complete large response to a client still does not identify its content or establish a stolen-file transfer.", "",
              "This analysis was assistant-executed. Rafael's independent replay and explanation remain pending; the resume and platform-completion counts were not changed.", "",
              "References: [OTRF source and pinned hashes](../validation.json), [original packet case](../case.md), [host correlation](../host_network_case.md), [Wireshark TCP analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html), [HTTP/1.1 framing, RFC 9112 section 6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3).", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--wsl", action="store_true")
    args = parser.parse_args()
    raw = read_capture(args.archive)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "source.pcapng"
        path.write_bytes(raw)
        rows = tshark_fields(path, "tcp.stream == 0", TCP_FIELDS, args.wsl)
        http = tshark_fields(path, "tcp.stream == 0 && (http.request || http.response)", HTTP_FIELDS, args.wsl)
    packets = packet_rows(rows)
    groups, summaries, segments = {}, {}, []
    for direction, role in (("client_to_server", "request"), ("server_to_client", "response")):
        data, owners, detail, selected = assemble(packets, direction)
        messages = http_messages(data, owners, role)
        groups["requests" if role == "request" else "responses"] = messages
        detail.update(http_header_bytes=sum(row["header_bytes"] for row in messages),
                      http_body_bytes=sum(row["body_bytes"] for row in messages))
        summaries[direction] = detail
        segments += selected
    validate_dissector(groups["requests"], groups["responses"], http)
    if len(groups["requests"]) != 24 or len(groups["responses"]) != 24:
        raise ValueError("pinned capture no longer produces its 24 HTTP exchanges")
    version_command = ["wsl.exe", "-e", "tshark", "--version"] if args.wsl else ["tshark", "--version"]
    version = subprocess.run(version_command, check=True, capture_output=True, text=True).stdout.splitlines()[0].rstrip(".")
    summary = {"executed_at_utc": datetime.now(timezone.utc).isoformat(), "tshark_version": version,
               "source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256, "pcap_sha256": PCAP_SHA256,
               "stream": 0, "directions": summaries, "tshark_framing_agrees": True,
               "body_identity_verified": False, "payloads_exported": False}
    validate_metadata(summary, groups, segments)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, value in (("messages.json", groups), ("validation.json", summary)):
        (OUTPUT / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    columns = ["frame", "direction", "sequence_start", "payload_bytes", "captured_frame_bytes", "reported_frame_bytes"]
    with (OUTPUT / "segments.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=columns)
        writer.writeheader(); writer.writerows(sorted(segments, key=lambda row: row["frame"]))
    (OUTPUT / "case.md").write_text(render(summary, groups), encoding="utf-8")
    print(json.dumps({"directions": summaries, "requests": len(groups["requests"]),
                      "responses": len(groups["responses"]), "body_identity_verified": False}))


if __name__ == "__main__":
    main()
