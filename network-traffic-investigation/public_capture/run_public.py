"""Reproduce a public attack-simulation traffic review with offline tshark."""

import csv
import hashlib
import io
import json
import statistics
import subprocess
import tempfile
import urllib.request
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SOURCE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/network/empire_ninjacopy_dumping_ntds_dit_file_pcap.zip"
ARCHIVE_SHA256 = "323c0c0edb5fe6b8d93cc7dd2e2074ad3837cba70a6d4be0098840b9b7115597"
PCAP_SHA256 = "988d68afa7a6caa415cb153ea3769b5b001950575da680c757de2162ca876b46"
CLIENT, SERVER = "192.168.1.4", "192.168.56.40"


def read_capture(archive_path: Path | None = None) -> bytes:
    if archive_path:
        archive = archive_path.read_bytes()
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            archive = response.read()
    digest = hashlib.sha256(archive).hexdigest()
    if digest != ARCHIVE_SHA256:
        raise ValueError(f"source archive hash mismatch: {digest}")
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        names = bundle.namelist()
        if len(names) != 1 or not names[0].endswith(".pcapng"):
            raise ValueError("unexpected source archive contents")
        pcap = bundle.read(names[0])
    if hashlib.sha256(pcap).hexdigest() != PCAP_SHA256:
        raise ValueError("PCAP hash mismatch")
    return pcap


def fields(pcap: Path, display_filter: str, names: list[str]) -> list[dict]:
    command = ["tshark", "-r", str(pcap), "-Y", display_filter, "-T", "fields", "-E", "separator=/t"]
    for name in names:
        command += ["-e", name]
    output = subprocess.run(command, check=True, capture_output=True, text=True).stdout
    return [dict(zip(names, line.split("\t"))) for line in output.splitlines() if line.strip()]


def analyze(requests: list[dict], responses: list[dict], anomalies: list[dict], packet_count: int) -> dict:
    methods = {method: sum(item["http.request.method"] == method for item in requests) for method in ("GET", "POST")}
    paths = sorted({item["http.request.uri"] for item in requests})
    client_pair = all(item["ip.src"] == CLIENT and item["ip.dst"] == SERVER for item in requests)
    server_pair = all(item["ip.src"] == SERVER and item["ip.dst"] == CLIENT for item in responses)
    regular = [float(item["frame.time_relative"]) for item in requests if item["http.request.method"] == "GET" and
               float(item["frame.time_relative"]) >= 28]
    intervals = [round(regular[i] - regular[i - 1], 3) for i in range(1, len(regular))]
    large_responses = [item for item in responses if int(item.get("http.content_length") or 0) >= 100000]
    bad_lengths = [item for item in anomalies if int(item["frame.len"]) > 1000000 and int(item["frame.cap_len"]) < 100]
    return {"source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256, "pcap_sha256": PCAP_SHA256,
            "capture_packets": packet_count, "http_requests": len(requests), "http_responses": len(responses),
            "methods": methods, "paths": paths, "request_direction_consistent": client_pair,
            "response_direction_consistent": server_pair, "response_codes": sorted({item["http.response.code"] for item in responses}),
            "median_get_interval_seconds": round(statistics.median(intervals), 3) if intervals else None,
            "large_response_frames": [int(item["frame.number"]) for item in large_responses],
            "implausible_length_frames": [int(item["frame.number"]) for item in bad_lengths],
            "frame_count_warning": "Reported frame.len is implausible for two 42/60-byte captured ARP records; do not sum frame.len for traffic volume"}


def write_csv(path: Path, rows: list[dict], columns: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def report(result: dict, requests: list[dict], responses: list[dict], anomalies: list[dict]) -> str:
    lines = ["# Public capture: HTTP polling review", "", f"Source: [OTRF attack-simulation capture]({result['source_url']}). The source names a NinjaCopy/NTDS.dit exercise. The network metadata below does not establish that a database file was copied or transferred.", "",
             f"- Source ZIP SHA-256: `{result['archive_sha256']}`", f"- Inner PCAPNG SHA-256: `{result['pcap_sha256']}`",
             f"- Captured packets: {result['capture_packets']}", f"- HTTP: {result['http_requests']} requests ({result['methods']['GET']} GET, {result['methods']['POST']} POST) and {result['http_responses']} responses",
             f"- Observed request path set: {', '.join(result['paths'])}", f"- Median interval among later GET requests: {result['median_get_interval_seconds']} seconds", "",
             "## Evidence from packet frames", "", "| Frame | Relative time (s) | Direction | HTTP observation | PID comment |", "| ---: | ---: | --- | --- | --- |"]
    selected = {8, 20, 28, 94, 459, 804, 832, 943}
    for item in requests:
        if int(item["frame.number"]) in selected:
            lines.append(f"| {item['frame.number']} | {float(item['frame.time_relative']):.3f} | {item['ip.src']} → {item['ip.dst']}:{item['tcp.dstport']} | {item['http.request.method']} {item['http.request.uri']} | {item['frame.comment'] or 'none'} |")
    lines += ["", f"All exported HTTP responses are status {', '.join(result['response_codes'])}. Frame {result['large_response_frames'][0] if result['large_response_frames'] else 'none'} advertises a large `Content-Length`; that header alone does not identify content or prove transfer of NTDS.dit.",
              "The request destination is an IP literal in this capture. Background DNS traffic exists, but it is not evidence that DNS resolved this direct-IP HTTP destination.", "",
              "## Capture quality", "", "| Frame | Reported frame.len | Captured frame.cap_len | Protocol |", "| ---: | ---: | ---: | --- |"]
    for item in anomalies:
        lines.append(f"| {item['frame.number']} | {item['frame.len']} | {item['frame.cap_len']} | {item['_ws.col.Protocol']} |")
    lines += ["", "The two ARP records report implausibly large original lengths while only 42 and 60 bytes were captured. Summing `frame.len` would create a false multi-gigabyte traffic estimate. Packet counts, HTTP methods, paths, and frame references remain usable for this limited case.", "",
              "## Next investigation steps", "", "Correlate the packet comments' PIDs with authorized host telemetry, review HTTP bodies only in an isolated evidence workflow, check the destination server's logs, and validate whether the named exercise produced an NTDS artifact. The network trace alone cannot show file provenance or credential exposure.", ""]
    return "\n".join(lines)


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Analyze public OTRF PCAP with tshark")
    parser.add_argument("--archive", type=Path, help="already-downloaded source ZIP; otherwise fetch from OTRF")
    args = parser.parse_args()
    pcap = read_capture(args.archive)
    request_columns = ["frame.number", "frame.time_epoch", "frame.time_relative", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.stream", "http.request.method", "http.request.uri", "frame.comment"]
    response_columns = ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "http.response.code", "http.content_length"]
    anomaly_columns = ["frame.number", "frame.len", "frame.cap_len", "_ws.col.Protocol"]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "source.pcapng"
        path.write_bytes(pcap)
        requests = fields(path, "http.request", request_columns)
        responses = fields(path, "http.response", response_columns)
        anomalies = fields(path, "frame.len > 1000000", anomaly_columns)
        packet_count = len(fields(path, "frame", ["frame.number"]))
    result = analyze(requests, responses, anomalies, packet_count)
    output = ROOT / "build"
    output.mkdir(parents=True, exist_ok=True)
    write_csv(output / "requests.csv", requests, request_columns)
    write_csv(output / "responses.csv", responses, response_columns)
    write_csv(output / "frame_anomalies.csv", anomalies, anomaly_columns)
    (output / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(result, requests, responses, anomalies), encoding="utf-8")
    print(f"{result['http_requests']} HTTP requests; {result['http_responses']} responses; {len(result['implausible_length_frames'])} frame-length anomalies")


if __name__ == "__main__":
    main()
