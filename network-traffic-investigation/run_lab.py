"""Rebuild and verify the synthetic PCAP with tshark and Suricata.

Run from an environment with both command-line tools installed. No capture or
network connection is made; the tools read a generated file offline.
"""

import csv
import hashlib
import io
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
CAPTURE = ROOT / "samples" / "synthetic_network.pcap"
BUILD = ROOT / "build"
SURICATA = BUILD / "suricata"
FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "_ws.col.Protocol",
    "dns.qry.name",
    "dns.a",
    "http.request.method",
    "http.request.uri",
    "http.host",
    "tls.handshake.extensions_server_name",
    "tcp.stream",
)


def command(args: list[str]) -> subprocess.CompletedProcess:
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stderr[-1500:]}")
    return result


def item(rows: list[dict], **properties: str) -> dict:
    found = [row for row in rows if all(row.get(key) == value for key, value in properties.items())]
    if len(found) != 1:
        raise AssertionError(f"Expected one row for {properties}; found {len(found)}")
    return found[0]


def analyze(rows: list[dict], alerts: list[dict]) -> dict:
    suspicious = "192.0.2.25"
    target = "203.0.113.66"
    benign = "192.0.2.30"
    intranet = "192.0.2.80"
    domain = "updates-review.example.test"
    benign_domain = "intranet.example.test"

    evidence = [
        ("DNS query", item(rows, **{"ip.src": suspicious, "dns.qry.name": domain, "dns.a": ""})),
        ("DNS answer", item(rows, **{"ip.src": "192.0.2.53", "dns.qry.name": domain, "dns.a": target})),
        ("HTTP staged text fetch", item(rows, **{"ip.src": suspicious, "ip.dst": target, "http.request.method": "GET", "http.request.uri": "/stage.txt"})),
        ("HTTP collection-style POST", item(rows, **{"ip.src": suspicious, "ip.dst": target, "http.request.method": "POST", "http.request.uri": "/collect"})),
        ("TLS ClientHello SNI", item(rows, **{"ip.src": suspicious, "ip.dst": target, "tls.handshake.extensions_server_name": domain})),
    ]
    control = [
        ("DNS query", item(rows, **{"ip.src": benign, "dns.qry.name": benign_domain, "dns.a": ""})),
        ("DNS answer", item(rows, **{"ip.src": "192.0.2.53", "dns.qry.name": benign_domain, "dns.a": intranet})),
        ("HTTP health check", item(rows, **{"ip.src": benign, "ip.dst": intranet, "http.request.method": "GET", "http.request.uri": "/health"})),
        ("TLS ClientHello SNI", item(rows, **{"ip.src": benign, "ip.dst": intranet, "tls.handshake.extensions_server_name": benign_domain})),
    ]
    assert [int(row["frame.number"]) for _, row in evidence] == sorted(int(row["frame.number"]) for _, row in evidence)
    assert [int(row["frame.number"]) for _, row in control] == sorted(int(row["frame.number"]) for _, row in control)
    assert all(alert["src_ip"] == suspicious for alert in alerts)
    observed_sids = {alert["alert"]["signature_id"] for alert in alerts}
    assert observed_sids == {1000001, 1000002, 1000003, 1000004}, observed_sids

    def simplify(labelled: list[tuple[str, dict]]) -> list[dict]:
        return [
            {
                "observation": label,
                "frame": int(row["frame.number"]),
                "time_utc": datetime.fromtimestamp(float(row["frame.time_epoch"]), timezone.utc).isoformat(),
                "source": row["ip.src"],
                "destination": row["ip.dst"],
                "protocol": row["_ws.col.protocol"],
                "name_or_path": row["dns.qry.name"] or row["http.request.uri"] or row["tls.handshake.extensions_server_name"],
            }
            for label, row in labelled
        ]

    return {
        "capture_sha256": hashlib.sha256(CAPTURE.read_bytes()).hexdigest(),
        "packet_count": 30,
        "suspicious_sequence": simplify(evidence),
        "benign_control": simplify(control),
        "suricata_alert_sids": sorted(observed_sids),
        "suricata_alert_count": len(alerts),
        "passed": True,
    }


def report(result: dict, tshark_version: str, suricata_version: str) -> str:
    lines = [
        "# Network traffic investigation: synthetic DNS, HTTP, and TLS",
        "",
        "**Source:** Self-generated 30-packet PCAP; no live traffic, malware, or real external destinations. All IPs are documentation ranges and domains end in `.test`.",
        "",
        f"**Tools:** {tshark_version}; {suricata_version}.",
        f"**PCAP SHA-256:** `{result['capture_sha256']}`.",
        "",
        "## Review sequence",
        "",
        "| Frame | UTC | Observation | Source → destination | Value |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in result["suspicious_sequence"]:
        lines.append(f"| {row['frame']} | {row['time_utc']} | {row['observation']} | {row['source']} → {row['destination']} | `{row['name_or_path']}` |")
    lines.extend([
        "",
        "Frames 1–2 resolve the review domain to `203.0.113.66`. The same client then requests harmless text, posts the literal marker `demo=synthetic`, and sends a TLS ClientHello with the same domain in SNI. This sequence is a **review lead** because the events align in time and destination; it is not evidence of malware execution or real exfiltration.",
        "",
        "## Benign control",
        "",
        "| Frame | UTC | Observation | Source → destination | Value |",
        "| --- | --- | --- | --- | --- |",
    ])
    for row in result["benign_control"]:
        lines.append(f"| {row['frame']} | {row['time_utc']} | {row['observation']} | {row['source']} → {row['destination']} | `{row['name_or_path']}` |")
    lines.extend([
        "",
        f"Suricata produced {result['suricata_alert_count']} alerts with SIDs {', '.join(map(str, result['suricata_alert_sids']))}, all for the review client; none for the benign client. The rules match this fixture's exact indicators and are not general-purpose production detections.",
        "",
        "## Analyst decision and limits",
        "",
        "Priority: investigate if this pattern appears in authorized real telemetry. Pivot to endpoint process ownership, proxy logs, DNS history, destination context, and HTTP response body before deciding whether to escalate. The capture contains only a TLS ClientHello, so it cannot show encrypted application data. Synthetic IP/domain values carry no reputation meaning. TCP streams are handcrafted and short, without retransmissions or a complete TLS session. A real PCAP also needs capture provenance, clock checks, and privacy handling.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    BUILD.mkdir(exist_ok=True)
    SURICATA.mkdir(exist_ok=True)
    command([sys.executable, str(ROOT / "generate_capture.py"), "--output", str(CAPTURE)])
    for name in ("eve.json", "fast.log", "stats.log", "suricata.log"):
        path = SURICATA / name
        if path.exists():
            path.unlink()
    tshark_version = command(["tshark", "-v"]).stdout.splitlines()[0]
    suricata_version = command(["suricata", "-V"]).stdout.strip()
    args = [
        "tshark", "-r", str(CAPTURE), "-Y", "dns or http.request or tls.handshake.type == 1",
        "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d",
    ]
    for field in FIELDS:
        args.extend(["-e", field])
    csv_text = command(args).stdout
    (BUILD / "packet_evidence.csv").write_text(csv_text, encoding="utf-8")
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    frame_numbers = command(["tshark", "-r", str(CAPTURE), "-T", "fields", "-e", "frame.number"]).stdout.splitlines()
    if len(frame_numbers) != 30:
        raise AssertionError(f"Expected 30 frames; found {len(frame_numbers)}")
    command(["suricata", "-r", str(CAPTURE), "-S", str(ROOT / "rules" / "local.rules"), "-l", str(SURICATA)])
    alerts = [record for line in (SURICATA / "eve.json").read_text(encoding="utf-8").splitlines() if (record := json.loads(line)).get("event_type") == "alert"]
    alert_summary = [
        {
            "src_ip": alert["src_ip"],
            "dest_ip": alert["dest_ip"],
            "alert": {
                "signature_id": alert["alert"]["signature_id"],
                "signature": alert["alert"]["signature"],
            },
        }
        for alert in alerts
    ]
    (BUILD / "suricata_alerts.json").write_text(json.dumps(alert_summary, indent=2) + "\n", encoding="utf-8")
    result = analyze(rows, alerts)
    result["tshark_version"] = tshark_version
    result["suricata_version"] = suricata_version
    (BUILD / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (BUILD / "case_report.md").write_text(report(result, tshark_version, suricata_version), encoding="utf-8")
    print(f"Validated {result['packet_count']} packets, {len(result['suspicious_sequence'])} chain observations, {len(result['benign_control'])} benign observations, and {len(alerts)} Suricata alerts")


if __name__ == "__main__":
    main()
