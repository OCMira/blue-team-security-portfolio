# Packet-level network investigation lab

This lab builds a **harmless, synthetic 30-packet PCAP** and analyzes it offline with real `tshark` and Suricata tools. The review sequence has DNS resolution, an HTTP text fetch, an HTTP POST with the literal body `demo=synthetic`, and a TLS ClientHello SNI for the same `.test` domain. A second client performs a benign DNS, HTTP health check, and TLS sequence. No socket is opened by the generator.

A [second stage](public_capture/README.md) investigates a licensed public attack-simulation PCAPNG from OTRF with tshark. It preserves source hashes and packet-frame evidence, and documents a capture-length anomaly that would distort traffic-volume analysis.

See the [analyst case report](build/case_report.md), [packet evidence CSV](build/packet_evidence.csv), [four Suricata alert summaries](build/suricata_alerts.json), [validation JSON](build/validation.json), and [PCAP](samples/synthetic_network.pcap). The report identifies each observation by frame number and states what cannot be concluded from this capture.

## Reproduce

The Python generator uses the standard library. `run_lab.py` needs command-line `tshark` and `suricata` on `PATH`. This project was executed in Ubuntu under WSL with TShark 4.6.4 and Suricata 8.0.3.

```bash
python3 -m unittest discover -s tests -v
python3 run_lab.py
```

The runner regenerates the PCAP, extracts DNS/HTTP/TLS fields with `tshark`, runs the four local Suricata rules, validates the five review observations and four benign observations, and writes the case report. Runtime logs in `build/suricata/` are excluded from Git; the compact alert summary is retained. The sample PCAP and exported results allow review without installing the tools.

## Packet pivots

These Wireshark/tshark display filters were checked on the committed PCAP:

```text
dns.qry.name == "updates-review.example.test"
http.request and ip.addr == 203.0.113.66
tls.handshake.extensions_server_name == "updates-review.example.test"
tcp.stream == 1
```

The [local Suricata rules](rules/local.rules) match the fixture's exact domain, IP, HTTP paths, and TLS SNI. They are demonstration rules; real detections need broader behavioral conditions, approved-service lists, and measured false-positive rates. The [regression tests](tests/test_network_lab.py) ensure the POST is required for the chain and that an alert on the benign client fails validation.

## Scope

All IP addresses are documentation ranges (`192.0.2.0/24` and `203.0.113.0/24`), and both domains end in `.test`. The HTTP text is non-executable. A TLS ClientHello reveals SNI but no encrypted application content. The packet sequence is not a real intrusion, real exfiltration, or a live capture. A future authorized THM/HTB or public network lab should add real capture provenance and tool exports before making a claim about hands-on investigation of external traffic.

**Interview summary:** “I generated a safe PCAP, verified the frames with tshark, wrote Suricata rules, and correlated DNS, HTTP, and TLS metadata into a case timeline. I tested a benign control and documented that the PCAP cannot prove malware or exfiltration.”
