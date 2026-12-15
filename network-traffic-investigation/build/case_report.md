# Network traffic investigation: synthetic DNS, HTTP, and TLS

**Source:** Self-generated 30-packet PCAP; no live traffic, malware, or real external destinations. All IPs are documentation ranges and domains end in `.test`.

**Tools:** TShark (Wireshark) 4.6.4.; This is Suricata version 8.0.3 RELEASE.
**PCAP SHA-256:** `f7be3ed809150144e62c58143d5d9c226eeb3f3f1bd62f3dcfd724dc1dcf289c`.

## Review sequence

| Frame | UTC | Observation | Source → destination | Value |
| --- | --- | --- | --- | --- |
| 1 | 2026-12-15T00:00:00+00:00 | DNS query | 192.0.2.25 → 192.0.2.53 | `updates-review.example.test` |
| 2 | 2026-12-15T00:00:01+00:00 | DNS answer | 192.0.2.53 → 192.0.2.25 | `updates-review.example.test` |
| 6 | 2026-12-15T00:00:06+00:00 | HTTP staged text fetch | 192.0.2.25 → 203.0.113.66 | `/stage.txt` |
| 12 | 2026-12-15T00:00:15+00:00 | HTTP collection-style POST | 192.0.2.25 → 203.0.113.66 | `/collect` |
| 18 | 2026-12-15T00:00:25+00:00 | TLS ClientHello SNI | 192.0.2.25 → 203.0.113.66 | `updates-review.example.test` |

Frames 1–2 resolve the review domain to `203.0.113.66`. The same client then requests harmless text, posts the literal marker `demo=synthetic`, and sends a TLS ClientHello with the same domain in SNI. This sequence is a **review lead** because the events align in time and destination; it is not evidence of malware execution or real exfiltration.

## Benign control

| Frame | UTC | Observation | Source → destination | Value |
| --- | --- | --- | --- | --- |
| 19 | 2026-12-15T00:00:35+00:00 | DNS query | 192.0.2.30 → 192.0.2.53 | `intranet.example.test` |
| 20 | 2026-12-15T00:00:36+00:00 | DNS answer | 192.0.2.53 → 192.0.2.30 | `intranet.example.test` |
| 24 | 2026-12-15T00:00:41+00:00 | HTTP health check | 192.0.2.30 → 192.0.2.80 | `/health` |
| 30 | 2026-12-15T00:00:51+00:00 | TLS ClientHello SNI | 192.0.2.30 → 192.0.2.80 | `intranet.example.test` |

Suricata produced 4 alerts with SIDs 1000001, 1000002, 1000003, 1000004, all for the review client; none for the benign client. The rules match this fixture's exact indicators and are not general-purpose production detections.

## Analyst decision and limits

Priority: investigate if this pattern appears in authorized real telemetry. Pivot to endpoint process ownership, proxy logs, DNS history, destination context, and HTTP response body before deciding whether to escalate. The capture contains only a TLS ClientHello, so it cannot show encrypted application data. Synthetic IP/domain values carry no reputation meaning. TCP streams are handcrafted and short, without retransmissions or a complete TLS session. A real PCAP also needs capture provenance, clock checks, and privacy handling.
