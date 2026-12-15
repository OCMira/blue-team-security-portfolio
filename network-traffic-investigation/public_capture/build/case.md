# Public capture: HTTP polling review

Source: [OTRF attack-simulation capture](https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/network/empire_ninjacopy_dumping_ntds_dit_file_pcap.zip). The source names a NinjaCopy/NTDS.dit exercise. The network metadata below does not establish that a database file was copied or transferred.

- Source ZIP SHA-256: `323c0c0edb5fe6b8d93cc7dd2e2074ad3837cba70a6d4be0098840b9b7115597`
- Inner PCAPNG SHA-256: `988d68afa7a6caa415cb153ea3769b5b001950575da680c757de2162ca876b46`
- Captured packets: 961
- HTTP: 24 requests (20 GET, 4 POST) and 24 responses
- Observed request path set: /admin/get.php, /login/process.php, /news.php
- Median interval among later GET requests: 5.125 seconds

## Evidence from packet frames

| Frame | Relative time (s) | Direction | HTTP observation | PID comment |
| ---: | ---: | --- | --- | --- |
| 8 | 20.993 | 192.168.1.4 → 192.168.56.40:8888 | GET /admin/get.php | PID=6448 |
| 20 | 22.293 | 192.168.1.4 → 192.168.56.40:8888 | POST /news.php | PID=6448 |
| 28 | 22.867 | 192.168.1.4 → 192.168.56.40:8888 | POST /news.php | PID=4596 |
| 94 | 28.301 | 192.168.1.4 → 192.168.56.40:8888 | GET /login/process.php | PID=6448 |
| 459 | 89.790 | 192.168.1.4 → 192.168.56.40:8888 | GET /admin/get.php | PID=6448 |
| 804 | 92.198 | 192.168.1.4 → 192.168.56.40:8888 | POST /login/process.php | PID=6448 |
| 832 | 97.758 | 192.168.1.4 → 192.168.56.40:8888 | POST /admin/get.php | PID=2088 |
| 943 | 123.589 | 192.168.1.4 → 192.168.56.40:8888 | GET /login/process.php | PID=6448 |

All exported HTTP responses are status 200. Frame 793 advertises a large `Content-Length`; that header alone does not identify content or prove transfer of NTDS.dit.
The request destination is an IP literal in this capture. Background DNS traffic exists, but it is not evidence that DNS resolved this direct-IP HTTP destination.

## Capture quality

| Frame | Reported frame.len | Captured frame.cap_len | Protocol |
| ---: | ---: | ---: | --- |
| 306 | 1289772625 | 42 | ARP |
| 307 | 1289773229 | 60 | ARP |

The two ARP records report implausibly large original lengths while only 42 and 60 bytes were captured. Summing `frame.len` would create a false multi-gigabyte traffic estimate. Packet counts, HTTP methods, paths, and frame references remain usable for this limited case.

## Next investigation steps

Correlate the packet comments' PIDs with authorized host telemetry, review HTTP bodies only in an isolated evidence workflow, check the destination server's logs, and validate whether the named exercise produced an NTDS artifact. The network trace alone cannot show file provenance or credential exposure.
