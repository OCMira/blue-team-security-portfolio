# Public packet capture review

This is a second stage of the network investigation project using [OTRF Security-Datasets' public attack-simulation PCAPNG](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/network/empire_ninjacopy_dumping_ntds_dit_file_pcap.zip), distributed under its [MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The source is pinned by a Git commit and SHA-256 checksum in `run_public.py`. The raw capture is downloaded on demand; the repository contains only derived packet-field exports and the [analyst case](build/case.md).

## Reproduce

Requires Python 3.10+, `tshark` on `PATH`, and outbound HTTPS to fetch the pinned ZIP. From this folder in Ubuntu/WSL:

```bash
python3 run_public.py
python3 host_correlate.py
python3 -m unittest discover -s tests -v
```

The script verifies the ZIP and inner PCAPNG hashes, runs tshark, and writes [requests](build/requests.csv), [responses](build/responses.csv), [frame anomalies](build/frame_anomalies.csv), and [validation metrics](build/validation.json). It was run with tshark 4.6.4 on the public capture; 961 packets yielded 24 HTTP requests and 24 responses. GitHub Actions tests the committed exports; a fresh packet extraction requires tshark and the public source.

`host_correlate.py` separately verifies the [companion OTRF host archive](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip), scans 13,969 captured events, and joins selected Security, Sysmon, and PowerShell records to the packet flow. It produces a [cross-source analyst case](build/host_network_case.md), [five event-field rows](build/host_evidence.csv), and [join checks](build/host_network_validation.json). The source archives and full command text are not republished. Both scripts accept `--archive` for a predownloaded ZIP.

The source dataset name describes a NinjaCopy/NTDS.dit exercise. The trace itself shows repeated HTTP requests between private lab IPs, four POSTs, a roughly five-second GET cadence, and a response with a large declared `Content-Length`. These observations do not prove that an NTDS file was copied or sent. Two ARP records have implausible reported frame lengths despite only 42 and 60 captured bytes, so the case explicitly rejects a naive traffic-volume calculation.

**Interview summary:** “I repeated the packet investigation on a public attack-simulation capture, verified source hashes, extracted frame-level HTTP evidence with tshark, and caught two implausible length fields that would have created a false multi-gigabyte volume claim. The trace supports a polling review lead but not a conclusion about file exfiltration.”

**Cross-source follow-up:** “I joined the same flow to a Windows Filtering Platform connection and Sysmon process and file events. A logged NinjaCopy command names `ntds.dit`, and the process created the named target. The export and packet clocks differ by about 19 hours, two packet PID comments conflict with the host flow owner, and no copied-file bytes were available to verify.”
