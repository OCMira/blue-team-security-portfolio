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

The [TCP byte-coverage follow-up](build/stream_coverage/case.md) now reconstructs stream 0 by sequence position and checks all 24 request/response message boundaries against an independent tshark HTTP dissection. It accounts for **888 outbound HTTP-body bytes** and **500,408 inbound HTTP-body bytes**, excluding headers. The largest **424,526-byte body is inbound**: its headers start at frame 461 and the reassembled response is displayed at frame 793. No holes or overlapping sequence bytes occur within the observed bounds, but no FIN was seen and body/file identity remains unverified. Only [metadata](build/stream_coverage/validation.json) is published. Twelve public-capture tests pass, including reordered/duplicate bytes, wraparound, conflicting overlap, missing segments, HTTP truncation and changed frame/direction evidence.

To reproduce that optional stage with the pinned ZIP, run `python stream_coverage.py --archive PATH`. On Windows with the already-installed Ubuntu/tshark environment, add `--wsl`. The bounded reader supports the framing present in this capture and rejects unsupported transfer coding rather than pretending to be a general HTTP implementation. It never executes or exports body data.

**Interview practice after independent replay:** Explain source-hash verification, frame-level HTTP evidence and why two implausible reported lengths must not create a multi-gigabyte volume claim. Then distinguish summed TCP payload, unique sequence bytes, HTTP headers and body bytes, and explain why the direction and byte count do not identify a stolen file. The new stream-coverage execution was assistant-performed; Rafael's own replay remains pending.

**Cross-source follow-up:** “I joined the same flow to a Windows Filtering Platform connection and Sysmon process and file events. A logged NinjaCopy command names `ntds.dit`, and the process created the named target. The export and packet clocks differ by about 19 hours, two packet PID comments conflict with the host flow owner, and no copied-file bytes were available to verify.”
