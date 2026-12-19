# Security event ingestion quality lab

This project normalizes selected safe fields from three [OTRF captured lab archives](https://github.com/OTRF/Security-Datasets) and two synthetic email fixtures already in this portfolio. It tests a real SOC data problem: source events can have valid IDs and parseable times while still carrying conflicting clocks, unordered records, multipart audit lines, and fields that should not be republished.

The [analyst quality report](build/case.md) covers 14,076 normalized events. The [manifest](build/manifest.json) pins each public archive to a Git commit and ZIP/inner-file SHA-256 hashes. The [safe normalized CSV](build/events.csv) retains only source, local record ID, source reference, reported UTC time, event kind, origin, and time-quality flag. It excludes command lines, messages, email bodies, STS session tokens, access key IDs, and AWS response objects.

## Reproduce

Python 3.10+ and HTTPS access to the three pinned OTRF ZIPs are required. From this folder:

```bash
python ingest.py
python -m unittest discover -s tests -v
```

To use predownloaded copies, pass `--windows-archive PATH --aws-archive PATH --linux-archive PATH`. The script reads the two local `.eml` fixtures from `../mailshield-phishing-triage/samples`; they are labelled synthetic. It writes [validation metrics](build/validation.json), the full safe CSV, manifest, and case report. GitHub Actions checks the committed normalized output and error paths without fetching the upstream archives.

## What the quality checks found

- The Windows capture has 10,121 Sysmon events whose `UtcTime` is about 19 hours ahead of exported `@timestamp`, and 325 network/DNS events whose `UtcTime` is about 14 hours 41 minutes behind it. The pipeline flags both clusters and makes no global clock correction.
- The [packet-to-host case's](../network-traffic-investigation/public_capture/build/host_network_case.md) six source lines were checked against the normalized export by record ID, event kind, source line, and host. Within that separately verified process chain, Sysmon 1 and 11 carry `+19h` flags while Sysmon 3 carries `-14h41m`. The seven-field export does not contain the process GUID or flow tuple, so the join is attributed to the host case rather than inferred from this CSV. A changed flag withdraws the specific report claim.
- The AWS export contains 103 records, 28 timestamp reversals in source order, and five STS credential responses that are omitted from the published fields. It lacks native `eventTime`, so `@timestamp` is retained as a reported export time.
- Twelve captured Linux auditd lines form two execution events after grouping by epoch and audit serial. Each event has `SYSCALL`, `EXECVE`, and `PROCTITLE` parts.
- Two synthetic emails have Date headers converted to UTC and marked untrusted because sender-controlled headers are not delivery evidence.
- All 14,076 records passed the defined schema and timestamp parser with unique local IDs. Five tests verify duplicate, missing-timezone, incomplete audit group, wrong-archive, and focused source-reference failure paths. Zero rejected records does not establish complete upstream collection.

**Interview summary:** “I normalized public Windows, AWS, and Linux lab telemetry plus synthetic email headers into one seven-field contract. I flagged two contradictory Sysmon time offsets, 28 unordered AWS timestamps, and multipart Linux audit lines. The published export excludes command bodies and credential tokens. I kept source times with quality flags because a single clock correction would misorder part of the Windows evidence.”

The public archives come from OTRF's [MIT-licensed repository](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). They are lab captures, not production records or a SIEM deployment.
