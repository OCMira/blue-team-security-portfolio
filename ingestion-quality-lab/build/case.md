# Security event ingestion quality review

This reproducible ingestion run read three [OTRF public lab archives](https://github.com/OTRF/Security-Datasets) under the [repository MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE), plus two clearly labelled synthetic `.eml` fixtures. The [source manifest](manifest.json) pins every archive and fixture hash. The [normalized event export](events.csv) contains only selected safe fields; no PowerShell commands, message bodies, STS tokens, access key IDs, or AWS response objects are copied.

| Source | Normalized records | Time handling |
| --- | ---: | --- |
| Captured Windows event export | 13,969 | Retains reported `@timestamp`; flags conflicting Sysmon `UtcTime`. |
| Captured AWS API export | 103 | Retains reported `@timestamp`; native `eventTime` is absent. |
| Captured Linux auditd log | 2 | Groups multipart lines by audit epoch and serial. |
| Synthetic `.eml` fixtures | 2 | Converts the untrusted Date header to UTC. |

All 14,076 records passed the minimal schema and timestamp parser, and normalized IDs are unique. This says nothing about upstream log completeness. The AWS source has 28 time reversals in file order; records must be sorted before building a timeline. Its 5 STS credential responses were intentionally omitted from the export.

The Windows source has two distinct Sysmon time-offset clusters: 10,121 records are approximately 19 hours ahead in `UtcTime`, and 325 network/DNS records are approximately 14 hours 41 minutes behind the exported `@timestamp`. 3,523 other Windows records have only the exported time field. The pipeline does **not** apply a global time correction, because these offsets conflict. The [host/packet correlation case](../../network-traffic-investigation/public_capture/build/host_network_case.md) uses a specific checked anchor for its own limited join.

### Clock quality inside one investigated process

The source references below come from the already investigated packet-to-host case. They are selected by local record ID and checked against event kind, source line, and a common host (`DC01.pandalab.com`); no command content is exported.

| Source row | Event kind | Time quality |
| --- | --- | --- |
| JSON line 76 | `Security:4688` | `exported_timestamp_only` |
| JSON line 123 | `Security:5156` | `exported_timestamp_only` |
| JSON line 1478 | `Microsoft-Windows-Sysmon/Operational:1` | `utc_time_offset_+19h` |
| JSON line 2881 | `Microsoft-Windows-Sysmon/Operational:3` | `utc_time_offset_-14h41m` |
| JSON line 9153 | `Microsoft-Windows-Sysmon/Operational:11` | `utc_time_offset_+19h` |
| JSON line 12210 | `Windows PowerShell:800` | `exported_timestamp_only` |

The linked Sysmon 1 and 11 rows carry `+19h` flags, while the linked Sysmon 3 row carries `-14h41m`. The [host/packet case](../../network-traffic-investigation/public_capture/build/host_network_case.md) checks their common process GUID and connection fields. This seven-column export omits those join fields, so the linkage is sourced to that separate case, not inferred from this CSV. A global time correction would distort at least one part of this process sequence.

The Linux source has 12 lines forming 2 complete execution groups. Joining `SYSCALL`, `EXECVE`, and `PROCTITLE` by audit serial avoids counting each line as a separate process. The email records are synthetic; their Date headers are sender-controlled and are not treated as trusted delivery timestamps.

## Data contract and limitations

The seven exported columns are `source`, `record_id`, `source_ref`, `reported_time_utc`, `event_kind`, `origin`, and `time_quality`. A record ID is an ingestion-local reference, not always a native event ID. `reported_time_utc` preserves the source time after parsing; `time_quality` states its limits. No event is discarded silently. The [validation summary](validation.json) reports zero rejected records for these verified inputs; malformed and duplicate controls in the tests demonstrate the failure path.

The output is suitable for provenance review and parser testing. It is not a SIEM deployment, production telemetry, or proof of incident activity. An operational pipeline would add trusted delivery timestamps, schema versioning, source permissions, retention policy, and replay/backfill checks before enabling detections.
