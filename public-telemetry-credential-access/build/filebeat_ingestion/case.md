# Filebeat transport and rejected-event investigation

**Result, 23 December 2026:** an actual Filebeat 9.6.0 foreground process shipped all **36 captured Security projections and five labelled synthetic controls** into a dedicated Elasticsearch 9.6.0 index. One deliberately malformed JSON line was isolated in a second index. A complete read-back checked every source field, document identifier and source-local interval. EQL again returned **L036 → L017**, 26.134 seconds apart, with no negative control in that sequence. This extends the existing captured-data case; it is not live endpoint collection.

## Scope and evidence

The [pinned OTRF archive](../../source/psh_lsass_memory_dump_comsvcs.zip) contains 184 recorded lab events. The existing safe projection selects 36 Security events, replaces raw Logon IDs with opaque session labels, and excludes command payloads and formatted messages. Five synthetic counterexamples change host, user, session or timing. Filebeat read only a controlled 10,973-byte NDJSON file containing those 41 projections and the additional malformed line. It did not read Windows event channels, other host files or an EDR sensor.

The official Windows ZIP was downloaded from Elastic and checked against its separately retrieved SHA512 sidecar before extraction and execution. The [machine evidence](evidence.json) pins the archive URL, checksum, 55,391,668-byte size, software versions, safe records, quarantine control and actual EQL result. Credentials, shipper registry, raw process logs, local file paths and agent identifiers remain outside the repository.

| Check | Observed result |
| --- | --- |
| Valid index `soc-filebeat-captured-security-v1` | Exactly 41 documents; captured/control identifiers preserved through `ndjson.document_id` |
| Source comparison | All projected fields match the pinned source/control rows; one shared rebasing origin retains every interval |
| Transport stamps | All valid records report `agent.type: filebeat`, `agent.version: 9.6.0`, `input.type: filestream` |
| Quarantine index `soc-filebeat-json-quarantine-v1` | Exactly one record, the known synthetic malformed line, with `error.type: json` |
| Detection parity | Complete EQL response contains only captured L036 → L017 |
| Runtime scope | One controlled file; foreground run; no service installation, monitoring listener or new detection rule |

## A real failure and the correction

The first pass indexed **zero** documents in either index. Its private event-data log contained **42 HTTP 400 rejections**, each identifying a duplicate `@timestamp` field. The public [failure summary](initial_failure.json) records these counts without exporting raw logs or machine metadata. A configuration syntax check had passed; that alone did not establish that events reached Elasticsearch.

In that pass, the explicit `include_fields` list contained `@timestamp`. Removing that entry fixed the observed duplicate serialization. Elastic documents that this processor retains `@timestamp` automatically. After stopping the first process, the same controlled input was deliberately replayed using a separate registry directory. The original input, failed-pass state and logs were preserved privately. The corrected pass produced the expected 41 valid documents and one quarantine record. This was an explicit replay after dropped events, not evidence of automatic outage recovery.

The [configuration generator and validators](../../filebeat_ingestion.py) retain the source clock and only reviewed fields. The valid index uses strict mappings; JSON decoding errors are routed separately. Six added offline tests challenge changed source fields or timing, missing/duplicate identifiers, private file metadata, wrong transport stamps, a changed quarantine message and incomplete or wrong EQL results. Together with the existing captured-case, alert and Cases checks, **32 project tests pass**.

## Limits and next analyst action

The [run-control observation](run_control.json) records an interrupt to the owned foreground session, its exit, and zero remaining processes at the exact executable path. A graceful shutdown log was not observed, so clean registry shutdown is **not verified**. A fresh read-back after stopping the collector still passed.

The input is a safe projection of recorded lab events, not raw EVTX or live Windows telemetry. Timestamps use a synthetic recent origin; original UTC timing is not asserted. Agent stamps help check transport, not endpoint detection. This stage tests one corrected pass: rotation, restart behaviour, backpressure, recovery and delivery guarantees remain untested. The dedicated index is outside the existing enabled rule's scope; this stage ran EQL search only. The same-session sequence remains a review lead, not proof of causation or credential disclosure.

Execution was performed by the assistant. Rafael's independent replay and explanation are pending; the resume and platform-lab completion count were not changed. Before describing this in an interview, independently show why a running collector and valid configuration can coexist with zero indexed events, inspect rejection reasons, and reconcile source counts, quarantine counts and query output after a controlled correction.

References: [filestream NDJSON parser and host-field option](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-filestream), [Elasticsearch output index routing](https://www.elastic.co/docs/reference/beats/filebeat/elasticsearch-output), [automatically retained fields](https://www.elastic.co/docs/reference/beats/filebeat/include-fields), [official installation guide](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-installation-configuration). See the [local reproduction notes](../../docs/filebeat-ingestion.md).
