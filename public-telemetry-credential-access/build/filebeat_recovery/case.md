# Filebeat outage, graceful checkpoint and restart validation

**Observed 23 December 2026:** 40 existing safe captured/control projections queued while a temporary loopback forwarding gate returned HTTP 503. Restoring that gate delivered all 40. Filebeat then stopped with exit code 0, the expected shutdown messages and a registry cursor at the exact input byte boundary. A second process reused the same input identity and registry. It forwarded no old records during a 12-second unchanged-file observation, then delivered one deliberately held control when that line was appended. The final index has **41 version-1 documents**, matching every projected source field and interval. EQL returned only **L036 → L017**, 26.134 seconds apart.

This is a deeper validation of the [previous transport exercise](../filebeat_ingestion/case.md), whose foreground interruptions did not establish clean shutdown. That earlier observation remains unchanged. This separate pass establishes two graceful stops and one controlled normal restart; it does not establish general delivery guarantees.

## Acceptance checks and actual evidence

| Phase | Evidence |
| --- | --- |
| Controlled unavailability | Two HTTP 503 gate responses; Filebeat metrics show 40 added events, 40 active pipeline events and zero output acknowledgements; the dedicated index contains zero documents |
| Gate restored | Exactly 40 forwarded bulk actions return item status 201; all 40 indexed fields/intervals match the pinned projection |
| First stop | Only the owned child and its helper share the dedicated console; CTRL_BREAK_EVENT is sent there; exit code 0 plus `Stopping filebeat` and `filebeat stopped.` messages |
| First checkpoint | One matching registry entry, committed offset **10,634 bytes**, exactly the 40-line file length |
| Same-state restart | Same input ID, file and registry; 12 seconds without another bulk action for the unchanged file; 40 documents still have version 1 |
| One append | Synthetic control `C_BEFORE_CLEAR` adds 300 bytes; the first 1,024 file bytes remain unchanged; exactly one additional action returns 201 |
| Second stop and final read | Same graceful-stop evidence; registry offset **10,934 bytes**; all 41 documents remain version 1; zero quarantine events; only the expected EQL pair |

The [machine evidence](evidence.json) includes the safe source projection, all 41 forwarded reference/status/operation entries, queue snapshot, checkpoints, stop proofs, counts and query result. The [controller](../../filebeat_recovery.py) verifies the official ZIP's SHA512 sidecar and compares the executed binary with that verified archive before launching it. It refuses an existing working directory or index, validates each forwarded document, and limits the temporary gate to authenticated loopback version/license reads and bulk writes to this exercise's index.

The gate controls only the test's output route. The actual Elasticsearch service remains running during the experiment; no existing index, detection rule, case or endpoint is stopped. Filebeat watches one exact generated file. Credentials, local paths, raw logs, console process IDs and registry keys remain private. The gate closes when the controller finishes, and a separate process check found zero owned Filebeat processes remaining.

## What this supports

The forwarded-ID ledger detects repeated attempts even if a stable document ID could hide an overwrite in a simple document count. Checking `_version: 1` provides a second check against overwrites. Matching both registry cursors to actual byte lengths and observing normal shutdown strengthens the checkpoint evidence; process exit alone would not do that. Complete indexed-field checks and EQL parity separately show that transport preserved the selected analysis fields.

Five added offline regression tests reject missing/repeated/rejected actions, overwritten documents, wrong offsets, missing stop messages, an unverified console scope, changed registry identity, absent outage/quiet observations, changed source fields, private metadata and a wrong EQL pair. **All 37 project tests pass.** Offline tests validate saved evidence; they do not run the Windows collector or substitute for its observed execution.

## Limits and interview use

This is one successful memory-queue outage/recovery and normal-stop restart/append sequence with 36 captured Security projections and five labelled synthetic controls. It does not test a crash, power loss, lost acknowledgements, disk queues, rotation, queue saturation or fleet scale. No repeated ID was observed in this bounded run; **exactly-once delivery is not claimed**. The 12-second quiet window is finite. Source timestamps are rebased, the full raw EVTX is not ingested, and there is no live EDR or production monitoring. The new index is outside the earlier enabled rule; this follow-up executes EQL search, not another scheduled alert rule.

Execution was assistant-performed. Rafael's independent replay and explanation remain pending; the resume and platform-completion counts were not changed. For an interview, independently demonstrate why document count alone can hide resends, what each registry offset means, and how an output-unavailability test differs from abrupt process failure or a lost acknowledgement.

References: [Filebeat memory queue](https://www.elastic.co/docs/reference/beats/filebeat/configuring-internal-queue), [registry flush and shutdown behaviour](https://www.elastic.co/docs/reference/beats/filebeat/configuration-general-options), [Microsoft console control-event scope](https://learn.microsoft.com/en-us/windows/console/generateconsolectrlevent), [console attachment rules](https://learn.microsoft.com/en-us/windows/console/attachconsole), [Python hidden child-process controls](https://docs.python.org/3/library/subprocess.html). [Reproduction instructions](../../docs/filebeat-recovery.md).
