# Public telemetry credential-access case

This project investigates **captured attack-simulation telemetry**, using [OTRF Security-Datasets' `psh_lsass_memory_dump_comsvcs` archive](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip). Unlike the portfolio's invented event fixtures, this archive contains 184 recorded Windows Security and Sysmon events from a lab. The archive is included with [OTRF's MIT licence](source/LICENSE-OTRF.txt) and a pinned SHA-256 checksum. It is not a production incident or a TryHackMe/Hack The Box completion.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python analyze.py
```

Read the [case report](build/demo/case.md) and [JSON analysis](build/demo/analysis.json). The script verifies the source archive checksum, numbers its rows, and links a Security 4688 process-creation record, Sysmon 1 process creation, two Sysmon 10 LSASS access records, and a Sysmon 11 dump-file creation. The Security/Sysmon process join checks host, PID, image, command line, and a five-second source-local time window. The access records must match the process GUID, source PID, host, and Sysmon channel; both report the same LSASS target GUID and PID. The file record must match the process GUID, image, host, and Sysmon channel. It excludes 66 other Sysmon process-access events from that chain. Thirteen tests challenge the joins with wrong hosts, channels, PIDs, process images, conflicting or missing LSASS identity, altered log-clear actors, mismatched audit sessions, and a changed source clock.

The [local Elastic Security lab](docs/elastic-siem-lab.md) ingests a restricted projection of the 36 captured Security records and five synthetic controls into Elasticsearch 9.6.0. Its EQL API run returned only the same-session L036 → L017 pair. An enabled Kibana detection rule also produced **one correlation parent alert with two building-block records**, linked to those same source ancestors. The [read-only validator](elastic_alert_validate.py) checks the indexed projection, source intervals, rule definition and alert lineage; its [machine result](build/elastic_lab/alert_validation.json) excludes all five controls. This is a self-managed captured-data lab, not live EDR or production monitoring; Rafael's independent replay remains pending.

Two independent Security 4656 handle-request records, R006 and R009, corroborate the LSASS access lead through the same host, rundll32 PID and image, Process object name, access masks, and source-local time window. Security 4663 records R005 and R003 report use of their respective handle IDs. Both handle request/use pairs also share R017's host, account, domain, and Logon ID within five source-local seconds, strengthening the same-session evidence. The handle records do not establish that the dump file contains credentials. [Microsoft describes 4656 as a handle request](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) and [4663 as an access-right use record](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663).

Security 1102 row R036 records an audit-log clear 26.134 seconds before Security 4688 row R017. Its human-formatted Subject block matches the process creator's host, account, domain, and Logon ID. This supports a same-session review lead, without proving that the process cleared the log or that the clear was intended to hide the dump attempt. Altered actor, host, and time tests withdraw the link. `TimeCreated` and `UtcTime` disagree substantially in many records. In the four core Sysmon records, `UtcTime` is 57,599.962–57,599.993 seconds ahead of `TimeCreated`, almost 16 hours. The Security records lack `UtcTime`, so the report uses source-local `TimeCreated` for cross-channel joins and ordering; it does not assign a timezone or claim exact UTC time.

The child record reports a PowerShell parent GUID. Twenty-five other Sysmon records corroborate that GUID, PID, host, and image, but the archive has no Sysmon Event 1 for the parent; its creation and earlier ancestry remain unverified. The two LSASS access records report `0x1fffff` and `0x1410` masks and call traces containing `comsvcs.dll`; one also reports `dbgcore.dll`. These are reported fields, not proof of recovered credentials or DLL integrity.

The five-second Security/Sysmon join window is suitable for this captured sequence, whose matching records are seven milliseconds apart. It is an analysis parameter, not a general rule for different log pipelines.

**Analyst conclusion:** The linked records support a strong credential-dump *review lead*. The capture does not contain dump contents or prove credentials were recovered or used. A real analyst would validate process ancestry, file content/hash under safe handling, account activity, and log completeness before final disposition.

**Interview summary:** “I investigated a public lab capture with 184 recorded events, linked Security and Sysmon evidence by PID and process GUID, and excluded unrelated process-access events. A log-clear event shares the process creator's logon session shortly before the attempt, but I kept that as a review lead rather than claiming causation. I also documented a timestamp inconsistency and what the logs cannot prove.”
