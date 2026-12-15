# Public telemetry credential-access case

This project investigates **captured attack-simulation telemetry**, using [OTRF Security-Datasets' `psh_lsass_memory_dump_comsvcs` archive](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip). Unlike the portfolio's invented event fixtures, this archive contains 184 recorded Windows Security and Sysmon events from a lab. The archive is included with [OTRF's MIT licence](source/LICENSE-OTRF.txt) and a pinned SHA-256 checksum. It is not a production incident or a TryHackMe/Hack The Box completion.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python analyze.py
```

Read the [case report](build/demo/case.md) and [JSON analysis](build/demo/analysis.json). The script verifies the source archive checksum, numbers its rows, and links a Security 4688 process-creation record, Sysmon 1 process creation, two Sysmon 10 LSASS access records, and a Sysmon 11 dump-file creation through PID and process GUID. It excludes 66 other process-access events from that chain. Tests remove or corrupt the linking evidence to ensure the chain breaks.

One Security 1102 log-clear event appears earlier in the archive. It is retained as context rather than assigned to the process chain. `TimeCreated` and `UtcTime` disagree substantially in many records, so the report uses source-local `TimeCreated` for ordering only and makes no claim about exact UTC time.

**Analyst conclusion:** The linked records support a strong credential-dump *review lead*. The capture does not contain dump contents or prove credentials were recovered or used. A real analyst would validate process ancestry, file content/hash under safe handling, account activity, and log completeness before final disposition.

**Interview summary:** “I investigated a public lab capture with 184 genuine event records, linked Security and Sysmon evidence by PID and process GUID, excluded unrelated process-access events, and documented a timestamp inconsistency and what the logs cannot prove.”
