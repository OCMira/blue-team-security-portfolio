# Public telemetry: credential-access investigation

Source: [OTRF Security-Datasets attack-simulation capture](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip). The source archive is MIT-licensed; attribution and licence are included. This is captured lab telemetry, not a production incident or a TryHackMe/HTB completion.

- Archive SHA-256: `0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae`
- Records reviewed: 184
- Candidate process chains: 1
- Other Sysmon process-access events excluded by process GUID/target match: 66

## WORKSTATION5: LSASS dump review lead

- Account: `WORKSTATION5\wardog`
- Parent: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- Process GUID: `{39e4a257-d4ad-5f8c-3303-000000000700}`; PID 4824
- Dump path recorded: `C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp`
- Assessment: Process creation, LSASS access, and dump-file creation share a process GUID; dump contents and credential exposure are unverified

| TimeCreated (source-local) | Source row | Channel / Event ID | Observation |
| --- | --- | --- | --- |
| 2020-10-18 07:50:05.910 | R017 | Security / 4688 | rundll32 process creation |
| 2020-10-18 07:50:05.917 | R107 | Microsoft-Windows-Sysmon/Operational / 1 | rundll32 process creation |
| 2020-10-18 07:50:06.001 | R075 | Microsoft-Windows-Sysmon/Operational / 11 | dump file creation |
| 2020-10-18 07:50:06.001 | R076 | Microsoft-Windows-Sysmon/Operational / 10 | access to LSASS process |
| 2020-10-18 07:50:06.025 | R074 | Microsoft-Windows-Sysmon/Operational / 10 | access to LSASS process |

The Security 4688 and Sysmon 1 records match on host, PID 4824, image, command line, and a five-second source-local time window.
The Sysmon 10 and 11 events link through the process GUID and host, avoiding a broad claim based on `rundll32.exe` alone.

## Context and limits

A Security 1102 log-clear record appears at R036. It predates the selected process chain and is context for review, not proven part of the same action.
148 records have a greater than one-minute difference between `TimeCreated` and `UtcTime`; example source rows: R037, R038, R039, R040, R041. The report uses `TimeCreated` only to order records within this capture and does not assign an absolute UTC time.
The capture records a `.dmp` file path and process access but does not include the file contents, prove valid credentials were recovered, or show who initiated the commands. Validate host image, process ancestry, file hash/content under safe handling, and related authentication activity in a real investigation.
