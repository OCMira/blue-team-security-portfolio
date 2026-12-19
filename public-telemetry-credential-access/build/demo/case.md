# Public telemetry: credential-access investigation

Source: [OTRF Security-Datasets attack-simulation capture](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip). The source archive is MIT-licensed; attribution and licence are included. This is captured lab telemetry, not a production incident or a TryHackMe/HTB completion.

- Archive SHA-256: `0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae`
- Records reviewed: 184
- Candidate process chains: 1
- Other Sysmon process-access events outside the selected chain: 66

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

The 2 LSASS access records agree on target GUID `{39e4a257-f131-5f8b-0c00-000000000700}` and PID 756; the source PID also matches the selected rundll32 process.
The access records report these masks and call-trace modules (module names only; a reported stack is not proof of DLL integrity):

| Source row | GrantedAccess | Selected reported modules |
| --- | --- | --- |
| R074 | `0x1fffff` | comsvcs.dll, dbgcore.dll |
| R076 | `0x1410` | comsvcs.dll |

### Independent Security audit corroboration

[Security 4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) records request handles to a Process object named `lsass.exe`; [Security 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) records report use of those same handle IDs. The joins check host, hex/decimal PID, process image, object path, handle ID, logon ID, mask, and a five-second source-local window. The masks are reported values, not a claim that credential bytes were recovered.

| Sysmon 10 | Security 4656 | Security 4663 | Handle | Requested mask |
| --- | --- | --- | --- | --- |
| R074 | R006 | R005 | `0x170` | `0x1fffff` |
| R076 | R009 | R003 | `0x160` | `0x1410` |

The Security handle request/use pair(s) R006 / R005, R009 / R003 also match process creator R017 on host, account, domain, Logon ID, and a five-second source-local window. This extends the same-session observation beyond process creation; it does not identify who operated the tools.

The child process records parent GUID `{39e4a257-d445-5f8c-2c03-000000000700}`. 25 other Sysmon records agree on that parent GUID, PID, host, and reported parent image (for example R094, R108, R109). No parent Sysmon Event 1 appears in this archive, so its creation time and full ancestry cannot be independently reconstructed here.

For the 4 core Sysmon records, `UtcTime` minus `TimeCreated` ranges from 57599.962 to 57599.993 seconds. The Security records have no `UtcTime` field, so the cross-channel joins use source-local `TimeCreated`; the offset is not assigned to a timezone.

## Context and limits

Security 1102 R036 reports the audit log was cleared 26.134 seconds before Security 4688 R017. Its human-formatted Subject block matches the process creator's host, account, domain, and Logon ID. [Microsoft documents 1102 as a log-clear event](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102) and [4688 Logon ID as a correlation field](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688). This supports a shared logon-session review lead, not proof that the rundll32 process cleared the log or that the clear was intended to conceal this activity.

148 records have a greater than one-minute difference between `TimeCreated` and `UtcTime`; example source rows: R037, R038, R039, R040, R041. The report uses `TimeCreated` only to order records within this capture and does not assign an absolute UTC time.
The capture records a `.dmp` file path and process access but does not include the file contents, prove valid credentials were recovered, or show who initiated the commands. Validate host image, process ancestry, file hash/content under safe handling, and related authentication activity in a real investigation.
