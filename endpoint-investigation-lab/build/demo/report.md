# Endpoint investigation report

Synthetic Defender-style endpoint telemetry; not Microsoft Defender telemetry

Events reviewed: 23; review leads: 3.

## benign_inventory — WKST-32

Process tree (parent GUID → process GUID):

- `[root] → E-P1` explorer.exe (E01)
- `E-P1 → E-P2` powershell.exe (E02)

Persistence evidence: E04.
Network: E03 192.0.2.10:443.

Event timeline:

| UTC time | ID | Type | Detail |
| --- | --- | --- | --- |
| 2026-12-15T05:00:00Z | E01 | process | explorer.exe |
| 2026-12-15T05:01:00Z | E02 | process | powershell.exe -EncodedCommand RwBlAHQALQBIAG8AcwB0AA== |
| 2026-12-15T05:02:00Z | E03 | network | 192.0.2.10:443 |
| 2026-12-15T05:03:00Z | E04 | scheduled_task | C:\Program Files\Inventory\agent.exe |

**Lead:** none from these three rules.

## benign_office — WKST-31

Process tree (parent GUID → process GUID):

- `[root] → D-P1` winword.exe (D01)
- `D-P1 → D-P2` wscript.exe (D02)

Persistence evidence: none.
Network: none.

Event timeline:

| UTC time | ID | Type | Detail |
| --- | --- | --- | --- |
| 2026-12-15T04:00:00Z | D01 | process | winword.exe template.docx |
| 2026-12-15T04:01:00Z | D02 | process | wscript.exe C:\Scripts\format.vbs |

**Lead:** none from these three rules.

## benign_service — SRV-04

Process tree (parent GUID → process GUID):

- `[root] → F-P1` cmd.exe (F01)
- `F-P1 → F-P2` sc.exe (F02)

Persistence evidence: F03.
Network: none.

Event timeline:

| UTC time | ID | Type | Detail |
| --- | --- | --- | --- |
| 2026-12-15T06:00:00Z | F01 | process | cmd.exe |
| 2026-12-15T06:01:00Z | F02 | process | sc.exe create InventorySvc binPath= C:\Program Files\Inventory\agent.exe |
| 2026-12-15T06:02:00Z | F03 | service | C:\Program Files\Inventory\agent.exe |

**Lead:** none from these three rules.

## encoded_powershell — WKST-22

Process tree (parent GUID → process GUID):

- `[root] → B-P1` explorer.exe (B01)
- `B-P1 → B-P2` powershell.exe (B02)

Persistence evidence: B04.
Network: B03 198.51.100.55:8443.

Event timeline:

| UTC time | ID | Type | Detail |
| --- | --- | --- | --- |
| 2026-12-15T02:00:00Z | B01 | process | explorer.exe |
| 2026-12-15T02:01:00Z | B02 | process | powershell.exe -EncodedCommand SQBFAFgA |
| 2026-12-15T02:02:00Z | B03 | network | 198.51.100.55:8443 |
| 2026-12-15T02:03:00Z | B04 | scheduled_task | C:\Users\Public\update.exe |

**Lead:** encoded_powershell_persistence (high review). Evidence: B01, B02, B03, B04.

## office_script — WKST-21

Process tree (parent GUID → process GUID):

- `[root] → A-P1` winword.exe (A01)
- `A-P1 → A-P2` wscript.exe (A02)

Persistence evidence: A04.
Network: A03 203.0.113.50:443.

Event timeline:

| UTC time | ID | Type | Detail |
| --- | --- | --- | --- |
| 2026-12-15T01:00:00Z | A01 | process | winword.exe report.docm |
| 2026-12-15T01:01:00Z | A02 | process | wscript.exe C:\Users\analyst\AppData\Local\Temp\update.vbs |
| 2026-12-15T01:02:00Z | A03 | network | 203.0.113.50:443 |
| 2026-12-15T01:03:00Z | A04 | registry | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater |

**Lead:** office_script_network (high review). Evidence: A01, A02, A03, A04.

## service_install — SRV-03

Process tree (parent GUID → process GUID):

- `[root] → C-P1` cmd.exe (C01)
- `C-P1 → C-P2` sc.exe (C02)
- `[root] → C-P3` services.exe (C05)
- `C-P3 → C-P4` update.exe (C06)

Persistence evidence: C03.
Network: C04 203.0.113.77:443.

Event timeline:

| UTC time | ID | Type | Detail |
| --- | --- | --- | --- |
| 2026-12-15T03:00:00Z | C01 | process | cmd.exe |
| 2026-12-15T03:01:00Z | C02 | process | sc.exe create UpdaterSvc binPath= C:\Users\Public\update.exe |
| 2026-12-15T03:02:00Z | C03 | service | C:\Users\Public\update.exe |
| 2026-12-15T03:03:00Z | C05 | process | services.exe |
| 2026-12-15T03:04:00Z | C06 | process | C:\Users\Public\update.exe |
| 2026-12-15T03:05:00Z | C04 | network | 203.0.113.77:443 |

**Lead:** user_writable_service (high review). Evidence: C01, C02, C03, C05, C06, C04.

## Escalation

Validate the account owner, parent process, command content, destination, file signature, and change ticket. Preserve original event exports. Escalate if execution and persistence are unauthorized; do not contain a host solely from this synthetic rule output.
