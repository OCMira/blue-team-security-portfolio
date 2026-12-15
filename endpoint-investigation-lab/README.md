# Endpoint investigation lab

A synthetic endpoint investigation covering three suspicious paths and three benign lookalikes. The script reconstructs parent-child process relationships, attaches network and persistence events to process GUIDs, produces three evidence-linked review leads, and writes a case report.

**Telemetry scope:** The JSONL uses a compact, invented schema inspired by the kinds of process, network, registry, task, and service observations an endpoint tool may provide. It was **not exported from Microsoft Defender, Sysmon, or a real host**. `scenario` is a fixture grouping label, not a field a production analyst should expect. The rules are small training heuristics, not production detections.

## Run

Python 3.10+ standard library only:

```powershell
python -m unittest discover -s tests -v
python endpoint_case.py samples/synthetic_endpoint.jsonl --output build/demo
```

Review the generated [case report](build/demo/report.md) and [structured findings](build/demo/findings.json). The input is [23 synthetic events](samples/synthetic_endpoint.jsonl). The parser rejects duplicate event IDs, naive timestamps, missing process references, and missing parent processes.

## Paths and controls

| Scenario | Process and activity | Result | What to verify |
| --- | --- | --- | --- |
| `office_script` | Word → WScript → external connection → Run key | High review lead, A01–A04 | Document provenance, script content, destination, Run key value |
| `encoded_powershell` | Explorer → encoded PowerShell → external connection → scheduled task | High review lead, B01–B04 | Decode command safely, inspect task action and process ancestry |
| `service_install` | Cmd → `sc.exe create` → executable in `C:\Users\Public`; Services → `update.exe` → connection | High review lead, C01–C06 | Service binary hash/signature, install authority, actual service process |
| `benign_office` | Word → WScript with no network or persistence | No lead, D01–D02 | Confirm script purpose if another alert exists |
| `benign_inventory` | Encoded PowerShell with network and task, tagged with synthetic approved change `CHG-1001` | No lead, E01–E04 | Verify the ticket and full event scope before treating an alert as approved |
| `benign_service` | `sc.exe create` for a Program Files image, tagged `CHG-1002` | No lead, F01–F03 | Verify signer, path, owner, and ticket |

The change IDs are fixture assumptions. In a real investigation, a ticket label in telemetry is not proof of authorization. The code scopes its training suppression to events for one process GUID with the same change ID. If one linked event loses that tag, the encoded PowerShell lead returns; this is covered by a test.

## Analyst workflow

1. Confirm the source and timestamp of every event, then draw the process tree.
2. Correlate process GUIDs with outbound connections and persistence activity. This is stronger than matching by process name alone.
3. Check the account, endpoint owner, command/script content, destination, file hash/signature, and approved change record.
4. Preserve original event exports and escalate the three leads if execution or persistence is unauthorized. Do not contain a host solely because a training heuristic fired.

## Limits and next lab step

The rules do not evaluate command contents, domain reputation, signed binaries, or full EDR process ancestry. The service case links an installed image name to a process launched under `services.exe`; that name-only link needs a file hash or service configuration check in a real investigation. A future authorized Sysmon/Defender or HTB/THM lab should replace these invented observations with tool exports and record exact event IDs and screenshots. Until then, this project demonstrates an **endpoint investigation method on synthetic data**, not hands-on Defender or Sysmon experience.

**Interview summary:** “I linked process, network, and persistence records by process GUID for three attack-shaped scenarios, wrote an evidence table and escalation questions, and tested three benign controls. The dataset is synthetic, so I would validate the same workflow on real permitted telemetry before using it operationally.”
