# Incoming shift handover — public lab exercise

Prepared 2026-12-20. This is a retrospective practice brief, not a live incident handover or proof of employment experience.
Validation: 2 cases and 16 source references checked against committed exports.

Review priority is a lab workflow choice; it is not a confirmed incident severity.

## OTRF-WIN-001: PowerShell network flow and named NTDS copy target

- **Review priority:** urgent review
- **Status:** open for validation
**Actions performed:** None; retrospective public lab analysis only.

**Handover summary:** A captured lab PowerShell process owns an HTTP flow, logs a NinjaCopy command naming ntds.dit, and creates the named copy target. The copied bytes and outbound file transfer are unverified.

### Source-backed observations

| Source locator | Checked value | Analyst note |
| --- | --- | --- |
| [packet frame 8](../../network-traffic-investigation/public_capture/build/requests.csv) | `http.request.method` = `GET` | First reviewed HTTP request on the flow. |
| [host source line 123](../../network-traffic-investigation/public_capture/build/host_evidence.csv) | `event_id` = `5156`; `process_id` = `6448` | Windows Filtering Platform ties the flow to PID 6448. |
| [host source line 1478](../../network-traffic-investigation/public_capture/build/host_evidence.csv) | `event_id` = `1`; `process_id` = `6448`; `process_guid` = `{fe86be69-80bd-64b8-d804-000000001000}` | Sysmon process start for the same PID and process GUID. |
| [host source line 2881](../../network-traffic-investigation/public_capture/build/host_evidence.csv) | `event_id` = `3`; `process_id` = `6448`; `process_guid` = `{fe86be69-80bd-64b8-d804-000000001000}`; `source_ip` = `192.168.1.4`; `source_port` = `59559`; `destination_ip` = `192.168.56.40`; `destination_port` = `8888` | Sysmon network event matches the process GUID and HTTP flow tuple. |
| [host source line 9153](../../network-traffic-investigation/public_capture/build/host_evidence.csv) | `target_filename` = `C:\Windows\Temp\ntds-copy.dit`; `event_id` = `11`; `process_id` = `6448`; `process_guid` = `{fe86be69-80bd-64b8-d804-000000001000}` | Sysmon file-create record for the named target. |
| [host source line 12210](../../network-traffic-investigation/public_capture/build/host_evidence.csv) | `source_path_named` = `True`; `event_id` = `800` | PowerShell 800 logs a NinjaCopy command naming the source and target. |
| [quality normalized record windows:1478](../../ingestion-quality-lab/build/events.csv) | `time_quality` = `utc_time_offset_+19h`; `event_kind` = `Microsoft-Windows-Sysmon/Operational:1`; `origin` = `DC01.pandalab.com` | The linked process-start record has a +19-hour UtcTime offset flag. |
| [quality normalized record windows:2881](../../ingestion-quality-lab/build/events.csv) | `time_quality` = `utc_time_offset_-14h41m`; `event_kind` = `Microsoft-Windows-Sysmon/Operational:3`; `origin` = `DC01.pandalab.com` | The linked network record has a contradictory -14-hour-41-minute flag. |
| [quality normalized record windows:9153](../../ingestion-quality-lab/build/events.csv) | `time_quality` = `utc_time_offset_+19h`; `event_kind` = `Microsoft-Windows-Sysmon/Operational:11`; `origin` = `DC01.pandalab.com` | The linked file-create record returns to the +19-hour flag. |
| [packet frame 28](../../network-traffic-investigation/public_capture/build/requests.csv) | `frame.comment` = `PID=4596` | Packet PID comment conflicts with the host flow owner. |
| [packet frame 832](../../network-traffic-investigation/public_capture/build/requests.csv) | `frame.comment` = `PID=2088` | A second packet PID comment conflicts with the host flow owner. |

### Known limits and open questions

- The linked Sysmon process/file rows have +19-hour UtcTime flags, but the network row has a -14-hour-41-minute flag; do not apply one global time correction.
- File contents and hashes are unavailable, so this case does not prove copied database bytes or exfiltration.
- Packet PID comments are annotations and cannot replace the WFP and Sysmon flow attribution.

### Incoming shift actions

- **incoming analyst** — Preserve and hash the named target if available in an authorized lab; compare it with the source file. Approval required: yes.
- **incident lead** — Request server-side logs and review HTTP body evidence in an isolated workflow. Approval required: yes.

**Escalation trigger:** Escalate promptly if an authorized review confirms sensitive file contents, credential exposure, or continued outbound activity.

## OTRF-AWS-001: Instance-role S3 object access review

- **Review priority:** standard review
- **Status:** open for validation
**Actions performed:** None; retrospective public lab analysis only.

**Handover summary:** A captured AWS lab export links an EC2 role session to S3 list and GetObject requests. It does not show how the CLI obtained credentials or how many bytes, if any, were transferred.

### Source-backed observations

| Source locator | Checked value | Analyst note |
| --- | --- | --- |
| [aws source line 42](../../cloudtrail-iam-investigation/public_capture/build/events.csv) | `event_name` = `AssumeRole`; `role_session` = `i-0317f6c6b66ae9c40` | EC2 service assumes the instance role later seen in S3 records. |
| [aws source line 45](../../cloudtrail-iam-investigation/public_capture/build/events.csv) | `event_name` = `ListObjects`; `identity_arn` = `arn:aws:sts::123456789123:assumed-role/MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0/i-0317f6c6b66ae9c40` | Assumed-role S3 bucket listing. |
| [aws source line 80](../../cloudtrail-iam-investigation/public_capture/build/events.csv) | `event_name` = `GetObject`; `identity_arn` = `arn:aws:sts::123456789123:assumed-role/MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0/i-0317f6c6b66ae9c40`; `object_key` = `ring.txt` | First request naming ring.txt. |
| [aws source line 103](../../cloudtrail-iam-investigation/public_capture/build/events.csv) | `event_name` = `GetObject`; `identity_arn` = `arn:aws:sts::123456789123:assumed-role/MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0/i-0317f6c6b66ae9c40`; `object_key` = `ring.txt` | Second request naming ring.txt. |

### Excluded or control evidence

| Source locator | Checked value | Analyst note |
| --- | --- | --- |
| [aws source line 40](../../cloudtrail-iam-investigation/public_capture/build/events.csv) | `role_session` = `i-044b1baf4c96e1b62`; `role_arn` = `arn:aws:iam::123456789123:role/MordorLogCollectorStack-LogCollectorRole-1JJTG88NNY4KN` | A different collector-role session is excluded from this S3 lead. |

### Known limits and open questions

- The source IP value is shared by IAM-user and assumed-role records; it cannot identify the caller here.
- GetObject response fields are null and no object content or byte count is present.
- Five source STS credential-response objects are excluded from the published safe export.

### Incoming shift actions

- **incoming analyst** — Confirm object access outcome, version, and request metrics in authoritative S3 and CloudTrail records. Approval required: no.
- **cloud owner** — Check whether the role/session and AWS CLI use were approved for the instance. Approval required: no.

**Escalation trigger:** Escalate if object content or destination evidence confirms unauthorized data access or role-credential misuse.
