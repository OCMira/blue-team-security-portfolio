# Captured-case interview drill

These are practice prompts for three investigations of OTRF attack-simulation captures. They are portfolio exercises, not employment incidents or Hack The Box/TryHackMe completions. Reproduce the linked analyses, close the answer sections, and explain each case aloud in about two minutes. The cases have evidence gaps; stating those gaps is part of a good SOC answer. This document does not record that Rafael has rehearsed the cases.

## 1. Windows credential-access lead

Open the [184-record case report](../public-telemetry-credential-access/build/demo/case.md), [derived analysis](../public-telemetry-credential-access/build/demo/analysis.json), and [public-engine session join](../sentinel-kql-detection-lab/docs/captured-session-join-kql-review.md). The local archive has a pinned SHA-256 hash and its licence is included in the [project](../public-telemetry-credential-access/README.md).

**Explain aloud:** What joins the process creation, LSASS access, and dump-file creation? Which separate Windows Security records support the lead? What can you conclude about the earlier audit-log clear?

<details>
<summary>Evidence and answer check</summary>

- Security 4688 R017 and Sysmon 1 R107 agree on host, PID 4824, image, command line, and source-local time. Sysmon 10 R074/R076 and Sysmon 11 R075 share the process GUID; the two access records agree on LSASS target GUID and PID. The report excludes 66 other Sysmon 10 records from this chain.
- Security 4656 R006/R009 request LSASS Process handles, and Security 4663 R005/R003 report uses of the respective handle IDs. Both request/use pairs share R017's host, account, domain, and Logon ID. These records corroborate access and the session context; they do not show recovered credentials.
- Security 1102 R036 reports an audit-log clear 26.134 seconds before R017. The human-formatted actor in R036 matches R017's host, account, domain, and Logon ID. That supports a same-session review lead, not proof that rundll32 cleared the log or that the clear was meant to conceal this attempt.
- A case-specific KQL join on a safe projection returned L036 → L017 and excluded five synthetic counterexamples with changed session, host, account, or timing. Its opaque session labels and elapsed-time fields are derived for this public demo; the query was not deployed in Sentinel.
- The [self-managed Elastic Security stage](../public-telemetry-credential-access/docs/elastic-siem-lab.md) also indexed the 36-record Security projection and five controls. Its enabled EQL detection rule produced one parent alert plus two building-block documents, with the same L036/L017 source ancestry. A read-only check compares all indexed fields/intervals with the pinned projection and validates group membership. Three alert-index documents are not three incidents. The automated execution is recorded; Rafael's independent replay is still pending.
- The [Kibana Cases workflow](../public-telemetry-credential-access/build/case_workflow/case.md) attaches that parent to a real local training case and records two evidence/closure notes. Server activity shows open -> in-progress -> closed; a fresh read verifies the result. The source alert statuses remain unchanged because syncing is off. Explain why administrative case closure is different from resolving an alert or containing a host. The execution is assistant-performed and is not professional ITSM experience.
- The archive has no dump bytes or parent Sysmon Event 1. Core Sysmon `UtcTime` values are nearly 16 hours ahead of `TimeCreated`; use source-local `TimeCreated` for this case and request authoritative clock/context evidence before asserting UTC chronology.

</details>

**Challenge questions:** If the Security 4688 PID alone matched, would you join it? If the 1102 Logon ID differed, would you still call it a same-session lead? Why does the Elastic result contain three alert-index records for one sequence? What file and authentication evidence would you seek before saying credentials were obtained?

Before moving to the packet case, practise the Windows case's [Filebeat troubleshooting follow-up](../public-telemetry-credential-access/build/filebeat_ingestion/case.md). Explain why `test config` passed while the first pass indexed zero events: all 42 were rejected with duplicate `@timestamp` fields. Removing the redundant explicit timestamp from the field allowlist and deliberately replaying the controlled input produced 41 source/control documents plus one quarantined synthetic JSON error. Explain how the exact read-back and EQL checks distinguish transport from detection. The collector was stopped, but graceful shutdown, restart/rotation and delivery guarantees remain unverified. This execution was assistant-performed; independently replay it before claiming hands-on familiarity.

For the Windows follow-up, also independently replay the [bounded outage/restart case](../public-telemetry-credential-access/build/filebeat_recovery/case.md). Explain how 40 queued events, zero acknowledgements, a recovered 40-action ledger, two matching registry offsets and a quiet unchanged-file restart support that one sequence. Then explain why stable document IDs can conceal resends, why the version-1/ledger checks help, and why a successful normal restart says nothing about power loss, rotation or exactly-once delivery. The held `C_BEFORE_CLEAR` append is synthetic; the 36 source Security projections are captured lab data.

For a separate static-file challenge, review the [signed-vendor YARA case](../public-telemetry-credential-access/static_triage/README.md). Explain why a positive memory-API-string match does not prove process injection, why `WriteProcessMemory` can appear as a string without appearing in the selected static imports, and why that absence does not exclude dynamic resolution. Show the package-hash and Windows signature observations, distinguish them from behaviour, and explain the four harmless controls. A zero PE timestamp is not a meaningful build date. This is assistant-executed preparation; independently replay it before claiming personal familiarity.

## 2. Packet-to-host investigation

Open the [packet review](../network-traffic-investigation/public_capture/build/case.md), [host correlation](../network-traffic-investigation/public_capture/build/host_network_case.md), and [Sigma switch review](../sigma-detection-pack/build/captured_rule_review.md). The source PCAPNG and host ZIP are separately pinned and verified; the repository keeps safe derived fields rather than republishing the raw PowerShell command.

**Explain aloud:** Which observations attribute the HTTP flow to a process? What supports the named NTDS copy target, and what still does not prove data transfer?

<details>
<summary>Evidence and answer check</summary>

- PCAP frame 8 has the HTTP flow. Security 5156 host line 123 matches its endpoint tuple and PowerShell PID 6448. Sysmon 1 line 1478 records that PID and process GUID; Sysmon 3 line 2881 matches the same GUID and tuple. Security 4688 line 76 corroborates the process start with the same host, PID, image, command, and user.
- Sysmon 11 line 9153 records creation of `C:\Windows\Temp\ntds-copy.dit` by that process. PowerShell 800 line 12210 records a command naming `ntds.dit` and the copy target. No source-file bytes, copied-file hash, or outbound transfer of that file are established.
- The packet and host exported clocks differ by about 19 hours. A separate [ingestion quality check](../ingestion-quality-lab/build/case.md) shows `+19h` `UtcTime` flags for Sysmon 1/11 and `-14h41m` for Sysmon 3 within this separately linked process chain, so one global correction would distort part of it. Packet PID comments at frames 28 and 832 conflict with host attribution; the WFP tuple and Sysmon process GUID are stronger links. Two implausible packet length fields must not be used as traffic-volume proof.
- The [sequence-aware byte check](../network-traffic-investigation/public_capture/build/stream_coverage/case.md) agrees with tshark on all 24 request/response boundaries. Stream 0 contains 888 outbound and 500,408 inbound HTTP-body bytes; the largest body is 424,526 inbound bytes. Its headers start in frame 461 while tshark displays the reassembled response at frame 793. No gaps occur within the observed bounds, but neither direction has an observed FIN. These counts do not identify a file, prove exfiltration or exclude other transfers. Body data is not published and Rafael's independent replay remains pending.
- The existing encoded-PowerShell Sigma rule misses the captured `-enc` process. An unpromoted candidate matches it. One hit in a lab capture does not measure production precision or recall, and the rule's fictional approved-user exception needs validation.
- The [local Elasticsearch backend review](../sigma-detection-pack/build/elastic_backend/case.md) converts that baseline and candidate with pySigma and executes both queries on 16 safe captured projections plus eight synthetic controls. Plain keyword fields miss two case-variation matches and fail to exclude a case-varied inventory account; explicit normalisation changes those outcomes. Both variants still match the fictional benign maintenance control C08. This is search-API evidence, not an enabled Sigma alert rule or live EDR capture. Rafael's independent replay remains pending.

</details>

**Challenge questions:** Why is a shared PID alone insufficient? Which clock fields would you distrust here? Would a large HTTP response or a filename prove exfiltration? What benign PowerShell activity would you test before enabling the Sigma candidate?

## 3. AWS role and S3 review

Open the [103-record CloudTrail-style case](../cloudtrail-iam-investigation/public_capture/build/case.md) and [validation metrics](../cloudtrail-iam-investigation/public_capture/build/validation.json). The script verifies source hashes and compares credential identifiers only in memory.

**Explain aloud:** How do the STS events relate to the S3 calls? What would you tell a lead analyst about the `GetObject` requests, actor attribution, and missing evidence?

<details>
<summary>Evidence and answer check</summary>

- Five `AssumeRole` records are present; three name the role/session seen in 11 S3 calls. Full role/session ARN, account, principal ID, session issuer, and session creation time support the link. A separate collector-role pair is excluded.
- An in-memory access key ID comparison links the STS credential response at source line 44 to all 11 S3 calls. The public outputs omit key IDs, tokens, and response bodies. This supports credential continuity within the selected capture, not how the CLI obtained credentials or who operated it.
- The two `GetObject` calls name `ring.txt` and have no `errorCode`, but the export has null response elements and no file bytes or destination proof. The dataset's filename is not evidence of exfiltration.
- Export order has 28 timestamp reversals, and the same source IP value appears under different identities. Sort by exported timestamp and use event IDs and role/session fields; do not assign actor identity from IP alone.

</details>

**Challenge questions:** Would `GetObject` with no error prove a successful transfer? Could the AWS CLI user-agent establish credential provenance? What account, S3, instance, and network records would you request next?

## Final self-check

For each case, answer these without reading the key: (1) name two source references, (2) state the strongest join fields, (3) name a plausible alternative explanation, (4) identify missing evidence, and (5) give the next authorized analyst action. If a join field is changed or removed, the relevant project tests should withdraw or narrow the claim. Run those tests and inspect the generated case before using any line in a resume or interview.

These projects show analysis of public lab captures. Describe [the Log Analytics demo stage](../sentinel-kql-detection-lab/README.md) as a demo, and do not claim a deployed Sentinel rule, live EDR use, production incident response, or a platform-lab completion without separate evidence.
