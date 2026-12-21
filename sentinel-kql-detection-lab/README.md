# KQL detection lab: identity, endpoint, and audit triage

This project contains ten Kusto Query Language (KQL) hunting queries for common SOC review questions. I executed each query against Microsoft's **public Azure Monitor Log Analytics demo API** with synthetic inline events, checked the returned evidence identifiers, and exported the results in [`build/demo_validation.json`](build/demo_validation.json). Two separate captured checks run the unchanged [encoded PowerShell query 06](docs/captured-windows-kql-review.md) and [Security log-clear query 08](docs/captured-log-clear-kql-review.md) on safe projections of pinned public OTRF host captures. A separate [same-session KQL investigation](docs/captured-session-join-kql-review.md) joins a captured log clear to a later process creation and challenges the join with five labelled synthetic controls.

This is **not a Microsoft Sentinel deployment**. The demo API provides a real KQL engine. The ten-query fixture uses invented events, and both unchanged-query captured checks use safe field projections with a synthetic `TimeGenerated` value. The case-specific join uses opaque session labels and source-local elapsed time; it is not a deployable query against an unmodified `SecurityEvent` schema. No tenant connector, analytics rule, incident queue, automation, or live alert was configured. Running these queries against actual `SigninLogs`, `SecurityEvent`, and `AuditLogs` tables in a permitted Sentinel workspace remains a separate lab step.

## Reproduce

Requires Python 3.10+ and outbound HTTPS. The demo API uses Microsoft's [public `DEMO_WORKSPACE` and `DEMO_KEY` values](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api); no personal credential or Azure subscription is needed for this validation.

```powershell
python validate_demo.py
python captured_windows_validation.py
python captured_log_clear_validation.py
python captured_session_join_validation.py
python -m unittest discover -s tests -v
```

The runner prepends [`fixtures.kql`](fixtures.kql) to each file in [`queries/`](queries/). The fixtures use `let` bindings named after the real Log Analytics tables, so the same query files can be taken into a properly configured workspace after validating column availability and access. The script compares actual returned evidence identifiers with the expected set and exits nonzero on a mismatch.

The first captured check verifies ZIP and inner JSON SHA-256 hashes before selecting 17 Security 4688 records from 13,969 host events. It sends only a redacted switch shape and safe process fields to the demo engine; unchanged query 06 returned host line `H00076`, matching the expected `-enc` PowerShell process. The original command and encoded payload are neither sent nor published. The other 16 rows were not returned, but they are not labelled benign.

The second check verifies a separate pinned 184-record credential-access archive, projects 36 Security records without messages, command lines, or logon IDs, and runs unchanged query 08 in the same public engine. It returned `L036`, the captured audit-log clear. The [underlying investigation](../public-telemetry-credential-access/build/demo/case.md) separately links that log-clear actor to a later process creator's logon session; query 08 itself only finds Event 1102. The other 35 rows have different event IDs and are not labelled benign. These are KQL engine executions on derived public-lab projections, not raw event ingestion or production detection. Six offline tests check provenance, redaction, and saved results.

The [case-specific join](investigations/01_log_clear_process_session.kql) then tests that session link in the public KQL engine. Its projection maps the raw source Logon ID to an opaque label in memory and compares source-local elapsed milliseconds without assigning a timezone. The result was `L036 → L017` after 26,134 ms. Five synthetic controls change one join key or the 60-second order/window; none returned. This is stronger validation of a lab-case correlation, not evidence of who cleared the log or why. Nine offline tests across the captured checks verify provenance, redaction, joins, and saved results.

## What the queries found

All IDs are synthetic. The exported JSON contains the full query results and the pass/fail comparison.

| Query | Analyst lead in this fixture | Expected evidence | Tuning and false positives |
| --- | --- | --- | --- |
| [01 Password spray](queries/01_password_spray.kql) | One IP failed across three accounts | S02–S05 | A 24-hour aggregation is broad; a real deployment needs rolling windows, trusted egress exclusions, and a baseline for shared NATs. |
| [02 Failures then success](queries/02_failures_then_success.kql) | Alice succeeded from the source after two failures | S02, S03, S06 | Check the authentication method and session; user typos and password managers can produce this pattern. Multiple successes can create duplicate leads. |
| [03 Rapid country change](queries/03_rapid_country_change.kql) | Alice had AU then US successful sign-ins ten minutes apart | S01, S06 | Country IP mapping is approximate; VPNs, proxies, travel, and token refreshes require review. This is a rapid country change, not proof of impossible travel. |
| [04 Legacy auth success](queries/04_legacy_auth_success.kql) | Successful IMAP sign-in | S07 | Some approved legacy integrations remain; compare with exception inventory and Conditional Access policy. |
| [05 High-risk sign-in](queries/05_high_risk_signin.kql) | Risky successful sign-in | S06 | Risk fields may be hidden without the relevant Entra license; confirm whether the tenant collects them. |
| [06 Encoded PowerShell](queries/06_encoded_powershell.kql) | Process creation with an encoded-command switch | W01 | Administrative automation can use encoding. This string check covers two switch spellings and can miss abbreviations or unusual whitespace. Inspect script content safely. |
| [07 Privileged group add](queries/07_privileged_group_add.kql) | Member added to Domain Admins | W03 | Approved access changes are possible; verify ticket, actor, member, group, and host. Group naming varies by domain and language. |
| [08 Security log clear](queries/08_security_log_clear.kql) | Windows Security log cleared | W05 | Maintenance or log rotation may explain it. Check event collection gaps and nearby process/activity history. |
| [09 Entra role grant](queries/09_entra_role_grant.kql) | Successful role membership change | A01 | Extract and validate role/member details from `TargetResources` in a real tenant; this broad query includes approved role grants. |
| [10 Auth method registration](queries/10_auth_method_registration.kql) | Admin registered security info | A02 | Confirm actor, target, method, and helpdesk request. Tenant audit activity labels may differ. |

The benign controls include a one-account failed sign-in (S08), ordinary browser sign-in (S09), inventory PowerShell execution (W02), non-privileged group addition (W04), unrelated Windows logon (W06), and unrelated audit events (A03–A04). None appeared in the expected evidence sets.

## Analyst interpretation

The synthetic timeline links S01–S06 (geographic change, failures, success), W01 (encoded PowerShell), W03 (privileged group addition), W05 (log clear), A01 (role grant), and A02 (security-info registration). These records warrant a **high-priority review lead**, not a declaration of compromise: the datasets do not establish device ownership, session continuity, authorization, or actual command content. See the [case note](docs/analyst-case.md) for triage questions and escalation.

## Source schema and limits

- Query columns were checked against Microsoft Learn for [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [SecurityEvent](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent), and [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- The fixture models only the columns used by these ten queries. It cannot test ingestion, table permissions, connector health, rule scheduling, alert grouping, or real event volume.
- `01_password_spray.kql` is a hunt across the past 24 hours and may overcount unrelated failures. `03_rapid_country_change.kql` uses consecutive successful events; it does not calculate physical distance.
- Microsoft demo API availability and response details may change. The committed JSON is the execution record from this run; rerun the script for a fresh check.
- Only use production workspaces and logs when you have authorization.

## Two-minute interview walkthrough

“I built ten KQL investigations covering identity, Windows endpoint, and Entra audit events. I used synthetic positive and benign cases, ran every query through Microsoft's public Log Analytics API, and compared returned event IDs with expected evidence. The strongest synthetic sequence is multiple sign-in failures followed by success, an encoded PowerShell process, a privileged group change, and a security log clear. I would validate the sign-in session, change tickets, process ancestry, and endpoint context before calling it an incident. The work proves KQL query execution on synthetic data; I have not deployed these rules in a Sentinel tenant.”
