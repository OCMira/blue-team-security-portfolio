# Synthetic analyst case: identity and privilege changes

**Scope:** Ten KQL hunts run on inline synthetic events in Microsoft's public Log Analytics demo API. This is a training case, not an observed intrusion.

## Evidence timeline

Times below are relative to query execution because the fixture uses `now()`.

| Relative time | IDs | Observation | Investigative value |
| --- | --- | --- | --- |
| 120 minutes ago | S01 | Alice successfully signed in from an AU-mapped IP | Baseline point for country-change review |
| 115–111 minutes ago | S02–S05 | One US-mapped IP failed against Alice, Bob, and Carol | Password-spray lead |
| 110 minutes ago | S06 | Alice successfully signed in from the same IP; risk flag is high | Validate session and authentication context |
| 105 minutes ago | W01 | Encoded PowerShell process on WKST-07 | Inspect ancestry, decoded command in an isolated workflow, and endpoint owner |
| 95 minutes ago | W03 | Alice added to Domain Admins | Verify ticket, actor and change approval |
| 85 minutes ago | W05 | Security log cleared on WKST-07 | Check collection gaps and host activity |
| 75–74 minutes ago | A01–A02 | Role grant and security-info registration | Confirm target, initiator, and authorization |

The events share an account name but **do not prove** that the same actor controlled the identity and endpoint. The test data deliberately omits a stable device/session correlation key.

## Triage decision

**Priority: high for human review.** Ask for sign-in correlation IDs, MFA result, IP/ASN reputation, device compliance, endpoint process tree, change records for both role grants, and whether the log-clear event reflects maintenance. Preserve source exports and timestamps before containment. Escalate to the incident lead if the account owner denies the activity, the changes lack authorization, or endpoint evidence confirms suspicious execution. Do not disable an account from this synthetic evidence alone.

## Controls and uncertainty

The case includes benign lookalikes: a single failed sign-in, approved-looking inventory script, ordinary group membership, and unrelated audit activity. Query-specific false positives and tuning ideas are recorded in the [project README](../README.md). The tests measure only whether these particular invented events are returned; they do not estimate detection precision or recall in a real environment.
