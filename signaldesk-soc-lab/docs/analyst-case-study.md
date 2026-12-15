# Analyst case study: suspicious authentication and host activity

**Setting:** Synthetic lab telemetry for a fictional environment. This is an exercise, not a real incident.

## Initial alert

At 09:45 UTC, SD-002 detected a successful SSH login for `rpatel` from `203.0.113.20` after four failed attempts from the same source during the preceding ten minutes. The evidence is B01–B05 in the generated report. This pattern merits escalation for identity validation; a success alone does not prove compromise.

## Related observations

At 10:00 UTC, SD-003 flagged an encoded PowerShell argument for `rpatel` on `ws-02`. The shared account name makes a relationship possible, but the lab data has no session identifier or parent process to connect this directly to the SSH login on `web-01`.

At 10:15 UTC, SD-004 recorded `svc-temp` adding itself to `Domain Admins` on `dc-01`. At 10:30 UTC, SD-005 recorded the Security log being cleared on the same host by `svc-temp`. The shared actor and host justify a higher priority investigation. The dataset does not establish whether the account was authorized or how it obtained access.

## Analyst decision and response proposal

**Disposition:** Escalate for manual validation. Preserve centrally collected logs, check change records and account ownership, inspect session and process lineage, and examine activity on `dc-01` surrounding the group change and log clear. If the changes are unauthorized, the incident lead should consider session revocation, membership removal, credential reset, and host isolation under the organization's response procedure.

## Detection improvement

Collect process parent IDs and session identifiers, send logs to a separate central store, and test whether the same pattern occurs during approved maintenance. This would strengthen correlation and reduce uncertainty. The lab currently demonstrates alert triage and evidence handling; it does not implement endpoint containment.
