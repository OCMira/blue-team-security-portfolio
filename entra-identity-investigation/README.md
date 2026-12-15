# Entra identity abuse investigation

A synthetic identity case linking a password-spray lead to a risky successful sign-in, security-info deletion and re-registration, a Global Administrator role grant, and application consent. The program produces an [evidence timeline and containment recommendation](build/demo/case_report.md) plus [structured findings](build/demo/findings.json) from [18 labeled events](samples/synthetic_identity.jsonl). Five tests cover benign controls, temporal boundaries, required signals, evidence links, and malformed input.

This is **not a Microsoft Entra tenant export or live Sentinel investigation**. The events use a compact normalized training schema; no real account, application, IP reputation, or security control was accessed. The account-takeover interpretation remains a hypothesis until session, device, actor, and change records are checked.

## Reproduce

Python 3.10+ standard library only:

```powershell
python -m unittest discover -s tests -v
python entra_case.py samples/synthetic_identity.jsonl --output build/demo
```

## Investigation result

| Signal | Source IDs | Meaning and next check |
| --- | --- | --- |
| Failures across three users from one IP within 15 minutes | S02–S05 | Password-spray lead; exclude shared egress and authorized testing. |
| Two Alice failures followed by a high-risk success from that IP | S02, S03, S06 | Check sign-in correlation ID, MFA result, device, session, and account owner. |
| Security-info deletion and re-registration | A00, A01 | Verify actor, target, method, and helpdesk request. |
| Global Administrator role grant | A02 | Verify admin actor, target, duration, and approved change. |
| App consent and delegated permission grant | A03, A04 | Review SyncBridge publisher, service principal, `Mail.Read` and `offline_access` grant, and token usage. |

The output is a **high-priority review lead**, not a confirmed compromise. Erin's routine sign-in and approved-tagged changes are the benign comparison. Kim has failures and a failed consent but no risky successful sign-in. The fixture's approval flags are assumptions; an analyst must verify them against an independent change system in a real case.

## Schema and limits

Microsoft's [SigninLogs reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) defines result, risk, identity, IP, and location fields. The [AuditLogs reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs) describes the audit table, while Microsoft's [audit activity reference](https://learn.microsoft.com/en-gb/entra/identity/monitoring-health/reference-audit-activities) lists the security-info and role activities used here. Microsoft's [application-permission audit guidance](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs) documents `Consent to application` and `Add delegated permission grant`.

The fixture omits actual dynamic `InitiatedBy`/`TargetResources` parsing, Conditional Access, app IDs, sign-in correlation/session IDs, and tenant licensing effects. The spray logic uses a 15-minute window over this small dataset; it needs scaling and tuning in a real workspace. No account or app was changed.

**Interview summary:** “I correlated sign-in and audit records into one synthetic identity timeline, kept source IDs for every finding, tested benign and out-of-window cases, and wrote the verification and containment questions an analyst should raise. I have not run this against a live Entra tenant.”
