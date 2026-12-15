# Suspected compromised account playbook — training template

**Trigger:** Unusual sign-in, credential report, access-key creation, privilege change, or account action inconsistent with approved work. **Owner:** SOC analyst for evidence gathering; incident lead and identity/cloud owner for containment approval.

## 1. Verify scope

Record identity, affected services, sign-in/session IDs, IPs, MFA result, device state, key/token creation, role changes, and audit-log coverage. Compare with the account owner and change records through trusted channels. A shared account name or timestamp does not prove a single actor.

## 2. Preserve evidence

Export source logs with their native IDs and UTC times. Hash the exported files, record who collected and handled them, and protect the originals. Check whether cloud logging was modified. If forensic acquisition or legal reporting may be needed, involve the designated specialists and follow organisational policy.

## 3. Decide containment

Show the incident lead the evidence, remaining uncertainty, and operational impact. Decide whether to revoke sessions/keys, suspend an account, remove unauthorised roles, isolate a host, or increase monitoring. Sequence actions to avoid re-compromise and preserve available evidence. Record approval and exact action time. Do not let an unverified change-ticket claim alone determine the outcome.

## 4. Recovery and review

Check all active sessions, keys, role grants, applications, MFA methods, persistence, and affected devices. Restore logging if changed. Validate account ownership and business access after remediation. Keep enhanced monitoring until the incident lead has evidence-based confidence in recovery; document any gaps.

**Exercise example:** The scripted decision log proposes containment after C-001–C-003 and records incident-lead approval before a *simulated* action. No account, endpoint, or cloud resource was actually changed.
