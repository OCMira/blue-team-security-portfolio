# Entra identity investigation — synthetic case

Synthetic Entra-like normalized events, not a tenant export.
Reviewed 18 records; 1 password-spray lead; 1 linked case requiring review.

**Spray lead:** 203.0.113.60 failed across 3 users. Evidence: S02, S03, S04, S05. Shared IPs, user mistakes, and authorized testing need exclusion before alerting.

## ENTRA-001 — alice@northstar.test

**Priority:** high review. **Assessment:** Correlated lead; account compromise and causality remain unverified.
**Stages:** failures_then_risky_success, app_consent, delegated_grant, role_grant, security_info, security_info_reset.

| UTC time | ID | Source | Activity | Actor | Target | Detail |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-15T09:04:00Z | S02 | sign_in | failure | alice@northstar.test | alice@northstar.test | IP=203.0.113.60; country=US; risk=none |
| 2026-12-15T09:05:00Z | S03 | sign_in | failure | alice@northstar.test | alice@northstar.test | IP=203.0.113.60; country=US; risk=none |
| 2026-12-15T09:10:00Z | S06 | sign_in | success | alice@northstar.test | alice@northstar.test | IP=203.0.113.60; country=US; risk=high |
| 2026-12-15T09:14:00Z | A00 | audit | Admin deleted security info | admin@northstar.test | alice@northstar.test | method=Authenticator app; approved_change=False |
| 2026-12-15T09:15:00Z | A01 | audit | User registered security info | alice@northstar.test | alice@northstar.test | method=Authenticator app; approved_change=False |
| 2026-12-15T09:20:00Z | A02 | audit | Add member to role | admin@northstar.test | alice@northstar.test | role=Global Administrator; approved_change=False |
| 2026-12-15T09:24:00Z | A03 | audit | Consent to application | alice@northstar.test | SyncBridge | scopes=['Mail.Read', 'offline_access']; approved_change=False |
| 2026-12-15T09:25:00Z | A04 | audit | Add delegated permission grant | alice@northstar.test | SyncBridge | scopes=['Mail.Read', 'offline_access']; approved_change=False |

### Triage and containment recommendation

Preserve original sign-in and audit exports with native IDs. Verify sign-in correlation/session IDs, MFA result, device, IP/ASN, account-owner statement, and the change record. Inspect the Global Administrator assignment and SyncBridge service principal, permissions, publisher, and token usage. Escalate to the incident lead and identity/cloud owner. If unauthorized activity is confirmed, seek approval under the response plan for session/key revocation, role removal, app consent revocation, and account recovery. Restore and monitor audit visibility. No response action is executed by this lab.

## Controls and limits

Erin's sign-in and approved-tagged security-info/app actions are a benign comparison; Kim has failed sign-ins and a failed consent event but no successful risky sign-in. Approval tags in real logs must be independently checked. The normalized fixture omits tenant-specific dynamic fields, Conditional Access outcomes, app IDs, session IDs, and licensing effects on risk fields. This report cannot prove an account takeover or malicious app consent.
