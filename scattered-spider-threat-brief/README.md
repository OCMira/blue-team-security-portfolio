# Threat intelligence brief: helpdesk-assisted account takeover

**Prepared:** 19 December 2026  
**Analyst:** Rafael Miguel Ong Sexcion  
**Audience:** SOC shift lead and identity administrator  
**Source type:** Public reporting; no access to victim systems or actor infrastructure

## Decision in one minute

Prioritise review of helpdesk password or MFA resets when followed by a new authenticator registration and an unusual sign-in for the same account. [ASD's 2025 Scattered Spider advisory](https://www.cyber.gov.au/advisory/scattered-spider) describes actors impersonating employees to persuade helpdesks to reset passwords or transfer MFA, then taking over SSO accounts. The same advisory describes remote management tool use and data theft in some intrusions. This brief turns those reported behaviours into a **hunt proposal**. A matching sequence would be an investigation lead, not proof of Scattered Spider attribution.

## Source assessment

| Source | What it supports | Limit |
| --- | --- | --- |
| [ASD/ACSC joint advisory, updated 30 July 2025](https://www.cyber.gov.au/advisory/scattered-spider) | Helpdesk impersonation, MFA transfer, account takeover, RMM use, and data theft; advice for phishing resistant MFA and monitoring | Describes observed cases and changing tactics, not a complete signature or an indicator that uniquely identifies the group |
| [MITRE ATT&CK group G1015](https://attack.mitre.org/groups/G1015/) | Independent technique and group context, including helpdesk social engineering | ATT&CK documents reported behaviour; it cannot attribute an individual alert |

I used the ASD advisory for the behaviour claims and MITRE to cross-check technique labels. I did not use domains in older reporting as a blocklist: the ASD advisory says historical domain patterns may be reused but were not recently observed at its 2025 update.

## Behaviour map and telemetry request

| Step | ATT&CK mapping | Evidence to request | Plausible benign explanation |
| --- | --- | --- | --- |
| Caller persuades helpdesk to reset password or transfer MFA | [T1566.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1566/004/), [T1684.001 Social Engineering: Impersonation](https://attack.mitre.org/techniques/T1684/001/) | Ticket ID, caller verification record, operator, requested user, reset time, call recording metadata where permitted | Legitimate locked-out user with documented verification |
| New MFA method appears for the same account | [T1556.006 Modify Authentication Process: Multi-Factor Authentication](https://attack.mitre.org/techniques/T1556/006/) | Identity audit event ID, old/new method type, actor, target account, device registration time | Planned device replacement or helpdesk-assisted recovery |
| Account signs in from a new device or abnormal context | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Sign-in ID, UPN, device ID, IP/ASN, location, risk result, session ID, MFA method | Travel, VPN exit node, new managed device |
| Unapproved remote management tool runs | [T1219 Remote Access Tools](https://attack.mitre.org/techniques/T1219/) | EDR process/file/network records, software inventory, approved RMM list, installer signer/hash | Approved remote support session |
| Sensitive data moves to cloud storage | [T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/) | Proxy or CASB destination, account, bytes, file activity, approved transfer record | Sanctioned backup or business collaboration |

The mappings above are behaviour labels, not a claim that every observed Scattered Spider intrusion follows this sequence. The ASD advisory reports these behaviours; the links provide current ATT&CK definitions. Its 2025 mapping used an older ATT&CK version, so this brief uses the current `T1684.001` impersonation label.

## Hunt design

**Hypothesis:** A suspicious helpdesk reset is followed within 24 hours by an MFA method change and a sign-in from a device or network not previously associated with the account. Join ticket, identity audit and sign-in records on a stable account ID; use timestamps only after checking clock offsets and time zones. Add RMM or cloud-transfer evidence as separate pivots rather than mandatory conditions.

**Minimum fields:** `ticket_id`, `target_account_id`, `helpdesk_operator_id`, `verification_result`, `reset_time_utc`, `audit_event_id`, `method_change_time_utc`, `sign_in_id`, `sign_in_time_utc`, `device_id`, `ip`, `risk_result`. A free-text ticket alone is weak evidence because it may omit verification or use a display name shared by multiple accounts.

**Triage:**

1. Confirm ticket, identity audit and sign-in refer to the same immutable account ID; preserve source IDs and timestamps.
2. Check whether the reset and method change were authorised by the user and recorded under an approved recovery workflow. Independently verify through a known contact channel if the sequence is unexplained.
3. Review prior device and network history, VPN context, travel, and service accounts before escalating. New location or an RMM executable alone is insufficient.
4. If account takeover remains plausible, escalate to the incident lead and identity owner for approved session revocation, method reset and endpoint review. Preserve audit logs before changes.
5. Search related accounts or tickets for the same caller, operator, device and source network. Avoid actor attribution until the evidence supports it.

**Coverage test to perform in an authorised environment:** Create a permitted test account and approved helpdesk ticket; record an MFA method change and sign-in, then verify that the SIEM joins all three IDs. Run a legitimate device replacement and a known VPN sign-in as benign controls. Measure alert delay, missing fields and false positives. This test is **planned, not performed** in this portfolio.

## Current gaps and practical controls

- A helpdesk ticket system may lack a structured `verification_result`; add it before attempting reliable correlation.
- Identity audit retention or log ingestion delay can break the 24-hour join. Verify retention and timestamp consistency.
- Maintain an approved RMM inventory so analysts can distinguish sanctioned support from unexpected installation.
- The [joint advisory](https://www.cyber.gov.au/advisory/scattered-spider) recommends phishing resistant MFA such as FIDO/WebAuthn and stronger helpdesk identity verification. These reduce the initial access opportunity; they do not make every suspicious sign-in malicious.

## Interview explanation

“I read the ASD and MITRE reporting, then converted one reported helpdesk-to-identity takeover path into a hunt. My priority is linking the ticket, MFA change and sign-in to the same account, checking benign recovery and VPN cases, and preserving event IDs. This is a source-based hunt plan; I have not run it in a production SIEM or attributed an incident to this group.”
