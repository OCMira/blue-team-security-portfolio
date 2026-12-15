# CloudTrail IAM investigation

- Events reviewed: 8
- Findings: 5

## Findings

### ROOT_LOGIN_NO_MFA — critical

- Event ID: `CT-001`
- Time (UTC): 2026-12-15T00:00:00+00:00
- Actor: `arn:aws:iam::111122223333:root`
- Source IP: `198.51.100.14`
- Evidence: Successful root console login with MFAUsed=No
- Next step: Confirm account owner, source IP, session activity, and MFA configuration

### ACCESS_KEY_CREATED — medium

- Event ID: `CT-002`
- Time (UTC): 2026-12-15T00:03:00+00:00
- Actor: `arn:aws:iam::111122223333:root`
- Source IP: `198.51.100.14`
- Evidence: CreateAccessKey for lab-admin
- Next step: Confirm change ticket and key owner; check subsequent key use

### ADMIN_POLICY_ATTACHED — high

- Event ID: `CT-003`
- Time (UTC): 2026-12-15T00:05:00+00:00
- Actor: `arn:aws:iam::111122223333:root`
- Source IP: `198.51.100.14`
- Evidence: AttachUserPolicy attached AdministratorAccess to lab-admin
- Next step: Confirm authorization, affected principal, and subsequent API activity

### PUBLIC_ADMIN_PORT — high

- Event ID: `CT-004`
- Time (UTC): 2026-12-15T00:07:00+00:00
- Actor: `arn:aws:iam::111122223333:user/lab-admin`
- Source IP: `198.51.100.14`
- Evidence: SSH TCP/22 open to 0.0.0.0/0
- Next step: Verify intended source range and close exposure through approved change process

### CLOUDTRAIL_STOP_LOGGING — critical

- Event ID: `CT-005`
- Time (UTC): 2026-12-15T00:09:00+00:00
- Actor: `arn:aws:iam::111122223333:user/lab-admin`
- Source IP: `198.51.100.14`
- Evidence: StopLogging requested for trail lab-trail
- Next step: Verify trail status, change approval, log coverage, and alternate telemetry

## Full event timeline

| Time (UTC) | Event ID | Actor | API event | Flagged |
| --- | --- | --- | --- | --- |
| 2026-12-15T00:00:00+00:00 | CT-001 | arn:aws:iam::111122223333:root | ConsoleLogin | True |
| 2026-12-15T00:03:00+00:00 | CT-002 | arn:aws:iam::111122223333:root | CreateAccessKey | True |
| 2026-12-15T00:05:00+00:00 | CT-003 | arn:aws:iam::111122223333:root | AttachUserPolicy | True |
| 2026-12-15T00:07:00+00:00 | CT-004 | arn:aws:iam::111122223333:user/lab-admin | AuthorizeSecurityGroupIngress | True |
| 2026-12-15T00:09:00+00:00 | CT-005 | arn:aws:iam::111122223333:user/lab-admin | StopLogging | True |
| 2026-12-15T00:12:00+00:00 | CT-006 | arn:aws:iam::111122223333:root | ConsoleLogin | False |
| 2026-12-15T00:13:00+00:00 | CT-007 | arn:aws:iam::111122223333:user/network-operator | AuthorizeSecurityGroupIngress | False |
| 2026-12-15T00:14:00+00:00 | CT-008 | arn:aws:iam::111122223333:user/iam-operator | AttachUserPolicy | False |

## Scope and limits

These findings are leads, not proof of malicious activity. Validate change tickets, principal ownership, IP context, and trail coverage. The JSONL export may be incomplete. This project does not make AWS API calls.
