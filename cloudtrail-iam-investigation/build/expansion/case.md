# CloudTrail IAM investigation

- Events reviewed: 9
- Findings: 6

## Findings

### S3_PUBLIC_BLOCK_REDUCED — high

- Event ID: `EX-001`
- Time (UTC): 2026-12-15T01:00:00+00:00
- Actor: `arn:aws:iam::111122223333:user/storage-admin`
- Source IP: `198.51.100.20`
- Evidence: S3 public-access block setting disabled for lab-exports
- Next step: Check effective account and bucket public-access settings and any policy or ACL

### S3_PUBLIC_READ_POLICY — high

- Event ID: `EX-002`
- Time (UTC): 2026-12-15T01:02:00+00:00
- Actor: `arn:aws:iam::111122223333:user/storage-admin`
- Source IP: `198.51.100.20`
- Evidence: Unconditional public-read policy submitted for lab-exports
- Next step: Verify effective access with S3 controls; API event alone does not prove public exposure

### KMS_BROAD_DECRYPT_POLICY — high

- Event ID: `EX-003`
- Time (UTC): 2026-12-15T01:04:00+00:00
- Actor: `arn:aws:iam::111122223333:user/key-admin`
- Source IP: `198.51.100.20`
- Evidence: Broad decrypt permission submitted for key 1234abcd-12ab-34cd-56ef-1234567890ab
- Next step: Review effective key policy, grants, caller IAM permissions, and change approval

### CROSS_ACCOUNT_ASSUME_ROLE — medium

- Event ID: `EX-004`
- Time (UTC): 2026-12-15T01:06:00+00:00
- Actor: `arn:aws:iam::111122223333:user/lab-operator`
- Source IP: `198.51.100.20`
- Evidence: Caller account 111122223333 assumed role in account 444455556666: arn:aws:iam::444455556666:role/ReadOnlyIncidentReview
- Next step: Confirm trust policy, session owner, role purpose, and subsequent API activity

### CLOUDTRAIL_DELETE_TRAIL — critical

- Event ID: `EX-005`
- Time (UTC): 2026-12-15T01:08:00+00:00
- Actor: `arn:aws:iam::111122223333:user/lab-admin`
- Source IP: `198.51.100.20`
- Evidence: DeleteTrail requested for trail lab-audit-trail
- Next step: Verify deletion, organization trails, event coverage, and change approval

### MANAGEMENT_LOGGING_DISABLED — high

- Event ID: `EX-006`
- Time (UTC): 2026-12-15T01:10:00+00:00
- Actor: `arn:aws:iam::111122223333:user/lab-admin`
- Source IP: `198.51.100.20`
- Evidence: All supplied event selectors disable management events for lab-audit-trail-2
- Next step: Verify effective trail selectors and alternate management-event coverage

## Full event timeline

| Time (UTC) | Event ID | Actor | API event | Flagged |
| --- | --- | --- | --- | --- |
| 2026-12-15T01:00:00+00:00 | EX-001 | arn:aws:iam::111122223333:user/storage-admin | PutPublicAccessBlock | True |
| 2026-12-15T01:02:00+00:00 | EX-002 | arn:aws:iam::111122223333:user/storage-admin | PutBucketPolicy | True |
| 2026-12-15T01:04:00+00:00 | EX-003 | arn:aws:iam::111122223333:user/key-admin | PutKeyPolicy | True |
| 2026-12-15T01:06:00+00:00 | EX-004 | arn:aws:iam::111122223333:user/lab-operator | AssumeRole | True |
| 2026-12-15T01:08:00+00:00 | EX-005 | arn:aws:iam::111122223333:user/lab-admin | DeleteTrail | True |
| 2026-12-15T01:10:00+00:00 | EX-006 | arn:aws:iam::111122223333:user/lab-admin | PutEventSelectors | True |
| 2026-12-15T01:12:00+00:00 | EX-007 | arn:aws:iam::111122223333:user/storage-admin | PutBucketPolicy | False |
| 2026-12-15T01:14:00+00:00 | EX-008 | arn:aws:iam::111122223333:user/lab-operator | AssumeRole | False |
| 2026-12-15T01:16:00+00:00 | EX-009 | arn:aws:iam::111122223333:user/key-admin | PutKeyPolicy | False |

## Scope and limits

These findings are leads, not proof of malicious activity. Validate change tickets, principal ownership, IP context, and trail coverage. The JSONL export may be incomplete. This project does not make AWS API calls.
