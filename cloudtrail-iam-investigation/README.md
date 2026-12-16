# CloudTrail IAM investigation

An offline SOC workflow for CloudTrail JSONL exports. It validates event IDs and UTC timestamps, identifies investigation leads, and writes a full event timeline plus case report. The original rules cover successful root login without MFA, access-key creation, attachment of the AWS AdministratorAccess policy, a public SSH/RDP ingress rule, and StopLogging. An expansion covers S3 public-access block reduction, a submitted unconditional public-read policy, a broad KMS decrypt policy, cross-account role assumption, DeleteTrail, and management-event selector changes. Failed API calls do not trigger successful-change findings.

A [separate captured AWS lab stage](public_capture/README.md) analyzes 103 OTRF CloudTrail-style records, links an EC2 instance role to S3 list and object requests, and publishes only selected safe fields. Its source and limits differ from the synthetic IAM-change fixtures below.

Run from this folder with Python 3.10+:

```powershell
python -m unittest discover -s tests -v
python cloudtrail_iam.py samples/cloudtrail_synthetic.jsonl --output build/demo
python cloudtrail_iam.py samples/cloudtrail_expansion_synthetic.jsonl --output build/expansion
```

Review `build/demo/findings.json`, `timeline.json`, and `case.md`. The first sample has eight synthetic CloudTrail-like events: five flagged events and three benign controls. The [expansion case](build/expansion/case.md) has nine events: six leads and three controls, including a policy with a restrictive condition, a same-account role, and a failed KMS change. The IPs are documentation ranges and the AWS account IDs are fictitious. No AWS credentials or API calls are required.

## Expansion decision boundary

A public-read bucket policy request and lower public-access block settings require review; these events do not establish effective public access. Account-level controls, policy conditions, and current resource state matter. A broad KMS policy request does not prove an external principal can decrypt: effective key policy, grants, and caller IAM permissions need checking. Cross-account role assumption may be authorized. A deleted trail or disabled management-event selector may leave other logging sources. The tool reports leads and the next checks, not exposure or malicious intent.

The examples follow AWS documentation for [CloudTrail event fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html), [KMS key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html), and [cross-account STS events](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html). The policy parser intentionally covers only a small, explicit subset of statements. It is not a general IAM policy evaluator.

## Analyst workflow

1. Confirm the event IDs and timeline against the authoritative CloudTrail store.
2. Identify the actor, source IP, target principal, policy, trail, and network rule.
3. Check change approvals and expected administration activity before deciding on escalation.
4. Assess log coverage, downstream key use, and affected resources. Assign an incident owner if warranted.
5. Record a final disposition; these rules generate leads, not a verdict.

## Limits

The input may omit regions, accounts, management events, policy content, or later activity. A root login without MFA and an access-key creation can be authorized, and a public rule does not prove exploitation. The prototype does not resolve identity ownership, evaluate full AWS policies, check AWS configuration state, or query current resources. The samples validate behavior only on small synthetic fixtures.
