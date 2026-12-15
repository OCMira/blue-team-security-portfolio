# CloudTrail IAM investigation

An offline SOC workflow for CloudTrail JSONL exports. It validates event IDs and UTC timestamps, identifies five investigation leads, and writes a full event timeline plus case report. The rules cover successful root login without MFA, access-key creation, attachment of the AWS AdministratorAccess policy, a public SSH/RDP ingress rule, and StopLogging. Failed API calls do not trigger successful-change findings.

Run from this folder with Python 3.10+:

```powershell
python -m unittest discover -s tests -v
python cloudtrail_iam.py samples/cloudtrail_synthetic.jsonl --output build/demo
```

Review `build/demo/findings.json`, `timeline.json`, and `case.md`. The sample has eight synthetic CloudTrail-like events: five flagged events in a possible sequence and three benign controls. The IPs are documentation ranges and the AWS account ID is fictitious. No AWS credentials or API calls are required.

## Analyst workflow

1. Confirm the event IDs and timeline against the authoritative CloudTrail store.
2. Identify the actor, source IP, target principal, policy, trail, and network rule.
3. Check change approvals and expected administration activity before deciding on escalation.
4. Assess log coverage, downstream key use, and affected resources. Assign an incident owner if warranted.
5. Record a final disposition; these rules generate leads, not a verdict.

## Limits

The input may omit regions, accounts, management events, or later activity. A root login without MFA and an access-key creation can be authorized, and a public rule does not prove exploitation. The prototype does not resolve identity ownership, check AWS configuration state, or query current resources. The sample validates behavior only on a small synthetic fixture.
