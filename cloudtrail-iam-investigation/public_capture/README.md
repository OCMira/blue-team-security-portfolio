# Public AWS role and S3 access case

This stage investigates a [captured OTRF AWS lab export](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/aws/collection/ec2_proxy_s3_exfiltration.zip) under the repository's [MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The analysis pins the source commit and verifies both ZIP and inner JSON SHA-256 hashes before parsing. The source is a 103-record CloudTrail-style JSONL export with `@timestamp`; it is not a complete verified AWS account trail.

## Reproduce

Requires Python 3.10+ and HTTPS access to the pinned OTRF ZIP. From this directory:

```bash
python analyze_public.py
python -m unittest discover -s tests -v
```

Use `python analyze_public.py --archive PATH` for a previously downloaded copy of the pinned ZIP. The script writes a [case report](build/case.md), [safe event-field export](build/events.csv), and [validation metrics](build/validation.json). It does not issue AWS API calls.

The source includes five STS credential-response objects. Only selected fields are exported; raw response bodies, session tokens, and access key IDs are excluded. The archive itself is not republished.

## Finding and limit

Three EC2 service `AssumeRole` records name the role/session later seen in eleven S3 events: two `ListBuckets`, seven `ListObjects`, and two `GetObject` calls for `ring.txt`. All eleven S3 records agree on assumed-role ARN, account, principal ID, session issuer ARN, and session creation time. The STS records match the full issuer role ARN, session, recipient account, and creation time, and precede the S3 calls. An **in-memory access key ID comparison** links all eleven S3 records to the STS credential response on source line 44; no key ID, token, or hash is published. This supports credential continuity within the selected capture but does not show how the CLI obtained the credentials or who operated it. The two object requests have no `errorCode`, but their response fields are null. A separate collector role appears in two other `AssumeRole` events and is not connected to these S3 calls. The same source IP value occurs in IAM-user and role events, and the source order has 28 timestamp reversals. The report sorts by exported timestamp and uses role/session and event IDs for the review lead.

The dataset name describes exfiltration. These records alone do not show file contents, transferred bytes, an external destination, or how the CLI obtained the role credentials. The case documents what to collect next before making an incident conclusion.

Nine tests challenge the report with altered principal, account, issuer, session time and order, STS source, object key, error, missing `GetObject` evidence, and a changed access key ID. A changed record changes or withdraws the role/object-access conclusion instead of repeating the captured case's wording. The safe CSV includes noncredential role and session identifiers for review while continuing to exclude response bodies, session tokens, and access key IDs.

**Interview summary:** “I verified a public 103-event AWS lab export, excluded five credential-response objects from my published evidence, and linked one STS response to eleven S3 calls by comparing access key IDs in memory without publishing them. Two `GetObject` calls name one object, but the export has no response bytes or destination proof. I also found 28 timestamp-order reversals and an IP value shared by different identities, so I used event IDs and role/session fields to build the case.”
