# Captured AWS role and S3 access review

Source: [OTRF AWS Cloud Bank Breach S3 lab export](https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/aws/collection/ec2_proxy_s3_exfiltration.zip), distributed under the [repository MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The source filename says exfiltration, but this case is limited to events actually present in the verified archive.

- Source ZIP SHA-256: `83cc349afa5672ae46fc38a824946b470f2f3fa39f22889b59dce9fda43fe74d`
- Inner JSON SHA-256: `9cfc6675f59b666cee6e6f0bcb72b1034ea4bbcdaf19c0f02b3092317128289b`
- Captured records: 103; unique `eventID` values: 103
- Export order has 28 timestamp reversals; the timeline below is sorted by exported `@timestamp`.
- Identity types: 87 IAM-user, 11 assumed-role, and 5 AWS-service records.

## Evidence timeline

| UTC (exported) | JSON line | Event ID | Action | Identity / target |
| --- | ---: | --- | --- | --- |
| 2020-09-14T00:48:30.000Z | 42 | `1da77391-d4f7-4c3f-bc15-dcb4e5e1e4d8` | AssumeRole | MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0 / i-0317f6c6b66ae9c40 |
| 2020-09-14T00:48:30.000Z | 43 | `a2de2399-b9c8-494d-b76f-cb0c377784c5` | AssumeRole | MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0 / i-0317f6c6b66ae9c40 |
| 2020-09-14T00:48:30.000Z | 44 | `a3a3dded-7c27-42c0-a42d-891cdd436278` | AssumeRole | MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0 / i-0317f6c6b66ae9c40 |
| 2020-09-14T00:50:17.000Z | 40 | `0f902c35-794c-4864-b2e0-3c4564b857b0` | AssumeRole | MordorLogCollectorStack-LogCollectorRole-1JJTG88NNY4KN / i-044b1baf4c96e1b62 |
| 2020-09-14T00:50:17.000Z | 41 | `c9dd614e-0d2e-4c01-992a-eec74b38399b` | AssumeRole | MordorLogCollectorStack-LogCollectorRole-1JJTG88NNY4KN / i-044b1baf4c96e1b62 |
| 2020-09-14T01:00:04.000Z | 99 | `7d91ac29-614a-4af9-af5c-c5a80e63a0bb` | ListBuckets | MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0 role |
| 2020-09-14T01:00:33.000Z | 45 | `bf575a0c-c344-4302-a468-00e6a84a127a` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:00:53.000Z | 46 | `5376677f-96d4-468a-9539-f0f7edbec349` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:01:04.000Z | 47 | `46937d3a-6d68-4ba2-9520-a2ecf06dca32` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:01:50.000Z | 98 | `19d32cc1-edab-4b96-9a11-2cd7794b2527` | ListBuckets | MordorNginxStack-BankingWAFRole-9S3E0UAE1MM0 role |
| 2020-09-14T01:02:34.000Z | 80 | `771299cb-e200-4926-9604-c85358b30499` | GetObject | mordors3stack-s3bucket-llp2yingx64a/ring.txt |
| 2020-09-14T01:02:34.000Z | 81 | `2308e1b4-ed27-49fc-b6e4-cc9a612c1c13` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:12:40.000Z | 100 | `40266d7a-ea06-445b-875c-e17ea31b1bb4` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:12:43.000Z | 101 | `fddb4992-b7e8-4c4a-bce5-31fee5c25667` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:13:20.000Z | 102 | `e5a92162-e061-4d33-a39c-c2b8ec9dbf83` | ListObjects | mordors3stack-s3bucket-llp2yingx64a |
| 2020-09-14T01:13:20.000Z | 103 | `edc2222c-5063-47fb-9fc0-c2ffb86b9d15` | GetObject | mordors3stack-s3bucket-llp2yingx64a/ring.txt |

## Analyst assessment

5 `AssumeRole` records appear. 11 S3 records include 2 `ListBuckets`, 7 `ListObjects`, and 2 `GetObject` calls.
All S3 records agree on one assumed-role ARN, account, principal ID, session issuer ARN, and session creation time `2020-09-14T00:48:30Z`. 3 prior EC2-service STS role-assumption records match the full issuer ARN, session, account, and creation time; 2 name another role/session. These fields establish role/session context independently of the credential-ID comparison below.
An in-memory comparison found that all 11 S3 records use one access key ID matching the STS credential response at source line(s) 44. No access key ID, token, or key hash is published. This supports credential continuity within this selected capture, but does not show how the CLI obtained the credentials or who operated it.
All S3 records carry an AWS CLI Darwin user-agent; this field alone does not establish how the CLI obtained credentials.
The 2 `GetObject` records name `ring.txt`. None has an `errorCode`. All have null `responseElements`. The export does not establish copied bytes or an off-account transfer.

The same `sourceIPAddress` value occurs in IAM-user and assumed-role records, so it cannot distinguish the origin of the S3 activity in this export. An EC2 service assuming its instance role is not, by itself, proof of compromise. Verify instance profile ownership, role permissions, object access logs and any network or endpoint evidence before assigning intent.

## Evidence handling and limits

The source contains 5 STS credential-response objects. The committed [safe event export](events.csv) excludes response bodies, session tokens, and access key IDs. It retains source line numbers and CloudTrail `eventID` references for reproduction. This is a selected public lab export with `@timestamp`, not a verified complete AWS account trail; event coverage, object contents, bytes, downstream destination, and authorization cannot be established here.

For a permitted case, preserve authoritative CloudTrail data-event logs and S3 server access or request metrics, confirm the object version and request outcome, review instance telemetry and role credential use, and ask the account owner whether the CLI activity was approved. [AWS CloudTrail identity guidance](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) explains assumed-role ARN, account, principal ID, and session issuer fields; [AWS STS logging guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html) explains role-assumption request fields.
