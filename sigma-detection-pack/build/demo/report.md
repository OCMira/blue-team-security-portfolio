# Sigma detection regression report

Parsed 10 rules with pySigma 2.4.0. Evaluated 10 positive and 10 negative synthetic fixtures with the pack's limited matcher. All results matched expectation: **True**.

| Rule | Positive | Negative | Level | ATT&CK tag | False-positive review |
| --- | --- | --- | --- | --- | --- |
| [01_encoded_powershell](../rules/01_encoded_powershell.yml) | P01 | N01 | medium | attack.t1059.001 | Other approved administration scripts using encoded commands; validate the account and change ticket. |
| [02_office_wscript](../rules/02_office_wscript.yml) | P02 | N02 | medium | attack.t1059.005 | Approved document workflows using scripts. |
| [03_run_key_write](../rules/03_run_key_write.yml) | P03 | N03 | medium | attack.t1547.001 | Approved user logon software and administrative changes. |
| [04_public_task](../rules/04_public_task.yml) | P04 | N04 | medium | attack.t1053.005 | Legitimate tasks that use Public storage; review the action binary and change record. |
| [05_security_log_clear](../rules/05_security_log_clear.yml) | P05 | N05 | high | attack.t1685.005 | Approved maintenance or log reset activity. |
| [06_domain_admin_add](../rules/06_domain_admin_add.yml) | P06 | N06 | high | attack.t1098.007 | Approved privileged access changes; verify ticket and membership duration. |
| [07_public_service](../rules/07_public_service.yml) | P07 | N07 | medium | attack.t1543.003 | Approved installers; validate signature, ticket, and service ownership. |
| [08_cloudtrail_stop_logging](../rules/08_cloudtrail_stop_logging.yml) | P08 | N08 | high | attack.t1685.002 | Approved logging maintenance; verify change control and alternate log coverage. |
| [09_iam_access_key](../rules/09_iam_access_key.yml) | P09 | N09 | medium | attack.t1098.001 | Approved credential rotation and onboarding. |
| [10_admin_policy_attachment](../rules/10_admin_policy_attachment.yml) | P10 | N10 | high | attack.t1098.003 | Approved administrator onboarding; validate actor and target. |

## Limits

The parser confirms Sigma syntax. The fixture matcher supports only equality, contains, endswith, startswith, and the two conditions used here. It is not pySigma's SIEM conversion backend and does not test ingestion, field mappings, event volume, alert scheduling, or operational false-positive rates. A 10/10 result describes these small fixtures only. Two filters are lab assumptions and would need independently verified approval sources in production.
