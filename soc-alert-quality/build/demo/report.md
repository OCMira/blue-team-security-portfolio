# SOC alert quality — synthetic labeled exercise

**Dataset:** 25 synthetic events: 20 original Sigma fixtures plus five challenge cases. **TP 10 · FP 2 · FN 2 · TN 11.**
**Fixture precision:** 83.3%; **fixture recall:** 83.3%; **F1:** 83.3%.
**Illustrative triage:** 12 alerts; 11 closed; 1 open; median closed time 9 minutes; oldest open 45 minutes.

## False positives and misses

| Event | Class | Rule hit | Reason |
| --- | --- | --- | --- |
| C01 | FP | 01_encoded_powershell | Approved admin script in this fictional change record; the rule only excludes a different account. |
| C02 | FN | none | Abbreviated encoded-command switch is missed by the exact rule string. |
| C03 | FP | 05_security_log_clear | Approved log-reset maintenance in this fictional change record; event ID alone cannot see approval. |
| C04 | FN | none | A different cloud logging impairment action is outside the StopLogging-only rule. |

## Tuning decisions to test next

1. Expand the PowerShell switch pattern to cover `-enc`, then add benign script variants and check whether recall improves without too many extra alerts.
2. Add a maintained, independently verified change context for the approved admin script and security-log reset. A name-only allowlist is unsafe.
3. Add `DeleteTrail` and related logging changes to the CloudTrail hypothesis and test approved maintenance controls.
4. Validate field mappings and timing in a permitted SIEM before deployment. Keep the two false negatives visible until a tested rule covers them.

These metrics describe a tiny, deliberately constructed fixture. The triage durations and backlog age are invented planning values, not measured SOC performance or a production accuracy claim.
