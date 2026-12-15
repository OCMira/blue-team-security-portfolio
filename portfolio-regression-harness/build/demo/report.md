# Portfolio regression report

Synthetic fixture artifacts only. This checks source links, known controls, and expected fixture counts; it does not test a live SIEM or SOC.

| Project | Result | Observed |
| --- | --- | --- |
| CloudTrail IAM | PASS | {"events": 8, "findings": 5} |
| CloudTrail expansion | PASS | {"events": 9, "findings": 6} |
| Entra identity | PASS | {"cases": 1, "events": 18, "spray_leads": 1} |
| Sigma pack | PASS | {"fixtures": 20, "rules": 10} |
| SOC alert quality | PASS | {"FN": 2, "FP": 2, "TN": 11, "TP": 10, "events": 25} |
| Phishing campaign cluster | PASS | {"clusters": 2, "messages": 8, "unclustered": 3} |

Baseline changes require reviewing the source fixtures and expected outcomes before updating `baseline.json`.
