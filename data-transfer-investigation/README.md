# Data-transfer investigation

An offline SOC exercise that compares synthetic proxy outbound volume with seven fictional daily totals per host, then links high-volume transfers to nearby DNS and endpoint file-read records. Ten events produce one three-source review lead, two controls, and one missing-baseline gap. The lead is **not proof of data exfiltration**.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python investigate.py
```

Review the [analyst case](build/demo/case.md), [findings JSON](build/demo/findings.json), [event fixture](fixtures/events.jsonl), [daily baseline](fixtures/daily_baseline.csv), and [sanctioned destinations](fixtures/sanctioned_destinations.json). The lead is 650 MiB outbound, 32.5 times the fictional median, after a matching DNS query and bulk file-read event. A sanctioned backup target remains a control even at 14 times baseline, but still needs routine validation. A host without enough history is marked for manual review rather than assigned a misleading ratio.

Tests show that removing sanctioning makes the backup transfer a review lead and removing the endpoint event changes the main result into a data gap. Real triage would verify proxy direction, NAT identity, destination ownership, file contents, user intent, data classification, and allowed transfer records. No network traffic is sent.

**Interview summary:** “I built a three-source data-transfer review case, compared it with a per-host volume baseline, and kept sanctioned traffic and missing telemetry visible as separate outcomes.”
