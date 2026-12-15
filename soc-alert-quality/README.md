# SOC alert quality dashboard

This project evaluates the portfolio's ten Sigma rules on **25 labeled synthetic events**: the original 20 rule fixtures plus five harder challenge cases. It produces a [readable report](build/demo/report.md), [JSON metrics](build/demo/quality.json), and a [static HTML dashboard](build/demo/dashboard.html) with false-positive and missed-case explanations.

The challenge cases intentionally include an approved encoded PowerShell script, an abbreviated `-enc` switch, an approved Security log reset, a `DeleteTrail` cloud action, and an ordinary Word-to-browser action. They expose rule limitations that a perfect result on the original fixtures concealed.

## Reproduce

Python 3.10+; install the same pinned pySigma requirement as the [Sigma pack](../sigma-detection-pack/requirements.txt):

```powershell
python -m pip install -r ../sigma-detection-pack/requirements.txt
python -m unittest discover -s tests -v
python quality.py
```

## Fixture result

| TP | FP | FN | TN | Precision | Recall |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 2 | 2 | 11 | 83.3% | 83.3% |

The [triage log](fixtures/triage_log.csv) assigns invented durations to the 12 generated alerts. It yields 11 closed cases, one open case, a nine-minute median closed triage time, and a 45-minute oldest open age. These times are **planning examples**, not observations of Rafael or a SOC team. The precision and recall apply only to this deliberately constructed fixture, not real detection quality.

The report keeps each false positive and miss visible. Proposed next checks are to cover the abbreviated PowerShell switch and additional cloud logging actions, then test broadening against more benign controls. Approved activity needs a verified change record; an account or service-name exclusion alone is weak. A real deployment would also require SIEM field mapping, data quality checks, and measured operational outcomes.

**Interview summary:** “I measured alert quality on labeled synthetic cases, found two false positives and two misses that the original rule tests hid, and wrote specific tuning experiments. The dashboard’s timing and accuracy figures are fixture-only examples.”
