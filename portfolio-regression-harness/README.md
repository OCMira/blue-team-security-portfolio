# Portfolio regression harness

This cross-project check reads **six synthetic fixture outputs** from the portfolio and verifies evidence links, benign controls, timeline coverage, alert classifications, shared campaign indicators, and expected counts. It produces a [review report](build/demo/report.md) and [machine-readable result](build/demo/regression.json). The fixed [baseline](baseline.json) makes outcome changes visible during later edits.

## Reproduce

Python 3.10+ and the standard library, from this folder:

```powershell
python -m unittest discover -s tests -v
python regression.py
```

The checks cover the original and expanded CloudTrail cases, Entra identity case, Sigma fixture validation, SOC alert quality output, and phishing campaign clustering. Unit tests deliberately break a CloudTrail evidence link, invent a campaign indicator, and alter a quality classification to show the harness detects those errors.

When a fixture changes intentionally, review the source and generated case before editing `baseline.json`. The harness checks saved outputs; it does not regenerate every source project or validate production SIEM data. GitHub Actions runs the source project tests and this harness together.

**Interview summary:** “I added a cross-project regression harness so case findings cannot silently lose their source event links. It also checks known benign controls and reports changed fixture outcomes in CI.”
