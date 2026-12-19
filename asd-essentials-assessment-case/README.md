# Selected ASD Essentials evidence exercise

A fictional small-enterprise assessment case for four selected [Australian Signals Directorate Essentials action areas](https://www.cyber.gov.au/essentials/publication/assessment-evidence-guide-for-enterprise-it). The [assessment process guide](https://www.cyber.gov.au/essentials/publication/assessment-process-guide) informed the focus on scope, evidence quality, gaps and remediation. This is an educational sample, not a formal assessment of a real organisation.

## Analyst question

What can a limited evidence snapshot support, what gaps does it show, and what must an assessor request before making an effectiveness judgement?

## Reproduce

From this directory with Python 3.10+:

```text
python -m unittest discover -s tests -v
python assess.py
```

Review [the fictional source evidence](fixtures/fictional_evidence.json) and [generated case report](build/assessment_case.md). The tool validates evidence IDs and scoped assets, calculates four observed ratios, and lists the source rows behind each gap. A changed or missing evidence row changes the result; tests challenge those cases.

## Scope and limits

The four action IDs are IT.IDE-01.1 (asset discovery), IT.PRO-13.4 (phishing resistant MFA), IT.PRO-10.3 (backup restore tests), and IT.DET-03.1 (alert triage). The seven-day discovery window and severity-based triage targets belong to the fictional organisation and are not ASD thresholds. The script deliberately does not award ASD ratings, an Essential Eight maturity level, or certification. Only a small sample of invented records is present, so no full coverage or real-world effectiveness claim is possible.
