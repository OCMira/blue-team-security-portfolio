# Web attack log investigation

An offline SOC exercise on 20 **synthetic** web request records and a separate authorized-change record. It produces three evidence-linked review leads: multi-account login failures followed by an HTTP 200, sensitive-path probing, and an executable-looking upload followed by a request for that path. An approved scanner and ordinary browsing/login retries are benign controls.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python web_case.py
```

Review the [analyst case](build/demo/case.md), [findings JSON](build/demo/findings.json), [request fixture](fixtures/requests.jsonl), and [separate change record](fixtures/changes.json). Tests confirm the approved scan does not alert during its change window, that an expired approval does alert, and that a lone upload does not satisfy the upload-and-request rule.

The findings are leads, not proof of credential stuffing, exploitation, authentication, or script execution. HTTP status alone cannot establish those outcomes. Real triage would need trusted identity, WAF, server, application, and endpoint records, plus review of proxy headers and missing logs. No live web site is contacted.

**Interview summary:** “I correlated synthetic web logs into three review leads, tied each finding to request IDs, and used an independent change record to keep an approved scanner out of the alert queue.”
