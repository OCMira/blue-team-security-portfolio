# Threat-hunting notebook

Four hypotheses were run as **SQLite queries against synthetic data already in this portfolio**. The [hunt notebook](build/demo/hunt_notebook.md) records each hypothesis, query, result, evidence IDs, interpretation, and next pivot. The [machine-readable result](build/demo/hunt_results.json) includes SHA-256 hashes of the input fixtures. This is a reproducible lab hunt, not a hunt of live enterprise telemetry.

## Reproduce

Python 3.10+ standard library only, from this folder:

```powershell
python -m unittest discover -s tests -v
python hunt.py
```

The adapters load synthetic CaseWeaver cloud events, endpoint events, Entra identity events, and the packet evidence CSV into an in-memory SQLite database. Four [SQL files](queries/) then run without changing source data.

| Hunt | Hypothesis | Result |
| --- | --- | --- |
| H01 | Same user creates an access key, attaches an administrator policy, and stops logging within 30 minutes | One lead: C-001, C-002, C-003 |
| H02 | One encoded PowerShell process makes a network connection and creates a scheduled task within 30 minutes | One lead: B02, B03, B04 |
| H03 | A high-risk successful sign-in precedes app consent within one hour | One lead: S06, A03 |
| H04 | One client makes at least five distinct DNS queries with names of 50+ characters | **No match** in the 30-packet lab capture |

The negative hunt is deliberately narrow. It does not rule out DNS tunneling, encrypted DNS, or activity outside the capture. The other three results are correlations, not confirmed compromise. Each next pivot in the notebook names evidence an analyst would need before escalation or containment.

Four regression tests check the expected results, an approved-cloud-change control, a changed consent time, and the negative hunt becoming positive when five long DNS names are inserted. A human analyst should still review the SQL, data coverage, time normalization, and source semantics before adapting a query to a real SIEM.

**Interview summary:** “I wrote four explicit hunting hypotheses, ran SQL against four synthetic telemetry sources, recorded evidence IDs and next pivots, and documented a negative DNS hunt with its visibility limits. I tested how approvals and time windows change the results.”
