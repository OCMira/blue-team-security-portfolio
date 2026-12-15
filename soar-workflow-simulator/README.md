# Approval-gated SOAR workflow simulator

An **offline synthetic desk exercise** for enrichment, ticket creation, approval, simulated response, and rollback. Four fictional alerts produce four local tickets and a hash-linked audit trail. One action is approved and remains active in the simulation, one is rejected, one is rolled back after new evidence, and one remains pending because no approval exists. No external ticket, account, device, or email is changed.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python simulator.py
```

Review the [case report](build/demo/case.md), [JSON simulation](build/demo/simulation.json), and [fixtures](fixtures). Each approval is separate from its alert and requires an independent reviewer and reason. A rollback requires a previously active simulated action. SHA-256 hashes link each audit record to the previous record; this detects changes to the saved sequence but is **not** a signed, tamper-proof production log.

The workflow does not contact a SOAR, ITSM, EDR, or identity platform. IP enrichment is a local fictional lookup. The exercise demonstrates safe sequencing and audit logic, not real containment capability or response time.

**Interview summary:** “I built a local SOAR workflow exercise with explicit approvals, four different action outcomes, and a hash-linked audit trail. Tests show an unapproved action cannot run and a rollback cannot occur without an active simulated action.”
