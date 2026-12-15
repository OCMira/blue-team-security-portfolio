# Ransomware precursor hunt

An offline SOC hunt across 12 **synthetic** process, service, backup, and file events. One host produces a four-stage review lead within 20 minutes. A second host has the same sequence under a separate approved backup-test window and remains a control. A third has a partial sequence with a denied snapshot deletion and low file volume.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python hunt.py
```

Review the [analyst case](build/demo/case.md), [findings JSON](build/demo/findings.json), [event fixture](fixtures/events.jsonl), [change record](fixtures/changes.json), and [containment decision playbook](containment_playbook.md). Tests check that an expired change creates a lead and that a denied backup operation does not complete the four-stage sequence.

The rule is deliberately strict and can miss real precursor activity. An analyst should still examine partial sequences using actual EDR, backup, file, and change evidence. No ransomware, destructive command, or live containment is run here. The case is a synthetic exercise, not incident-response experience.

**Interview summary:** “I correlated four event types into a time-bound ransomware precursor lead, used an independent maintenance record as a control, and tested failure and expired-change cases.”
