# SOC shift handover pack — public lab exercise

Two retrospective handovers turn existing [Windows/packet](../network-traffic-investigation/public_capture/build/host_network_case.md) and [AWS](../cloudtrail-iam-investigation/public_capture/build/case.md) captured lab cases into incoming-shift notes. They are practice cases, not live tickets. No containment, notification, or production response occurred.

The [generated handover](build/handover.md) includes a priority, status, source-backed observations, excluded evidence where relevant, known limits, incoming owner/action, and escalation trigger. The Windows brief now cites the Sysmon 3 flow record and three normalized time-quality rows, showing contradictory clock offsets within the linked process. [The rubric](rubric.md) explains the priority choice; [the blank template](template.md) and checklist support reuse.

## Reproduce

From the repository root:

```text
python -m unittest discover -s soc-handover-pack/tests -v
python soc-handover-pack/validate_handover.py
```

The validator checks each cited packet frame, host/AWS source line, or normalized time-quality row and its expected values in the committed CSV evidence, including PID, flow tuple, clock flags, and AWS role/session joins. It rejects missing references, mismatched values, missing limitations, and unsupported performed-action claims. The script regenerates [handover.md](build/handover.md) and [validation.json](build/validation.json).

## Two-minute interview walkthrough

1. Explain why the Windows lead gets urgent review: WFP and Sysmon link a process to a flow and a named sensitive-file copy target. Show host source lines 123, 1478, 2881, 9153, and 12210, and packet frame 8.
2. Explain the limits: packet PID comments at frames 28 and 832 conflict with host attribution, the linked Sysmon rows have contradictory clock flags, and neither source file bytes nor outbound transfer are confirmed.
3. Explain the AWS lead: an EC2 role assumption and S3 list/get requests share a session; a separate collector-role record is excluded. GetObject requests do not establish transferred bytes or credential provenance.
4. Show what the incoming analyst would validate, the role that owns it, and the condition that would trigger escalation. Neither case represents a completed response action.

The underlying captures and their provenance are documented in the linked source case reports. This pack uses the already committed safe CSV exports and does not republish restricted credential fields.
