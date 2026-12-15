# Detection engineering notes

## Method

Each rule starts with a specific hypothesis, identifies required telemetry, creates an evidence-linked alert, and includes a test or benign control. Tuning settings live in the generated `config.json`. The engine processes normalized events in timestamp order, then emits independent findings. It does not automatically contain endpoints or accounts.

| Rule | Hypothesis | Required telemetry | Benign control and tuning | Primary gap |
| --- | --- | --- | --- | --- |
| SD-001 | One source fails across many accounts, consistent with spraying | Failed sign-ins with source IP and account | Approved migration IP is suppressed; account threshold and time window configurable | Passwords are not visible; distributed or slow spray may evade threshold |
| SD-002 | Repeated failed sign-ins precede account access | Failed and successful sign-ins with source IP and account | Trusted IPs are excluded; failure threshold configurable | Shared NAT and legitimate mistakes can resemble abuse |
| SD-003 | Encoded PowerShell use warrants review | Process creation with command line | Ordinary PowerShell launch does not alert | Encoded arguments can be legitimate; missing 4688 command line gives no signal |
| SD-004 | Unexpected privilege grant warrants review | Group membership change with actor and target group | Approved change actor is suppressed; group list configurable | A compromised approved actor is not detected by this rule |
| SD-005 | Clearing a Security log may reduce visibility | Event 1102 or equivalent normalized event | Every clear generates an alert for human review | Central collection must exist before local log removal |

## Triage workflow

1. Check alert fields and supporting event IDs. Confirm the timestamps and source/host are plausible.
2. Look for related successful logins, process activity, privilege changes, and log clearing on the same identity or host.
3. Identify a business explanation: change ticket, administrator task, migration, or known test.
4. Decide whether to close, monitor, or escalate. Record the evidence and uncertainty.
5. For confirmed incidents, follow the organization's response process. This lab only suggests next steps.

## What the metrics mean

The default 23-event dataset is deliberately constructed to exercise five rules and two benign controls. It gives 5/5 true positives and no false positives **within those examples**. It cannot establish sensitivity, precision, or operating cost on production telemetry. More useful next experiments would include larger sampled logs, time-skew tests, missing fields, shared IPs, administrator scripts, and drift in account names.

## Data handling

Windows Security logs and Linux auth logs can contain identities and network information. Keep real exports private, minimize retention, and redact before sharing. The committed fixture uses documentation-range IP addresses and invented users. The synthetic PowerShell command is stored as text and is never executed.
