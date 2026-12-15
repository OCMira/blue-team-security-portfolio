# CaseWeaver: cross-source incident capstone

A synthetic SOC investigation that joins email, endpoint, and cloud events into evidence-linked **review cases**. It is an offline Python 3.10+ exercise with no external services or credentials. The tool proposes leads; it does not confirm compromise or execute containment.

## Analyst question

Does a suspicious email, subsequent endpoint activity, and sensitive cloud activity involving the same user form a sequence that warrants escalation? What evidence supports each link, and what remains unproven?

## Run

```powershell
python -m unittest discover -s tests -v
python caseweaver.py samples/synthetic_events.jsonl --output build/demo
```

Review [the generated report](build/demo/report.md), [cases](build/demo/cases.json), and [normalized timeline](build/demo/timeline.json). The demo has 13 synthetic records, two review cases, and one benign-control account. The inputs use `.test` domains and reserved documentation IP ranges.

## What is tested

- **CW-001:** a suspicious email to Alex, encoded PowerShell on Alex's workstation, a connection to the email's URL host, and unapproved cloud access-key, policy, and logging changes. The common user and time window make this a high-priority lead. The data does not establish that the email caused the later actions.
- **CW-002:** a suspicious email to Sam and a network connection to its URL host. There is no suspicious process or cloud evidence, so this remains a lower-confidence review case.
- **Benign control:** Kim receives a correctly authenticated training email, uses an expected web destination, launches ordinary PowerShell, and has a documented approved cloud change. No case is created.

The tests check correct case generation, evidence references, approved-change handling, time-window isolation, invalid input rejection, and reproducible outputs. Source SHA-256 is recorded in the report so a reviewer can identify the exact input analyzed.

## Event contract

Each UTF-8 JSONL line must contain `id`, an offset-aware ISO 8601 `timestamp`, `source` (`email`, `endpoint`, or `cloud`), `kind`, `user`, and a `details` object. IDs must be unique. The fixture describes endpoint activity in a Sysmon-style form but is **not** an exported Sysmon log. See [scenario and schema](docs/scenario.md).

## Triage method

1. Flag delivered mail with a DMARC failure or Reply-To mismatch.
2. Flag encoded PowerShell creation in endpoint telemetry.
3. Link an email URL host to endpoint network telemetry for the same user within two hours.
4. Flag `CreateAccessKey`, `AttachUserPolicy`, or `StopLogging` without an approved change for the same user within four hours.
5. Open a review case when at least two source stages are present. Analysts verify context before any action.

Read the [analyst walkthrough and response playbook](docs/analyst-walkthrough.md) for the human investigation steps and a concise interview demonstration.

## Limits

This small lab validates the deterministic rules on synthetic fixtures; it does not measure detection performance in a real SOC. Same-user and close-time matches can be coincidences. DMARC results and change approvals must be checked against trusted systems in a real investigation. No actual Microsoft Sentinel, Defender, or AWS tenant was used for this project.

## References

- [ASD incident guidance](https://www.cyber.gov.au/ism/2026-09/guidelines-for-cyber-security-incidents) on response plans, incident registers, and evidence integrity.
- [Microsoft Sysmon event guidance](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) for the process and network telemetry concepts represented in the fixture.
