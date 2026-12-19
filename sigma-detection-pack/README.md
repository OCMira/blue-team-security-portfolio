# Sigma detection and regression pack

Ten experimental Sigma rules cover Windows process creation, registry and event log changes, scheduled tasks, services, and AWS CloudTrail identity/logging changes. Each rule has a labeled positive and negative synthetic event. All ten rules were parsed with **pySigma 2.4.0**, and all 20 fixtures matched their expected outcomes in the pack's deliberately limited local matcher. Review the [validation report](build/demo/report.md), [machine-readable results](build/demo/validation.json), [rule files](rules/), and [fixtures](fixtures/events.jsonl).

This is a **detection engineering lab**, not deployed SIEM content. pySigma confirms parsing, while `verify_rules.py` checks a small documented subset of Sigma field modifiers and conditions against synthetic records. It does not convert rules for a Splunk, Elastic, or Sentinel backend, and it does not measure performance or false-positive rates in production.

A [captured-event review](build/captured_rule_review.md) checks rule 01 against 16 Sysmon process starts from a pinned OTRF attack-simulation host archive. The existing exact-switch rule misses the one captured `-enc` PowerShell process; an unpromoted candidate alternative matches it and the earlier synthetic abbreviated-switch challenge. A Security 4688 record corroborates that process across host, PID, image, exact command line, user, and source-local time; altered-field tests reject false joins. The report derives each captured outcome from evaluated rows and withdraws the coverage claim if the candidate is filtered or the switch disappears. This is a coverage finding on a small lab capture, not a production recall estimate. The source archive and encoded command text are not republished.

## Reproduce

Python 3.10+ with the pinned [requirements](requirements.txt):

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python verify_rules.py
python captured_rule_review.py
```

The pack uses the [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md) for metadata, log sources, detections, fields, false-positive notes, severity, and tags. The local matcher supports equality, `contains`, `endswith`, `startswith`, `selection`, and `selection and not filter_approved`; it rejects unsupported expressions rather than silently guessing their meaning.

`captured_rule_review.py` downloads and verifies the pinned OTRF host ZIP and JSON before evaluating captured Sysmon Event 1 records. Pass `--archive PATH` to use a predownloaded ZIP. Its [safe derived event export](build/captured_process_review.csv) preserves source line numbers, process identity, the command switch shape, and both rule outcomes without storing the original encoded command.

## Analyst review

| Area | Rules | Review before deployment |
| --- | --- | --- |
| Windows execution and persistence | 01–04, 07 | Check process/registry/task/service field mappings, script contents, signatures, parentage, and approved automation. |
| Windows privilege and log changes | 05–06 | Confirm group naming, subject/member fields, maintenance windows, and upstream log forwarding. |
| AWS identity and audit | 08–10 | Confirm CloudTrail coverage, actor/target context, change tickets, and alternate logging after `StopLogging`. |

Two filters (`LAB\svc-inventory` and `ApprovedInventorySvc`) are explicit **fictional lab approvals**. In a real environment, an account or service name alone would not prove an activity is authorized. A rule reviewer should connect exceptions to maintained approvals and test for bypasses. The 10/10 positive and 10/10 negative result applies only to these fixtures.

The ATT&CK tags were checked against current MITRE entries, including [Clear Windows Event Logs T1685.005](https://attack.mitre.org/techniques/T1685/005/), [Disable or Modify Cloud Log T1685.002](https://attack.mitre.org/techniques/T1685/002/), [Additional Local or Domain Groups T1098.007](https://attack.mitre.org/techniques/T1098/007/), and [Additional Cloud Roles T1098.003](https://attack.mitre.org/techniques/T1098/003/). The tags describe possible adversary behavior, not a conclusion that any fixture is malicious.

**Interview summary:** “I authored ten Sigma rules across Windows and AWS, validated their structure with pySigma, built positive and benign fixtures, and tested approval filters. The pack is synthetic and would need backend field mapping and live tuning before operational use.”
