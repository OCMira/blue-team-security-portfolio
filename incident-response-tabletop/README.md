# Incident response desk exercise

This project uses the six source records in [CaseWeaver's CW-001 synthetic case](../caseweaver-incident-capstone/build/demo/report.md) to rehearse phishing and suspected-account response. It provides [phishing](docs/phishing_playbook.md) and [compromised-account](docs/compromised_account_playbook.md) playbooks, six [facilitator injects](exercise/injects.jsonl), ten [scripted decisions](exercise/decisions.jsonl), an evidence register with SHA-256 hashes, an incident log and register, a situation report, and an after-action review.

This is a **scripted desk exercise**, not a human team tabletop, live incident, forensic collection, or actual containment. The fictitious approval and business-impact statements are exercise inputs. Rafael should rehearse the decisions and revise them in his own words before mentioning this work in an interview.

## Reproduce

From this folder, using Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python tabletop.py
```

The validator checks event and inject references, chronological decisions, evidence preservation, prior incident-lead approval for simulated containment, and a recovery-validation request. The demo outputs are in [`build/demo/`](build/demo/): [situation report](build/demo/situation_report.md), [decision log](build/demo/incident_log.csv), [incident register](build/demo/incident_register.csv), [evidence register](build/demo/evidence_register.csv), and [after-action review](build/demo/after_action.md). Blank [custody](docs/chain_of_custody_template.csv) and [incident register](docs/incident_register_template.csv) templates are included for future exercises.

## Decisions to explain

1. **Escalation at D03:** M-001 plus E-001/E-002 warrants high-priority review; it does not prove email-to-endpoint causation.
2. **Preservation at D01, D02, D04, D05:** all six source records are in the simulated evidence register before any containment step.
3. **Classification at D06:** the incident lead labels a *suspected* incident after cloud changes and a facilitator statement about no change ticket. That statement needs independent verification.
4. **Approval at D08:** the incident lead approves limited simulated containment after the scripted business-impact discussion. D09 only records what would be done.
5. **Recovery at D10:** the lead requests key, role, endpoint, and logging checks before closure.

The evidence hashes are over canonical JSON copies of the synthetic events, which makes the demo reproducible. They are **not** hashes of live forensic images. The [after-action review](build/demo/after_action.md) gives timing from the scripted injects and identifies the missing real-world checks.

## Guidance used

The [Australian Signals Directorate's December 2026 ISM incident guidance](https://www.cyber.gov.au/ism/2026-12/guidelines-for-cyber-security-incidents) covers response plans, incident registers, evidence integrity, coordinated remediation, and enhanced monitoring. The [ASD practitioner guidance](https://www.cyber.gov.au/publication/cyber-security-incident-response-planning-practitioner-guidance) provides planning and playbook context. These documents inform the exercise; this portfolio is not a compliance assessment or an organisation-approved plan.

**Interview summary:** “I replayed a synthetic phishing-to-cloud case as a scripted response exercise, logged ten decisions, preserved six source records with hashes, and added an approval gate before simulated containment. I documented the gaps that would need a real team and real systems to resolve.”
