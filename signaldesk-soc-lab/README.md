# SignalDesk SOC Lab

A reproducible **SOC Analyst / Cybersecurity Analyst portfolio project**. It ingests normalized Windows and Linux security events, correlates them into five explainable detections, suggests investigation groups, evaluates the detections against a labeled lab fixture, and generates evidence-linked case reports plus an HTML dashboard.

The default demo is synthetic and safe: it does not run attack commands, change accounts, or touch production systems. The optional adapters can convert authorized local logs into the same format.

## Quick start

Python 3.10+ is the only requirement. From this folder:

```powershell
python -m unittest discover -s tests -v
python -m signaldesk demo --output build/demo
python -m http.server 8000 --directory build/demo
```

Open `http://localhost:8000/dashboard.html`. The demo also writes `build/demo/alerts.json`, `triage_groups.json`, `metrics.json`, `events.jsonl`, `config.json`, `labels.json`, and five Markdown case reports under `build/demo/cases/`.

On macOS/Linux, the same Python commands work. Stop the local server with Ctrl+C.

## What is demonstrated

| Detection | Signal | ATT&CK mapping | Lab evidence |
| --- | --- | --- | --- |
| SD-001 | Five distinct account failures from one IP in ten minutes; a spraying hypothesis, since passwords are not visible in these logs | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | S01–S05 |
| SD-002 | Four failures followed by success for one account and IP | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | B01–B05 |
| SD-003 | Encoded PowerShell process argument | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) | P01 |
| SD-004 | Unapproved privileged group membership change | [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | G01 |
| SD-005 | Windows Security log clearing | [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/) | L01 |

The included fixture has 23 events, including a trusted identity migration source and an approved group change as benign controls. The five expected detections all fire. Precision and recall are each 1.00 **on this small labeled fixture only**; the result is not a production accuracy claim. Correlation thresholds, trusted IPs, approved actors, and privileged groups are controlled in `config.json`.

## Architecture

```mermaid
flowchart LR
    A[Windows event export] --> N[Normalized JSONL]
    B[Linux sshd auth.log converter] --> N
    C[Synthetic fixture] --> N
    N --> V[Schema and duplicate ID validation]
    V --> D[Five correlation and event rules]
    D --> R[Alerts and evidence linked case reports]
    R --> H[HTML dashboard]
    C --> L[Ground truth labels]
    L --> M[Fixture precision and recall]
    D --> M
```

The CLI sorts events by UTC timestamp, rejects duplicate IDs, and validates the required event fields. Each alert stores the event IDs used to reach the finding. Alerts sharing an account or host within 30 minutes are placed into a provisional investigation group; the demo produces three groups. See [detection engineering notes](docs/detection-engineering.md) and [sample analyst case study](docs/analyst-case-study.md).

## Analyze your own authorized logs

### Windows Security log

Run PowerShell with permission to read the Security log:

```powershell
.\tools\Export-SecurityEvents.ps1 -OutputPath .\build\windows.jsonl -HoursBack 24
python -m signaldesk analyze --input build/windows.jsonl --output build/windows-analysis
```

The exporter reads event IDs 4624, 4625, 4688, 4728, 4732, and 1102. Event 4688 command lines require the corresponding Windows audit setting; absent command lines reduce SD-003 visibility. Review `build/windows-analysis/dashboard.html` and the event evidence before acting on any finding.

### Linux SSH authentication log

Copy an authorized `auth.log` extract into this folder, then specify the source log's year and UTC offset:

```powershell
python tools/convert_linux_auth.py --input auth.log --output build/linux.jsonl --year 2026 --offset-hours 11
python -m signaldesk analyze --input build/linux.jsonl --output build/linux-analysis
```

The converter handles common `sshd` accepted and failed password lines. Syslog timestamps omit the year and timezone, so these arguments are required for correct correlation. Other log formats need their own adapter.

To analyze combined sources, concatenate normalized JSONL files into one input file. Never include real credentials or personal data in a public repository.

## Validation and limits

```powershell
python -m unittest discover -s tests -v
python -m signaldesk demo --output build/demo
```

GitHub Actions is configured to repeat these checks on every push and pull request once the repository is published. Eight tests cover all five labeled scenarios, time windows, benign controls, duplicate IDs, missing timezones, Linux parsing, alert grouping, and report generation. See [limitations and tuning notes](docs/detection-engineering.md).

## Portfolio evidence

- [Pre-generated demo dashboard](examples/demo/dashboard.html)
- [Sample analyst case study](docs/analyst-case-study.md)
- [Control improvement register](docs/control-improvement-register.csv)

Review the reports and be ready to explain one alert, one false positive control, and one limitation in your own words.

## References

- [MITRE ATT&CK detection strategies](https://attack.mitre.org/detectionstrategies/)
- [Australian Cyber Security Centre event logging and threat detection guidance](https://www.cyber.gov.au/publication/best-practices-for-event-logging-and-threat-detection)
- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)

This is an independent educational project; it is not an official implementation of those frameworks.
