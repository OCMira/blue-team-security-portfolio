# Blue Team Security Portfolio

Personal SOC and cybersecurity analyst lab projects by **Rafael Miguel Ong Sexcion**. The portfolio has 25 projects: 22 use synthetic fixtures or controlled demos, five also investigate public captured attack-simulation datasets, and one is a public-source threat intelligence brief. Their code, tests, and investigation outputs can be reviewed. They demonstrate repeatable analysis workflows, not production SOC or incident-response experience.

For interviews, use the [captured-case practice drill](docs/captured-case-interview-drill.md) to explain three source-linked investigations, challenge the joins, and state what the evidence cannot establish.

## Start here: captured lab evidence

These cases are the quickest way to review the investigation work. Each links observations to pinned public lab sources and states what the available records cannot prove.

| Case | Evidence to inspect | Boundary |
| --- | --- | --- |
| [Windows credential-access review](public-telemetry-credential-access/build/demo/case.md) | 184 captured Security/Sysmon records; source-linked joins, [KQL session review](sentinel-kql-detection-lab/docs/captured-session-join-kql-review.md), [local Elastic alert validation](public-telemetry-credential-access/docs/elastic-siem-lab.md), [Kibana Cases workflow](public-telemetry-credential-access/build/case_workflow/case.md), [Filebeat troubleshooting](public-telemetry-credential-access/build/filebeat_ingestion/case.md) and [bounded recovery/restart evidence](public-telemetry-credential-access/build/filebeat_recovery/case.md) | No dump contents, recovered credentials, live EDR or production incident resolution |
| [Packet-to-host investigation](network-traffic-investigation/public_capture/build/host_network_case.md) | 961 packet frames and 13,969 host records; WFP/Sysmon/PowerShell joins, [clock-quality checks](ingestion-quality-lab/build/case.md), and [sequence-aware HTTP byte/direction validation](network-traffic-investigation/public_capture/build/stream_coverage/case.md) | No copied-file identification or verified exfiltration |
| [AWS role and S3 review](cloudtrail-iam-investigation/public_capture/build/case.md) | 103 captured events; STS response linked to 11 S3 calls without publishing credential fields | No operator attribution or exfiltration proof |
| [Detection validation](sigma-detection-pack/build/captured_rule_review.md) | A captured `-enc` rule miss, Security 4688 corroboration, a [public KQL engine check](sentinel-kql-detection-lab/docs/captured-windows-kql-review.md), and [actual Sigma-to-Elasticsearch query validation](sigma-detection-pack/build/elastic_backend/case.md) with case-variation controls | Candidate remains unpromoted; no Sentinel deployment or production detection rate |

## Full project index

For a file-triage example, the [signed-vendor YARA review](public-telemetry-credential-access/static_triage/README.md) compares selected strings with actual PE imports and demonstrates why a broad memory-API match is insufficient for a malware verdict. It publishes metadata only and extends the existing Windows/Filebeat project.

| Project | Analyst question | Reviewable output |
| --- | --- | --- |
| [SignalDesk SOC Lab](signaldesk-soc-lab/README.md) | Which Windows and Linux events warrant investigation? | Five ATT&CK-mapped alerts, evidence-linked cases, dashboard, and tests |
| [MailShield Phishing Triage](mailshield-phishing-triage/README.md) | What indicators make an email suspicious? | Header and URL indicators, hashes, triage scores, and sample case notes |
| [CloudTrail IAM Investigation](cloudtrail-iam-investigation/README.md) | Do cloud identity, storage, KMS, and logging changes form review leads? | Two synthetic cases with 11 findings, plus a captured 103-event AWS case linking an STS response to 11 S3 calls by in-memory key ID comparison without publishing credential material |
| [CaseWeaver Incident Capstone](caseweaver-incident-capstone/README.md) | Do email, endpoint, and cloud events form an escalation lead? | Two evidence-linked review cases, benign control, response playbook, and tests |
| [KQL Detection Lab](sentinel-kql-detection-lab/README.md) | Which identity, Windows, and Entra audit events merit review? | Ten KQL queries executed against the public Log Analytics demo engine with synthetic data, two unchanged queries checked on captured Security projections, and a case-specific session join challenged by five synthetic controls |
| [Endpoint Investigation Lab](endpoint-investigation-lab/README.md) | How do process trees, outbound connections, and persistence events form review leads? | Three synthetic attack paths, three benign controls, evidence-linked case report, and tests |
| [Network Traffic Investigation](network-traffic-investigation/README.md) | What do synthetic packets and a captured host/network pair show? | Synthetic DNS/HTTP/TLS case with Suricata controls, plus OTRF packet-to-Windows event correlation and evidence-quality findings |
| [Vulnerability Operations](vulnerability-operations-lab/README.md) | Which findings should owners fix first, and what proves closure? | Deduplicated scanner imports, risk-ranked owner queue, SLA dashboard, recheck decisions, and tests |
| [Incident Response Desk Exercise](incident-response-tabletop/README.md) | How should a suspected phishing-to-cloud case be escalated and handled? | Two playbooks, scripted injects and decisions, evidence register, approval gate, situation report, and after-action review |
| [Sigma Detection Pack](sigma-detection-pack/README.md) | Which Windows and AWS behaviors should generate review leads? | Ten pySigma-parsed rules, 20 labeled fixtures, and a captured Sysmon `-enc` coverage gap with a tested tuning candidate and Security 4688 corroboration |
| [Entra Identity Investigation](entra-identity-investigation/README.md) | Do sign-in and audit changes form a possible account-abuse sequence? | Spray lead, risky sign-in, security-info reset, role grant, app consent, timeline, controls, and tests |
| [Threat-Hunting Notebook](threat-hunting-notebook/README.md) | What do explicit cloud, endpoint, identity, and DNS hypotheses find? | Four executed SQL hunts, source hashes, three review leads, a negative hunt, and regression tests |
| [SOC Alert Quality](soc-alert-quality/README.md) | How do labeled challenge cases change detection precision and recall? | Confusion matrix, false-positive and missed-case analysis, illustrative triage timing, and HTML dashboard |
| [Phishing Campaign Cluster](phishing-campaign-cluster/README.md) | Which messages share independent indicators? | Two evidence-linked synthetic review groups, three controls, timeline, and case report |
| [Portfolio Regression Harness](portfolio-regression-harness/README.md) | Do saved cases still link to their source events and expected fixture outcomes? | Six cross-project checks, mutation tests, drift baseline, and CI report |
| [SOAR Workflow Simulator](soar-workflow-simulator/README.md) | How should an alert move through enrichment, approval, response, and reversal? | Four local tickets, four simulated action states, hash-linked audit, and tests |
| [Web Attack Log Investigation](web-attack-log-investigation/README.md) | Which web requests form review leads, and which are approved maintenance? | Three evidence-linked leads, a separate scanner change record, benign controls, and tests |
| [Ransomware Precursor Hunt](ransomware-precursor-hunt/README.md) | Do process, service, backup, and file events form a concerning sequence? | Four-stage synthetic lead, approved maintenance control, partial-sequence control, and tests |
| [Data-Transfer Investigation](data-transfer-investigation/README.md) | Does outbound volume plus DNS and file activity warrant exfiltration review? | Per-host baseline, three-source lead, sanctioned control, missing-history gap, and tests |
| [Linux Host Investigation](linux-host-investigation/README.md) | Do SSH, sudo, cron, and connection records form a review sequence? | Parsed syslog, evidence-linked host case, approved exercise control, and tests |
| [Security Event Ingestion Quality](ingestion-quality-lab/README.md) | Can captured logs from different systems be normalized without losing provenance or hiding clock problems? | 14,076 safe normalized records, three public source hashes, contradictory clock flags within one linked process, AWS and Linux quality checks, tests |
| [Public Telemetry Credential-Access Case](public-telemetry-credential-access/README.md) | What do captured Windows and Sysmon events establish about an LSASS dump attempt? | 184 OTRF lab records, five core source rows, four corroborating Security handle records, a same-session audit-log-clear lead, archive hash, measured clock discrepancy, and tests |
| [SOC Shift Handover Pack](soc-handover-pack/README.md) | How can an incoming analyst take over two captured lab leads without losing uncertainty or source links? | Two handovers, 16 validated source references including flow and clock checks, priority rubric, escalation triggers, template, and tests |
| [ASD Essentials Evidence Exercise](asd-essentials-assessment-case/README.md) | What can four selected action areas support from limited fictional evidence? | Source-linked gaps for asset discovery, MFA, restore and alert triage; remediation register and five tests |
| [Scattered Spider Threat Brief](scattered-spider-threat-brief/README.md) | How can reported helpdesk social engineering become an identity hunt? | ASD/MITRE-sourced behaviour map, telemetry requests, benign controls, triage plan, and coverage gaps; hunt not yet executed |

## Run the projects

Most projects use Python 3.10+; see each README for tool and package requirements. Start in the relevant folder:

```text
signaldesk-soc-lab/
  python -m unittest discover -s tests -v
  python -m signaldesk demo --output build/demo

mailshield-phishing-triage/
  python -m unittest discover -s tests -v
  python mailshield.py samples --output build/demo

cloudtrail-iam-investigation/
  python -m unittest discover -s tests -v
  python cloudtrail_iam.py samples/cloudtrail_synthetic.jsonl --output build/demo

caseweaver-incident-capstone/
  python -m unittest discover -s tests -v
  python caseweaver.py samples/synthetic_events.jsonl --output build/demo

sentinel-kql-detection-lab/
  python validate_demo.py
  python captured_windows_validation.py
  python captured_log_clear_validation.py
  python captured_session_join_validation.py
  python -m unittest discover -s tests -v

endpoint-investigation-lab/
  python -m unittest discover -s tests -v
  python endpoint_case.py samples/synthetic_endpoint.jsonl --output build/demo

network-traffic-investigation/
  python3 -m unittest discover -s tests -v
  python3 run_lab.py  # requires tshark and suricata

vulnerability-operations-lab/
  python -m unittest discover -s tests -v
  python vuln_ops.py --as-of 2026-12-15 --output build/demo

incident-response-tabletop/
  python -m unittest discover -s tests -v
  python tabletop.py

sigma-detection-pack/
  python -m pip install -r requirements.txt
  python -m unittest discover -s tests -v
  python verify_rules.py

entra-identity-investigation/
  python -m unittest discover -s tests -v
  python entra_case.py samples/synthetic_identity.jsonl --output build/demo

threat-hunting-notebook/
  python -m unittest discover -s tests -v
  python hunt.py

soc-alert-quality/
  python -m pip install -r ../sigma-detection-pack/requirements.txt
  python -m unittest discover -s tests -v
  python quality.py

phishing-campaign-cluster/
  python -m unittest discover -s tests -v
  python cluster.py

portfolio-regression-harness/
  python -m unittest discover -s tests -v
  python regression.py

soar-workflow-simulator/
  python -m unittest discover -s tests -v
  python simulator.py

web-attack-log-investigation/
  python -m unittest discover -s tests -v
  python web_case.py

ransomware-precursor-hunt/
  python -m unittest discover -s tests -v
  python hunt.py

data-transfer-investigation/
  python -m unittest discover -s tests -v
  python investigate.py

linux-host-investigation/
  python -m unittest discover -s tests -v
  python linux_case.py

public-telemetry-credential-access/
  python -m unittest discover -s tests -v
  python analyze.py

soc-handover-pack/
  python -m unittest discover -s tests -v
  python validate_handover.py

asd-essentials-assessment-case/
  python -m unittest discover -s tests -v
  python assess.py
```

The folders include pre-generated demo reports so a reviewer can inspect the results without running code. For SignalDesk, see the [analyst case study](signaldesk-soc-lab/docs/analyst-case-study.md) and [HTML dashboard](signaldesk-soc-lab/examples/demo/dashboard.html). The KQL lab has [synthetic validation results](sentinel-kql-detection-lab/build/demo_validation.json) and a [captured Windows review](sentinel-kql-detection-lab/docs/captured-windows-kql-review.md). For the other projects, see the `build/demo` folders.

## Scope and limitations

- All homegrown sample emails, events, accounts, and findings are synthetic. The public Windows, network, AWS, and ingestion cases use OTRF's captured attack-simulation data with source attribution and licence links.
- The detection counts and test results describe these small fixtures only. They are not claims of production accuracy.
- The tools produce analyst leads that require human validation before any response action.
- No credentials or live customer logs are included.
- The KQL lab used a public Log Analytics demo API, not a configured Microsoft Sentinel tenant.

The repository has no software licence. Contact the author before reusing the code outside review of this portfolio.
