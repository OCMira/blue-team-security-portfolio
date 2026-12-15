# Approval-gated SOAR desk exercise

All tickets and response actions below are simulated. The evidence and decisions are fictional fixtures.

## Ticket register

| Ticket | Alert | Priority | Context | Proposed action | State |
| --- | --- | --- | --- | --- | --- |
| SIM-001 | SOAR-001 | high | suspicious in synthetic sign-in case | revoke_sessions | simulated_active |
| SIM-002 | SOAR-002 | medium | change context needs verification | disable_access_key | rejected |
| SIM-003 | SOAR-003 | high | unconfirmed endpoint anomaly | isolate_host | simulated_rolled_back |
| SIM-004 | SOAR-004 | high | shared synthetic phishing indicators | quarantine_messages | awaiting_approval |

## Audit trail

| Seq | Alert | Event | Detail |
| ---: | --- | --- | --- |
| 1 | SOAR-001 | alert_received | source=Entra sign-in review; priority=high |
| 2 | SOAR-001 | enrichment | IP=203.0.113.60; assessment=suspicious in synthetic sign-in case; source=Entra fixture S02-S06 |
| 3 | SOAR-001 | ticket_created | SIM-001 |
| 4 | SOAR-001 | action_proposed | revoke_sessions |
| 5 | SOAR-001 | action_approved | reviewer=shift-lead; reason=synthetic high-risk sign-in sequence; scope reviewed |
| 6 | SOAR-001 | simulation_executed | revoke_sessions |
| 7 | SOAR-002 | alert_received | source=CloudTrail admin change; priority=medium |
| 8 | SOAR-002 | enrichment | IP=198.51.100.20; assessment=change context needs verification; source=synthetic change ledger CHG-21 |
| 9 | SOAR-002 | ticket_created | SIM-002 |
| 10 | SOAR-002 | action_proposed | disable_access_key |
| 11 | SOAR-002 | action_rejected | reviewer=shift-lead; reason=maintenance ticket CHG-21 requires validation before key change |
| 12 | SOAR-003 | alert_received | source=Endpoint policy alert; priority=high |
| 13 | SOAR-003 | enrichment | IP=203.0.113.70; assessment=unconfirmed endpoint anomaly; source=synthetic endpoint fixture |
| 14 | SOAR-003 | ticket_created | SIM-003 |
| 15 | SOAR-003 | action_proposed | isolate_host |
| 16 | SOAR-003 | action_approved | reviewer=incident-manager; reason=temporary isolation approved pending host-owner review |
| 17 | SOAR-003 | simulation_executed | isolate_host |
| 18 | SOAR-003 | simulation_rolled_back | reviewer=incident-manager; reason=host-owner and signed deployment evidence establish approved maintenance |
| 19 | SOAR-004 | alert_received | source=Phishing campaign cluster; priority=high |
| 20 | SOAR-004 | enrichment | IP=203.0.113.80; assessment=shared synthetic phishing indicators; source=campaign fixture A-01 to A-03 |
| 21 | SOAR-004 | ticket_created | SIM-004 |
| 22 | SOAR-004 | action_proposed | quarantine_messages |
| 23 | SOAR-004 | approval_missing | No simulation action executed |

## Analyst interpretation

A proposed containment action remains pending without an independent, reasoned approval. The rollback exercise records why a simulated action was reversed after new context. These fixtures do not model real ticket APIs, permissions, concurrency, or business impact.
