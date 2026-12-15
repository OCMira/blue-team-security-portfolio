# Analyst walkthrough and response playbook

## Two-minute demonstration

1. Open `samples/synthetic_events.jsonl` and explain the three sources and immutable event IDs.
2. Run the demo command. Open `build/demo/report.md` and show the two generated review cases.
3. For CW-001, point to `M-001`, `E-001`, `E-002`, and `C-001` through `C-003`. Explain that the exact domain match supports the mail-to-endpoint link; the cloud link is only same-user and same-window.
4. For CW-002, explain why the network match is worth checking but does not establish a malicious process or cloud action.
5. Show Kim's records and the approved change that do not create a case. State the lab limits clearly.

## Analyst response sequence

| Stage | Human action | Record to keep |
| --- | --- | --- |
| Validate | Check mail gateway provenance, DMARC results, URL destination, user identity, clock offsets, and source completeness | Source IDs, query, timestamps, analyst name |
| Scope | Review the endpoint process parent, command line, network connections, cloud session, and key use around the window | Evidence table and timeline |
| Authorize | Contact account owner and change approver; confirm whether cloud changes were planned | Decision, approver, ticket, time |
| Escalate | If unauthorized activity is supported, follow the organisation's incident response plan and severity rubric | Incident record and escalation time |
| Contain | With approval, revoke sessions or keys, isolate affected host, and restore logging as appropriate | Command/change record and rollback plan |
| Preserve | Hash exported evidence, restrict access, and record every handling step | Evidence manifest and chain-of-custody log |
| Improve | Tune detections, add missing telemetry, and review false positives | After-action findings and owner |

## Case decisions

**CW-001:** Escalate for urgent validation because three source stages align and cloud logging was stopped. Do not label it a confirmed breach from this fixture alone. Prioritize checking cloud key use and alternate logs because the visibility gap may affect investigation.

**CW-002:** Ask Sam whether the URL was expected and review browser, proxy, and endpoint telemetry. The observed connection does not alone prove execution or compromise.

**Kim control:** No alert from the present rules. The approved change and authentication result are fixture claims; in a real environment, verify them against trusted ticket and mail systems.

## Executive summary draft

The lab produced two review cases from 13 synthetic records. One has matching email and endpoint URL evidence plus later sensitive cloud changes; a second has only mail and network evidence. No incident is confirmed. The next decisions depend on user and change-owner verification, complete endpoint/cloud logs, and preservation of evidence.
