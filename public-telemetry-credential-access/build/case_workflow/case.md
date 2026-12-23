# Local Elastic alert-to-case workflow

A real Kibana Cases training case was created for the previously validated captured-data alert. It received the single correlation parent, two source-linked triage notes, and the workflow open -> in-progress -> closed. The server's activity trail and a fresh case read establish the result; a successful POST alone is not counted as completion.

- Observed: 2026-12-23T00:40:30.079526+00:00
- Case: `c2cbd42d-9ce7-493a-8c02-4753f1746402`; owner Elastic Security; severity low as a training workflow choice.
- Source: captured L036 -> L017, 26.134 seconds apart; one correlation parent and two building-block records.
- Source index: all 41 safe projection/control records still matched the pinned dataset at verification.
- Attachments: 3; exactly one parent alert and two training notes.
- Connector: none. Alert-status syncing and observable extraction are off for this dedicated case.

## Triage and closure notes

### Evidence review

Triage: the parent alert links audit-log clear L036 to process creation L017, 26.134 seconds later, on the same host, account and source session. Its two building blocks corroborate one sequence and are not two extra incidents. All five synthetic negative controls are absent from the validated ancestry. The complete 41-row indexed projection matches the pinned source/control fields and intervals. This is a review lead: it does not prove that the process caused the clear or that credentials were disclosed. Raw Logon IDs, formatted messages and command payloads were not indexed.

### Training closure

Training closure: source links, alert ancestry and evidence limitations have been checked. Disposition is authorised captured-data validation complete, not a declaration that a production incident was resolved. No endpoint containment, credential or recovery action was performed. Alert-status syncing is disabled for this case, so its administrative closure must not be reported as closing the source alert. Rafael's independent replay and explanation remain pending.

## What closed means here

Only the training case was administratively closed. The source parent and two building-block workflow statuses were read before and after and remained unchanged. This is not evidence that a live incident was resolved, an endpoint was contained or credentials were recovered. The source remains a same-session review lead; causation, actor intent and credential disclosure are unverified. The timestamps in the indexed source are rebased lab clocks.

The raw case/activity responses may include creator profiles and other account fields. The [public evidence](evidence.json) instead uses explicit field allowlists: case scope, parent attachment, approved training-note text, status history and source references. Credentials, private progress state, account profiles, raw Logon IDs, command payloads and formatted Windows messages are not published. No case was pushed to an external service and no response connector was invoked.

## Reproduce or verify

```powershell
python elastic_case_workflow.py --credentials-file C:\private\elastic-credentials.json --state-file C:\private\case-workflow-state.json
python elastic_case_workflow.py --credentials-file C:\private\elastic-credentials.json --state-file C:\private\case-workflow-state.json --verify-only
python -m unittest discover -s tests -v
```

Use the existing authorised loopback-only Elasticsearch/Kibana lab and its previously validated alert. The resumable state file stays outside the repository. A repeat with that state file verifies the same dedicated case and does not add duplicate comments or create another case. The script checks the fixed title, training tags, owner, connector and settings before any mutation; it refuses to modify an unrelated or unexpectedly changed case. `--verify-only` makes no Kibana or Elasticsearch mutations and refreshes the local evidence files. It does not collect live endpoint telemetry, alter the rule, change source alert statuses or perform containment. Twenty-six project tests pass, including source-parent identity, case scope, paging/completeness and private-field rejection.

**Interview practice:** Explain why one parent and two building blocks are one sequence, why a source-linked triage note must separate observation from inference, and why closing a case with alert syncing off is different from resolving an alert. Review the server-recorded status trail rather than presenting an API request as a completed workflow.

The workflow was assistant-executed. Rafael's independent replay and explanation remain pending; no professional ITSM experience, production SOC work, new certification or platform completion is claimed. The resume was not changed.

References: [earlier alert evidence](../elastic_lab/alert_validation.json), [captured case](../demo/case.md), [Kibana create case API](https://www.elastic.co/docs/api/kibana/operation/operation-createcasedefaultspace), [attachment API](https://www.elastic.co/docs/api/kibana/operation/operation-createcaseattachmentdefaultspace), [case update API](https://www.elastic.co/docs/api/kibana/operation/operation-updatecasedefaultspace).
