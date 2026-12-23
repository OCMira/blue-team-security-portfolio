# Local Elastic EQL validation of a captured Windows session lead

This lab runs an [EQL sequence](../elastic_lab.py) in **Elasticsearch 9.6.0** on a self-managed Windows instance bound to `127.0.0.1`. It extends the [184-record OTRF attack-simulation case](../build/demo/case.md). The [machine result](../build/elastic_lab/eql_validation.json) records the actual API result. The official Windows ZIP archives for Elasticsearch and Kibana were SHA-512 checked against Elastic's published sidecar files before extraction. The lab used built-in authentication and a single-node, localhost HTTP connection; this is a disposable local setup, not a production security configuration.

Of 184 host records, the projection selected all **36 captured Security events** and added **five labelled synthetic negative controls**. Source Logon IDs were compared only in memory, then replaced with opaque session labels. The indexed documents contain event code/category, source-line reference, host, account, session label, source-local elapsed milliseconds, and provenance. They exclude the raw formatted 1102 message, command lines, Logon IDs, LSASS details, and credential material. A recent synthetic clock preserves source-local ordering and intervals for the lab. It does not assert that the archive's timestamps were UTC or that these events happened today.

The rule logic asks whether Security 1102 is followed within one minute by Security 4688 for the **same host, account, and source session**:

```eql
sequence by host.name, user.name, session.id with maxspan=1m
  [any where event.code == "1102"]
  [process where event.code == "4688"]
```

The authenticated `_eql/search` API returned **L036 → L017**, 26,134 ms apart. The expected pair was L036 → L017; result **PASS**. None of the five controls entered the result: different session, host, or account; process outside the one-minute window; and process before the clear. The source events are captured lab activity; the controls are invented counterexamples. The complete query, counts, source hashes, and returned pair are in the machine result.

## Actual detection-engine alert evidence

The [reviewed EQL detection rule](../elastic_rule.json) was created and enabled in the local Kibana Security detection engine. The [deployment check](../build/elastic_lab/rule_deployment.json) verifies its query, index, schedule and enabled state against the saved definition. An existing rule is read and compared rather than silently overwritten. Deployment alone is not treated as proof of an alert.

The separate [read-only alert validator](../elastic_alert_validate.py) observed an actual rule execution at **2026-12-22 02:37:24 UTC** and checked its evidence on 22 December 2026. It found **one correlation parent alert and two building-block records**, all linked to the same rule and alert group. The parent's source ancestors were L036 and L017, in that order. Building-block group positions 0 and 1 corroborated those two source records. These are **three alert-index documents for one sequence**, not three independent incidents.

The validator also fetched the full lab source index and compared all **41 documents** with the pinned projection: exactly 36 captured Security records and five controls, the same allowed fields, and one common rebasing origin preserving every source-local interval. It rejects extra or changed fields, incomplete search results, altered parent source references, a mismatched source index, and building blocks attached to another parent. None of the five controls occurs in the validated alert ancestry. The [validation summary](../build/elastic_lab/alert_validation.json) and [restricted alert evidence](../build/elastic_lab/alert_evidence.json) are saved separately from credentials.

This validator does not create alerts, change their workflow status, run response actions or invoke connectors. The observed alert was open at the time of review. The lab has no enrolled EDR agent; indexing a captured Security projection is not live endpoint collection. Functional tests also check that authenticated local API calls reject remote authorities, credential-bearing URLs and redirects. The initial captured/projection and alert stage had twenty tests; six [case-workflow checks](../tests/test_case_workflow.py) now bring the project total to twenty-six.

## Alert-to-case training workflow

The [Cases follow-up](../build/case_workflow/case.md) uses the previously validated parent alert, not its building blocks as separate incidents. The actual local training case has one parent attachment and two notes, with server-recorded transitions from open to in-progress to closed. No external connector is configured, and case-to-alert status syncing is off. A second read-only verification confirms the complete case, source links and unchanged workflow statuses of all three alert-index records. The closure is administrative completion of a captured-data training exercise; it is not production incident resolution or endpoint response. Account profiles and private resumable state are omitted from the public evidence.

This is a review lead. The sequence does not establish who cleared the log, why it was cleared, whether the later process caused it, or whether credentials were exposed. The indexed subset contains Security events only; the [full case](../build/demo/case.md) reviews the Sysmon and Security evidence together.

## Reproduce

The later [Filebeat stage](../build/filebeat_ingestion/case.md) uses two separate indices and one controlled NDJSON file. Its corrected pass preserves all 41 projected source/control records and isolates one deliberately malformed line. It validates the same EQL source pair without deploying another rule or changing this case's alerts. A real 42-event HTTP 400 failure, correction, and explicit replay are documented. Six additional checks bring the project to 32 tests. See its [separate reproduction instructions](filebeat-ingestion.md).

Install matching Elasticsearch and Kibana Windows ZIPs following [Elastic's Windows guide](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-with-zip-on-windows), verify their published SHA-512 files, and use [minimal security](https://www.elastic.co/docs/deploy-manage/security/set-up-minimal-security) with both services bound to loopback. Keep the generated `elastic` password in a private JSON file outside this repository, such as `{"elastic":"YOUR_LOCAL_LAB_PASSWORD"}`. Then run from the repository root:

```powershell
python public-telemetry-credential-access/elastic_lab.py --credentials-file C:\path\to\private-credentials.json
python public-telemetry-credential-access/elastic_rule_deploy.py --credentials-file C:\path\to\private-credentials.json
python public-telemetry-credential-access/elastic_alert_validate.py --credentials-file C:\path\to\private-credentials.json
python -m unittest discover -s public-telemetry-credential-access/tests -v
```

The ingestion script refuses a non-loopback endpoint and creates the fixed lab index `soc-captured-security-lab-v1`. For a second ingestion-only run, supply a new `--index` name; the reviewed scheduled rule and alert validator remain scoped to the original fixed index. The pinned source archive is already included. The rule needs time to execute against documents in its lookback window; alert validation should fail if the expected evidence is missing, rather than fabricating a success. Review the source timestamps and rule execution state before changing any lab configuration.

## Two-minute interview walkthrough

The subsequent [bounded Filebeat recovery case](../build/filebeat_recovery/case.md) checks a different operational question: can the controlled input survive temporary output unavailability and a normal same-state restart without an observed resend? Its ledger, two graceful stops and byte-offset checkpoints support that one observed sequence; they do not establish general delivery guarantees. Five more offline checks bring the project to 37 tests. The original detection rule and case remain separate.

1. **Question:** Does an audit-log clear precede a process creation on the same host, account and source session within one minute?
2. **Evidence:** The pinned capture contributes 36 Security events. Five labelled counterexamples challenge the host, account, session and ordering conditions. Raw Logon IDs, messages and commands are not indexed.
3. **Execution:** Elasticsearch EQL returned L036 → L017. The Kibana detection engine also produced a parent alert whose ancestors and two building blocks link those same source records.
4. **Quality check:** The read-only validator compares all indexed fields and intervals with the source projection and checks parent/block lineage. It does not count the two building blocks as additional incidents.
5. **Limit:** This is an assistant-executed self-managed lab on captured attack-simulation data, with rebased timestamps. It does not prove causation, credential disclosure, production SIEM experience, Sentinel deployment or live EDR use.

Rafael's independent replay and explanation are still pending. Keep this under portfolio material; do not add a claim of personally operated production monitoring to the resume.

API references: [Elastic Security detection APIs](https://www.elastic.co/docs/solutions/security/detect-and-alert/using-the-api) and [EQL rule behaviour](https://www.elastic.co/docs/solutions/security/detect-and-alert/eql).
