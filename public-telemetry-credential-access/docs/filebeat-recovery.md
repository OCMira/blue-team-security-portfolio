# Reproduce the bounded recovery and restart check

Use a fresh authorized Windows lab with the authenticated loopback Elasticsearch 9.6.0 instance, official Filebeat 9.6.0 Windows ZIP and sidecar from the [earlier reproduction notes](filebeat-ingestion.md). Read the [observed report and limitations](../build/filebeat_recovery/case.md). Keep the extracted binary, credentials, work directory, process logs and registry outside the public checkout.

From this project directory, substitute private absolute paths:

```powershell
python filebeat_recovery.py --directory C:\private-lab\recovery-run --credentials-file C:\private-lab\credentials.json --archive C:\private-lab\filebeat-9.6.0-windows-x86_64.zip --checksum C:\private-lab\filebeat-9.6.0-windows-x86_64.zip.sha512 --executable C:\private-lab\filebeat-9.6.0-windows-x86_64\filebeat.exe
python -m unittest discover -s tests -v
```

Run the controller as a separate Python process. It starts its own hidden dedicated child console, requires its console membership to be exactly that child and the helper before signalling, and verifies exit code and stop logs. It does not send keyboard input or signal a user-selected process. If the scope check fails, it refuses the console event; failure cleanup can terminate only the child it created and is not reported as a graceful stop.

The controller verifies the archive/sidecar and extracted binary, checks the local authenticated server version, creates only `soc-filebeat-recovery-security-v1` and `soc-filebeat-recovery-quarantine-v1`, and refuses to overwrite existing indices or a prior working directory. If a run stops midway, inspect the private progress and logs before repeating; this command does not automatically resume an interrupted experiment. Do not delete a registry or index to conceal unexplained loss or duplication. Use a separately prepared fresh lab for an independent repetition rather than overwriting the recorded run.

The initial file contains 36 captured Security projections and four synthetic controls. The fifth, `C_BEFORE_CLEAR`, is held for an append after restart. Only this exact generated file is watched. The first 1,024 bytes are checked unchanged after append so the configured fingerprint identity remains applicable. Stable input ID and the same registry directory are preserved. Explicit `registry.flush: 0s` and `shutdown_timeout: 10s` support this controlled checkpoint review; they are lab choices, not production tuning recommendations.

A temporary authenticated forwarding gate binds only to `127.0.0.1` on an ephemeral port. It returns HTTP 503 until the 40-event queue/zero-index state is observed, then forwards only version/license reads and reviewed bulk actions to the existing loopback Elasticsearch service. Bulk payloads are checked against the pinned source projection before forwarding; only safe reference, operation and response-status entries are exported. Neither the Elasticsearch service nor its security configuration is changed by the gate. Runtime output and credentials remain private.

The two normal stops require actual shutdown messages plus exit code 0. Each checkpoint must have exactly one matching source entry and an offset equal to the controlled file length. The restart has a bounded 12-second unchanged-file observation, followed by a single append. Final complete read-back checks all source/control fields and intervals, every document version, zero quarantine events and the expected EQL pair. The controller closes its gate and cleans up owned child processes on exit. It never modifies existing alert or case status.

CI runs the offline source/ledger/checkpoint counterfactual tests against saved safe evidence. It does not run Filebeat, replay the outage or establish operational reliability. Independent execution remains necessary before a resume or interview claim of personal hands-on familiarity.
