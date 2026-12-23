# Reproduce the controlled Filebeat stage

Read the [observed case and limitations](../build/filebeat_ingestion/case.md) first. This exercise needs an authorized, authenticated **loopback-only** Elasticsearch lab and the official Windows Filebeat 9.6.0 ZIP. It does not need a Windows service, administrator access, live endpoint logs or a Kibana connector. Do not run the service-install script shipped in the ZIP for this exercise.

1. Download the [official Windows ZIP](https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-9.6.0-windows-x86_64.zip) and [SHA512 sidecar](https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-9.6.0-windows-x86_64.zip.sha512). Compare SHA512 before extraction or execution; the checked value and size are in the public evidence. Extract outside the repository. Keep a private JSON file containing the local lab's `elastic` password outside the checkout.
2. Run `prepare` below from this project directory, substituting private absolute paths. It verifies the archive/sidecar against the pinned version, generates one controlled NDJSON file and a configuration, and creates only the two named lab indices. It refuses an existing working directory; Elasticsearch also refuses creation if either index exists. It does not overwrite or delete indices. Review any interrupted setup before repeating it.
3. Set the child process's `SOC_LAB_ELASTIC_PASSWORD` environment variable from your private credential file. Do not put a password in command text, commit it, or print an exported configuration. Use `filebeat.exe test config` with the same explicit paths, redirecting output to a private file: runtime logs can include machine details. A successful syntax check is not an ingestion check.
4. Run the binary in the foreground using the generated config and dedicated data/log paths. It watches only the generated file. Do not run `setup`, enable modules or add event-log inputs. Run `verify` in another terminal. It requires exactly 41 valid documents and one known quarantine event, exact source fields/intervals and the expected EQL pair; it fails on missing, changed or extra data.
5. Stop your owned foreground process, verify it exited, then run `verify` again. Do not infer clean shutdown from session exit alone. Preserve private state/logs for any future restart investigation; do not delete a registry to hide unexplained delivery loss.

```powershell
python filebeat_ingestion.py prepare --directory C:\private-lab\filebeat-run --credentials-file C:\private-lab\credentials.json --archive C:\private-lab\filebeat-9.6.0-windows-x86_64.zip --checksum C:\private-lab\filebeat-9.6.0-windows-x86_64.zip.sha512

# Set the process-scoped password privately before starting Filebeat.
# Redirect runtime output to a private file; it can contain host details.
C:\private-lab\filebeat-9.6.0-windows-x86_64\filebeat.exe -c C:\private-lab\filebeat-run\filebeat.yml --path.data C:\private-lab\filebeat-run\state --path.logs C:\private-lab\filebeat-run\logs

python filebeat_ingestion.py verify --directory C:\private-lab\filebeat-run --credentials-file C:\private-lab\credentials.json
python -m unittest discover -s tests -v
```

The configuration disables automatic template/ILM/dashboard setup and HTTP monitoring. A field allowlist excludes local paths, file fingerprints, agent IDs and local host enrichment, while preserving captured `host.name`. The parser consumes temporary `shipper_id` into document metadata; it is not a source field. Index routing places only `error.type: json` events in quarantine. Its public error text comes from the known synthetic line, not an arbitrary host log.

`verify` refreshes and reads these two indices and writes restricted evidence; it does not ingest, restart Filebeat, deploy a rule or change alert/case status. Existing scheduled detection and Cases evidence are separate and unchanged. Offline tests read saved safe evidence and the pinned archive without requiring Filebeat or Elasticsearch in CI.

The first recorded pass failed because explicitly retaining `@timestamp` in `include_fields` duplicated it on serialization. The corrected config lets the processor keep its mandatory timestamp automatically. The observed replay used a separate registry only after the first process stopped and both index counts were confirmed zero. This is documented troubleshooting, not a claim of restart or exactly-once delivery testing.
