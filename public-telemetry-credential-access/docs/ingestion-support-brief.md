# Support case brief: diagnosing 42 rejected Filebeat records

An authenticated local Filebeat pipeline passed its configuration check but indexed zero documents. The recorded run found 42 HTTP 400 rejections for duplicate `@timestamp` fields. A scoped configuration correction and deliberate replay produced all 41 valid source/control records plus one isolated malformed-JSON control, preserving the expected query result. [Before](../build/filebeat_ingestion/initial_failure.json) and [after](../build/filebeat_ingestion/evidence.json).

**Context:** personal training lab, not a customer ticket or employment incident. The source execution was assistant-performed; Rafael's independent replay is pending. No customer impact, business priority, SLA or resolution time is asserted.

| Support step | Recorded evidence and decision |
| --- | --- |
| Establish the symptom | Both dedicated lab indices contained zero documents. A successful configuration check had not established delivery. |
| Narrow the fault | All 42 rejected events reported HTTP 400 with duplicate `@timestamp`. This focused troubleshooting on event serialization before detection logic. |
| Make a scoped correction | Remove the explicit timestamp from `include_fields`; Filebeat retains it automatically. Preserve the input and private failed-pass logs/state. |
| Recover the known input | Stop the owned first process and deliberately replay the controlled file using a separate registry directory. This was not automatic recovery of dropped events. |
| Verify the result | Read back exactly 36 captured Security projections and five labelled negative controls. Compare every projected field and interval; confirm one known malformed line in quarantine and only EQL pair L036 → L017. |

The [full investigation](../build/filebeat_ingestion/case.md) explains the evidence and correction. The [validator](../filebeat_ingestion.py) rejects missing/changed source records, extra fields, an altered quarantine control or a wrong/incomplete query result. Credentials, local paths and raw runtime logs remain private.

**Resolution boundary:** the corrected delivery checks passed and the owned collector stopped. That initial pass did not establish graceful shutdown, rotation, crash recovery or exactly-once delivery. A [separate later experiment](../build/filebeat_recovery/case.md) records two graceful stops and one bounded same-state restart/append sequence; it does not retrospectively change the first pass's evidence.

**Skills this case makes reviewable:** checking symptoms against counters, inspecting rejection reasons, limiting a change, handling a deliberate replay, verifying source completeness and documenting remaining uncertainty. It does not establish professional service-desk experience or Rafael's personal tool operation.

Use these questions to prepare an independent replay. Describe only the steps you actually perform as your own work:

1. Why could the configuration check pass while both indices stayed empty?
2. Why did a configuration fix still require an explicit replay of the dropped input?
3. Which checks establish source completeness, and which delivery/shutdown claims remain unsupported?
