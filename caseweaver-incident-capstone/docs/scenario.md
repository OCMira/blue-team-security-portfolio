# Scenario and event schema

## Scope

The fictional Northstar organisation has email, endpoint, and cloud audit streams. Analysts receive 13 synthetic records covering three users on 1 December 2026. No company, person, credential, or network address in this fixture is real. `.test` domains and documentation IP ranges are used throughout.

The scenario is deliberately **not** a proven attack story. Alex's events form a plausible chain that needs verification. Sam's evidence is partial. Kim's activity supplies a benign control.

## Required event fields

| Field | Meaning | Example |
| --- | --- | --- |
| `id` | Unique immutable source reference | `E-001` |
| `timestamp` | ISO 8601 time with UTC offset | `2026-12-01T09:05:00Z` |
| `source` | `email`, `endpoint`, or `cloud` | `endpoint` |
| `kind` | Source event type | `process_create` |
| `user` | Lowercased identity used only for lab correlation | `alex@northstar.test` |
| `details` | Source-specific metadata object | `{"encoded_command": true}` |

The tool rejects duplicate IDs, malformed JSON, missing required fields, naive timestamps, unknown sources, and non-object details. It normalizes timestamps to UTC and users to lower case. Its output includes the exact evidence IDs used for each finding.

## Correlation boundaries

- The analysis window starts at the first suspicious email or encoded PowerShell event for a user and lasts four hours.
- A mail URL host and endpoint network destination must match exactly for the same user, with the connection occurring within two hours after mail delivery.
- A cloud event is linked by user and time only. It is an investigative lead, not proof that endpoint activity caused cloud misuse.
- Approved cloud changes are excluded from the suspicious cloud stage. Approval flags in real systems would need independent validation.

## Success criteria

1. The demo produces exactly two review cases and no case for Kim.
2. Every case finding resolves to one or more source event IDs.
3. Re-running the demo on the same bytes produces identical outputs.
4. A cloud action outside the four-hour window cannot join the case.
5. No automated remediation is performed.
