# CaseWeaver analyst report

Synthetic training data only. These are leads for analyst validation, not confirmed incidents.

Source SHA-256: `7149a819b834b8af6cdb73e929c529b6c079186ad39afdf9d54894cff377c8ac`

Events reviewed: 13; cases requiring review: 2.

## CW-001 — alex@northstar.test

**Priority:** high | **Confidence:** medium | **Status:** analyst_review_required

**Window:** 2026-12-01T09:00:00Z to 2026-12-01T09:30:00Z

**Observed stages:** email, endpoint, cloud

### Evidence

- `M-001` — 2026-12-01T09:00:00Z — email / message_delivered
- `E-001` — 2026-12-01T09:05:00Z — endpoint / process_create
- `E-002` — 2026-12-01T09:08:00Z — endpoint / network_connection
- `C-001` — 2026-12-01T09:20:00Z — cloud / CreateAccessKey
- `C-002` — 2026-12-01T09:25:00Z — cloud / AttachUserPolicy
- `C-003` — 2026-12-01T09:30:00Z — cloud / StopLogging

### Findings

- Suspicious delivered email (`M-001`).
- Encoded PowerShell execution (`E-001`).
- Email URL host observed in endpoint network telemetry (`E-002`, `M-001`).
- Unapproved sensitive cloud actions for the same user (`C-001`, `C-002`, `C-003`).

### Assessment and next actions

Events share a user and time window; the data does not prove the email caused endpoint or cloud activity.

- Preserve source records and verify timestamps and account ownership.
- Confirm with the user and change owner whether the actions were authorized.
- Review sessions, endpoint process ancestry, and cloud key use before containment decisions.

## CW-002 — sam@northstar.test

**Priority:** medium | **Confidence:** low | **Status:** analyst_review_required

**Window:** 2026-12-01T10:00:00Z to 2026-12-01T10:06:00Z

**Observed stages:** email, endpoint

### Evidence

- `M-101` — 2026-12-01T10:00:00Z — email / message_delivered
- `E-101` — 2026-12-01T10:06:00Z — endpoint / network_connection

### Findings

- Suspicious delivered email (`M-101`).
- Email URL host observed in endpoint network telemetry (`E-101`, `M-101`).

### Assessment and next actions

Events share a user and time window; the data does not prove the email caused endpoint or cloud activity.

- Preserve source records and verify timestamps and account ownership.
- Confirm with the user and change owner whether the actions were authorized.
- Review sessions, endpoint process ancestry, and cloud key use before containment decisions.

## Limitations

- User/time/domain matches are correlations, not proof of causation or account compromise.
- The demo uses small synthetic fixtures and does not measure production detection accuracy.
- Source completeness, clock skew, and alternate telemetry must be checked in a real investigation.
- No response action is executed by this tool.
