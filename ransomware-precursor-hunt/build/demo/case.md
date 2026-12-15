# Ransomware precursor hunt

Synthetic process, service, backup, and file events. This is an investigation lead, not proof of ransomware or data loss.

- Events reviewed: 12
- Review leads: 1
- Approved maintenance controls: 1

## WS-104 — urgent review

Window: 2026-12-15T05:00:00Z to 2026-12-15T05:07:00Z

Evidence IDs: RW-001, RW-002, RW-003, RW-004
Sequence: suspicious_process → backup_service_stopped → snapshot_deleted → mass_rename
Assessment: four precursor categories in 20 minutes; ransomware intent and impact unverified
Next check: Preserve host and backup evidence; validate process parentage, change context, file impact, and recovery status before containment

## Approved control

- APP-02: CHG-BACKUP-42 covers RW-005, RW-006, RW-007, RW-008; separate approved backup-test window covers all four indicators.

## Limits

The fixture does not model actual command execution, file contents, EDR telemetry, or backup state. Successful log events and change records require independent validation in a real incident. A partial sequence can still warrant human review even when this four-category rule does not alert.
