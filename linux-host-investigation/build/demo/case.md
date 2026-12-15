# Linux host compromise review

Synthetic syslog and structured host events. The linked sequence is a review lead, not proof of compromise.

- Events reviewed: 16
- Leads: 1
- Approved controls: 1

## lab-app / deploy

Source IP: `198.51.100.77`
Reason: multi-user SSH failures followed by accepted key, sudo, cron write, and outbound connection
Next check: Verify key ownership, command effect, cron content, destination context, and change authorization before containment

| Time (UTC) | Event | Kind | Account |
| --- | --- | --- | --- |
| 2026-12-15T07:00:00+00:00 | AUTH-001 | ssh_failed | admin |
| 2026-12-15T07:01:00+00:00 | AUTH-002 | ssh_failed | backup |
| 2026-12-15T07:02:00+00:00 | AUTH-003 | ssh_failed | deploy |
| 2026-12-15T07:04:00+00:00 | AUTH-004 | ssh_accepted | deploy |
| 2026-12-15T07:05:00+00:00 | AUTH-005 | sudo | deploy |
| 2026-12-15T07:06:00Z | HOST-001 | cron_write | deploy |
| 2026-12-15T07:08:00Z | HOST-002 | outbound_connection | deploy |

## Approved exercise control

- lab-backup / 203.0.113.10: CHG-EXERCISE-09 covers AUTH-006, AUTH-007, AUTH-008, AUTH-009, AUTH-010, HOST-003, HOST-004.

## Limits

Syslog timestamps do not carry a year or timezone; the parser assigns 2026 UTC for this fixture. An accepted SSH key does not identify a human, and the logs do not prove that a cron job executed or an outbound connection transferred data. A partial sequence can still need investigation. No host is accessed or changed.
