# Web attack log investigation

Synthetic request and change records only. Findings are review leads, not evidence of compromise or script execution.

- Requests reviewed: 20
- Review leads: 3

## MULTI_ACCOUNT_LOGIN_FAILURES — high review

- Source IP: `198.51.100.44`
- Reason: 4 distinct usernames failed login within 10 minutes; later 200 response needs session validation
- Next check: Check trusted identity outcomes, rate controls, session issuance, and account-owner reports

| Time (UTC) | Event | Method | Path | Status |
| --- | --- | --- | --- | ---: |
| 2026-12-15T04:00:00Z | WEB-001 | POST | /login | 401 |
| 2026-12-15T04:01:00Z | WEB-002 | POST | /login | 401 |
| 2026-12-15T04:02:00Z | WEB-003 | POST | /login | 403 |
| 2026-12-15T04:03:00Z | WEB-004 | POST | /login | 401 |
| 2026-12-15T04:04:00Z | WEB-005 | POST | /login | 200 |

## SENSITIVE_PATH_PROBING — medium review

- Source IP: `203.0.113.88`
- Reason: 4 distinct sensitive paths returned 404 within 10 minutes
- Next check: Verify change window, WAF context, later successful access, and source ownership

| Time (UTC) | Event | Method | Path | Status |
| --- | --- | --- | --- | ---: |
| 2026-12-15T04:10:00Z | WEB-006 | GET | /admin | 404 |
| 2026-12-15T04:11:00Z | WEB-007 | GET | /config | 404 |
| 2026-12-15T04:12:00Z | WEB-008 | GET | /backup | 404 |
| 2026-12-15T04:13:00Z | WEB-009 | GET | /.git | 404 |

## EXECUTABLE_UPLOAD_THEN_REQUEST — high review

- Source IP: `198.51.100.55`
- Reason: Successful upload recorded path /uploads/diag.php followed by a request for that path
- Next check: Confirm app upload handling, file content and execution safely; preserve server and EDR evidence

| Time (UTC) | Event | Method | Path | Status |
| --- | --- | --- | --- | ---: |
| 2026-12-15T04:20:00Z | WEB-010 | POST | /upload | 201 |
| 2026-12-15T04:21:00Z | WEB-011 | GET | /uploads/diag.php | 200 |

## Controls and limits

Approved-scan request IDs: WEB-012, WEB-013, WEB-014, WEB-015.
A separate change record, not a request header, supplies scan approval. Account-level block rules and other network controls are not modeled. HTTP 200 does not prove authentication or code execution; the analyst must verify session and server evidence. Request logs may be incomplete, spoofed through proxies, or missing application context.
