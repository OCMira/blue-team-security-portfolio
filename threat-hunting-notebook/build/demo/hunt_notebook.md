# Threat-hunting notebook — synthetic portfolio data

Four hypotheses were executed as SQLite queries against normalized copies of existing portfolio fixtures. Query files and source hashes make each result reproducible. These are lab leads, not findings from a live hunt.

## H01_cloud_sequence

**Hypothesis:** Did key creation, administrator policy attachment, and logging stop occur for one user within 30 minutes?
**Query:** [`queries/H01_cloud_sequence.sql`](../queries/H01_cloud_sequence.sql).
**Rows:** 1. **Evidence:** C-001, C-002, C-003.
**Interpretation:** Correlated review lead; the joined records do not prove causality or malicious intent.
**Next pivot:** Check actual key use, actor session, policy target, alternate CloudTrail delivery, and change approval.

| key_event | policy_event | logging_event | identity |
| --- | --- | --- | --- |
| C-001 | C-002 | C-003 | alex@northstar.test |

## H02_endpoint_persistence

**Hypothesis:** Did one encoded PowerShell process create a task and make an outbound connection within 30 minutes?
**Query:** [`queries/H02_endpoint_persistence.sql`](../queries/H02_endpoint_persistence.sql).
**Rows:** 1. **Evidence:** B02, B03, B04.
**Interpretation:** Correlated review lead; the joined records do not prove causality or malicious intent.
**Next pivot:** Inspect command content, binary hash, process ancestry, task action, and destination context.

| process_event | network_event | task_event | host |
| --- | --- | --- | --- |
| B02 | B03 | B04 | WKST-22 |

## H03_risky_consent

**Hypothesis:** Did an account grant app consent within an hour of a high-risk successful sign-in?
**Query:** [`queries/H03_risky_consent.sql`](../queries/H03_risky_consent.sql).
**Rows:** 1. **Evidence:** A03, S06.
**Interpretation:** Correlated review lead; the joined records do not prove causality or malicious intent.
**Next pivot:** Inspect app publisher, service principal, scopes, user confirmation, and token usage.

| signin_event | consent_event | identity | application |
| --- | --- | --- | --- |
| S06 | A03 | alice@northstar.test | SyncBridge |

## H04_dns_tunnel_negative

**Hypothesis:** Does the 30-packet lab capture show at least five distinct DNS names of 50 or more characters from one client?
**Query:** [`queries/H04_dns_tunnel_negative.sql`](../queries/H04_dns_tunnel_negative.sql).
**Rows:** 0. **Evidence:** none.
**Interpretation:** No matching rows in this small capture; absence is limited to the inspected packets.
**Next pivot:** Review longer captures, DNS-over-HTTPS, query entropy, and endpoint DNS telemetry before excluding tunneling.

## Limits

The cloud and endpoint joins use synthetic identity/process keys and short windows. Approved-change flags are fixture assumptions. The DNS negative hunt uses a simple long-name count, which misses many tunneling patterns and cannot examine encrypted DNS. Source data is sparse, so none of these result counts estimates real detection quality. A live hunt would need authorized telemetry, timestamps/coverage checks, and analyst validation.
