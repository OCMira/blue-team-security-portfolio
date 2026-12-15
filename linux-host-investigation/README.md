# Linux host compromise review

An offline analyst exercise parses a synthetic Linux `auth.log` and correlates it with cron and outbound-connection records. Sixteen events produce one evidence-linked review lead: SSH failures against three usernames, an accepted key, sudo activity, a cron write, and an established outbound connection on the same host and account. A separate authorized exercise is a control; a partial sequence does not satisfy the full rule.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python linux_case.py
```

Review the [case report](build/demo/case.md), [findings JSON](build/demo/findings.json), [raw auth fixture](fixtures/auth.log), [structured host events](fixtures/host_events.jsonl), and [change record](fixtures/changes.json). Tests show that an expired exercise approval becomes a review lead and a denied cron write breaks the sequence.

The syslog fixture has no year or timezone, so the parser assigns 2026 UTC explicitly. An accepted SSH key does not identify its human owner; the logs also do not prove cron execution or data transfer. Real triage needs key inventory, command effects, file contents, destination context, and host-owner confirmation. No Linux host is accessed or modified.

**Interview summary:** “I parsed raw synthetic Linux auth logs, joined them with cron and connection events, preserved the source lines in a timeline, and tested an approved exercise and a failed cron write as controls.”
