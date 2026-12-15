# Phishing campaign cluster analysis

An offline analyst exercise groups eight **synthetic** email metadata records by at least two independent shared indicator categories: Reply-To domain, URL host, and attachment SHA-256. It finds two review groups of three and two messages, while three controls remain unclustered. The report shows the exact links and timeline. Grouping is a triage hypothesis, not proof of common ownership or malicious activity.

## Reproduce

Python 3.10+ and the standard library:

```powershell
python -m unittest discover -s tests -v
python cluster.py
```

Review [the generated case](build/demo/case.md), [cluster JSON](build/demo/clusters.json), and [source fixture](samples/synthetic_messages.jsonl). The hashes are synthetic labels; they are not malware indicators. The script does not visit URLs or open attachments.

## Analyst decisions

The rule requires two different categories so one shared host does not join an unrelated message to a group. A three-message invoice lure shares a Reply-To domain and URL host, with two messages also sharing an attachment label. A two-message benefits lure shares those categories and a second attachment label. The benign controls intentionally include one shared host and one shared Reply-To domain to test the threshold.

For real authorized mail, an analyst would preserve original messages, validate authentication results in trusted gateway logs, compare full URLs and redirects in an approved isolated tool, confirm recipient interaction, and inspect attachment hashes and content safely. Different groups can still share a threat actor, and unrelated mail can share infrastructure. The prototype has no live threat-intelligence or email-platform integration.

**Interview summary:** “I clustered synthetic phishing metadata using two independent shared indicator types, showed the evidence for each group, and kept single-indicator controls separate. I documented what would need checking before treating either group as a real campaign.”
