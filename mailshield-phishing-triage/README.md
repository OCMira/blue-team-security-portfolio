# MailShield: offline phishing triage

MailShield reads `.eml` files and creates evidence-linked case notes. It checks Reply-To domain mismatch, authentication failures reported in headers, URL host indicators, executable and double-extension attachments, and urgency language. It hashes the original message and decoded attachments. It never opens attachments or requests URLs.

Run from this folder with Python 3.10+:

```powershell
python -m unittest discover -s tests -v
python mailshield.py samples --output build/demo
```

Review `build/demo/triage.json` and `case-01.md`. The two synthetic messages are a high-priority invoice lure and a low-priority training notice. They are safe text fixtures, not real emails or malware.

## Triage workflow

1. Preserve the original `.eml`; record its SHA-256 hash.
2. Review the scored indicators and their evidence in the case note.
3. Verify authentication results in trusted gateway logs. The email's own headers can be forged.
4. Check hosts and hashes in approved, isolated reputation tools and confirm user exposure.
5. Document the final decision. The score is a queue priority, not a maliciousness verdict.

## Limitations

This is a small, explainable heuristic prototype. It examines plain-text email bodies, does not resolve URLs or inspect HTML renderings, and does not distinguish every legitimate forwarding or delegated sending scenario. The samples are synthetic and do not establish production detection accuracy. Redact personal data before adding real authorized messages to a portfolio.
