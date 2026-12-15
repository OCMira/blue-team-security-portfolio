# Mail triage: 01_invoice_lure.eml

Priority: **high** (heuristic score 14)
Disposition: analyst review required

## Evidence

- Message SHA-256: `9c13fa18af7c23707e51cb03ca9d904abc3b8c9b8679f89b544646aa435e965e`
- Subject: Urgent: verify now to avoid account suspended
- From: Accounts Team <billing@accounts-example.test>
- Reply-To: Accounts Team <payroll@secure-payments.test>
- REPLY_TO_MISMATCH: From domain accounts-example.test; Reply-To domain secure-payments.test
- DMARC_FAIL_HEADER: Authentication-Results contains dmarc=fail; verify gateway provenance
- SPF_FAIL_HEADER: Authentication-Results contains spf=fail; verify gateway provenance
- DKIM_FAIL_HEADER: Authentication-Results contains dkim=fail; verify gateway provenance
- PUNYCODE_URL: URL uses IDN punycode host xn--acconts-3ya.example.test
- EXECUTABLE_ATTACHMENT: Attachment invoice.pdf.exe has executable/script extension .exe
- DOUBLE_EXTENSION: Attachment invoice.pdf.exe uses a double extension
- URGENCY_LANGUAGE: Subject or body contains urgency language

## URLs and attachments

- URL host: xn--acconts-3ya.example.test (link deliberately not made clickable)
- Attachment: invoice.pdf.exe; 19 bytes; SHA-256 `d0201a2b7b10cedaabfcf41a591541947f62746d12aa890b17419bf9f2b4dd54`

## Analyst next steps

1. Verify sender and authentication results in trusted mail gateway logs.
2. Check URL and attachment reputation in approved isolated tools; do not open them from the message.
3. Confirm user exposure and similar messages, then document the final disposition.

Headers and heuristics alone do not prove malicious intent. This tool performs no network requests.
