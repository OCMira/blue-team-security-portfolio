# Phishing campaign cluster analysis

Synthetic message metadata only. Shared indicators suggest review groups; they do not establish a common actor or malicious intent.

- Messages reviewed: 8
- Multi-message review groups: 2
- Unclustered controls: 3

## CL-01: A-01, A-02, A-03

Window: 2026-12-15T02:00:00+00:00 to 2026-12-15T02:10:00+00:00

| Time (UTC) | Message | Subject | From | Reply-To | Authentication header | URL hosts | Attachments |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12-15T02:00:00+00:00 | A-01 | Invoice approval required | Accounts <accounts@vendor-billing.example> | review@payable-review.example | spf=fail; dkim=none | secure-payable.example | invoice-dec.pdf |
| 2026-12-15T02:04:00+00:00 | A-02 | Overdue invoice approval | Accounts <accounts@another-vendor.example> | case@payable-review.example | spf=fail; dkim=fail | secure-payable.example | invoice-copy.pdf |
| 2026-12-15T02:10:00+00:00 | A-03 | Final invoice reminder | Billing <billing@third-vendor.example> | desk@payable-review.example | spf=softfail; dkim=none | secure-payable.example | statement.pdf |

### Shared evidence

- A-01 ↔ A-02: reply_to_domain: payable-review.example; url_host: secure-payable.example; attachment_sha256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
- A-01 ↔ A-03: reply_to_domain: payable-review.example; url_host: secure-payable.example
- A-02 ↔ A-03: reply_to_domain: payable-review.example; url_host: secure-payable.example

**Next checks:** compare trusted gateway authentication results, original headers, URL destinations in an approved sandbox, attachment hashes, recipient exposure, and user reports. Preserve original emails before containment.

## CL-02: B-01, B-02

Window: 2026-12-15T03:00:00+00:00 to 2026-12-15T03:07:00+00:00

| Time (UTC) | Message | Subject | From | Reply-To | Authentication header | URL hosts | Attachments |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12-15T03:00:00+00:00 | B-01 | Payroll portal update | HR <hr@benefits-update.example> | desk@staff-benefits.example | spf=fail; dkim=none | signin-benefits.example | guide.pdf |
| 2026-12-15T03:07:00+00:00 | B-02 | Payroll information reminder | HR <hr@staff-info.example> | support@staff-benefits.example | spf=fail; dkim=none | signin-benefits.example | portal-guide.pdf |

### Shared evidence

- B-01 ↔ B-02: reply_to_domain: staff-benefits.example; url_host: signin-benefits.example; attachment_sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

**Next checks:** compare trusted gateway authentication results, original headers, URL destinations in an approved sandbox, attachment hashes, recipient exposure, and user reports. Preserve original emails before containment.

## Unclustered messages

N-01, N-02, N-03

## Limits

The two-category rule avoids linking messages on one common host alone. It can still merge unrelated messages that share two indicators or miss a campaign that rotates infrastructure. Header values can be forged. These fixture hashes are synthetic labels, not malware indicators. No URLs are visited and no attachments are opened.
