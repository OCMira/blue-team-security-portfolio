# Phishing report playbook — training template

**Trigger:** A user report, mail gateway alert, or delivered message with suspicious content. **Owner:** SOC analyst for triage; incident lead for classification and containment authority. Apply the organisation's actual policy and legal/privacy process in a real case.

## 1. Intake and preservation

1. Record report time, reporter, message ID, recipients, delivery state, and whether anyone clicked or entered credentials. Use UTC with an offset.
2. Preserve the original message, headers, attachment metadata, URLs, mail-gateway verdict, and source hashes. Avoid forwarding potentially harmful content to ordinary mailboxes.
3. Open a case ID and record who handled each export in the [custody template](chain_of_custody_template.csv).

## 2. Triage

1. Inspect sender authentication, reply-to mismatch, URL host, attachment type, and content clues. Each is an indicator, not proof.
2. Search for other recipients and matching domains/hashes. Check whether the URL was accessed and which device/process did so.
3. Distinguish delivered-only, clicked, credential-submitted, and endpoint-executed states. Escalate if credentials or execution may be involved.

## 3. Decision gate

Present the evidence, uncertainty, affected users, and business impact to the incident lead. Obtain approval under the organisation's plan before broad mail purge, URL blocking, account reset, endpoint isolation, or external notification. If active harm requires emergency action, use the designated emergency authority and document it.

## 4. Containment, recovery, and closure

Preserve evidence first when feasible, then carry out approved mail and account actions. Validate that any malicious delivery path is blocked, affected accounts and devices are reviewed, and monitoring shows no related activity. Record owner, timestamps, approvals, and outcome. Do not close merely because a message was deleted.

**Exercise example:** In this repository, M-001 alone is a phishing lead; E-001 and E-002 justify escalation. The cloud events C-001–C-003 require a broader incident response review. All records are synthetic.
