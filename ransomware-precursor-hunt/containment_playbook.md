# Ransomware precursor review playbook

This is a decision aid for an authorized incident team. The synthetic hunt does not execute these steps.

1. **Triage the lead.** Confirm host ownership, event times, process ancestry, service state, backup job status, and actual file changes. Check whether a signed change record covers the full sequence. Preserve the source event IDs and a copy of relevant logs.
2. **Assess impact and urgency.** Determine whether file modifications are ongoing, which shares and users are involved, whether backup copies remain available, and whether other hosts show the pattern. A four-stage hit is a reason for urgent review, not a ransomware verdict.
3. **Escalate with evidence.** Send the incident lead the host, event IDs, timeline, affected assets, confidence limits, and immediate business impact. Record who owns the decision.
4. **Request containment approval.** Under the organization's incident process, the authorized decision maker decides whether to isolate a host, disable a session or account, or restrict network access. Record the scope, expected disruption, approval, and time before action.
5. **Preserve and contain.** If approved, use the organization's EDR/network tools and evidence-preservation procedure. Record exact actions and results. Avoid changing backup state until the recovery owner assesses it.
6. **Recover and verify.** Confirm the cause, remove persistence under the incident lead's plan, restore from verified backups if needed, monitor for recurrence, and document remaining risk. Reconnect systems only with explicit approval.

The playbook requires adaptation to the employer's tooling, authority, and legal obligations. It is not evidence that these actions were performed.
