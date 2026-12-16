# Review priority and escalation rubric

This rubric is a **practice triage aid**, not an organization severity policy. An incident lead would set formal severity using the employer's impact, confidence, and response rules.

| Review priority | Practice meaning | Handover expectation |
| --- | --- | --- |
| Urgent review | A source-backed lead could involve sensitive credentials or data and needs prompt validation | Give the incoming analyst an owner, evidence locators, an explicit escalation trigger, and a clear account of actions already taken |
| Standard review | A source-backed lead is plausible, but authorization, outcome, or impact remains unresolved | Assign a next validation step and timebox according to local policy; keep uncertain claims conditional |
| Information only | Evidence currently supports an approved or benign explanation, or a detection-quality note | Preserve the rationale and reopen only if new evidence contradicts it |

Escalate to the incident lead if validation confirms sensitive material, unauthorized access, credential misuse, or ongoing activity. Seek the asset or cloud owner's context before treating a lab pattern as malicious. Any containment or disruptive action requires the applicable organizational approval; this repository performs none.

## Quality checklist

- Can the next analyst find each source row or packet frame?
- Are observed facts separated from interpretation and unverified outcomes?
- Are conflicting timestamps, annotations, and benign alternatives visible?
- Is a named owner responsible for each next action?
- Is the escalation condition specific and review priority distinct from formal severity?
- Does the note say what was actually done, including when nothing was done?
