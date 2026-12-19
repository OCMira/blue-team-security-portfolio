# Selected ASD Essentials evidence exercise

**Organisation:** Fictional Southbank Services  
**Evidence snapshot:** 2026-12-19  
**Scope:** IDP-01, ERP-01, CRM-01, SIEM-01

This is a personal exercise using invented records. It checks four selected action areas and local exercise thresholds. It is not a complete ASD Essentials assessment, an Essential Eight maturity rating, a certification, or a statement about a real organisation. Record counts are observations, not official effectiveness ratings.

| Selected action | Observed evidence | Gap requiring review |
| --- | --- | --- |
| IT.IDE-01.1, automated asset discovery | 3/4 scoped assets seen within 7 days | CRM-01 (15 days old, AD-03) |
| IT.PRO-13.4, phishing resistant MFA | 7/8 sampled accounts use a listed phishing resistant method | support2 (SMS, MF-08) |
| IT.PRO-10.3, tested backup restore | 1/2 sampled restores met both local RTO and RPO | CRM-01 (6.5h vs 4h RTO; 75m vs 60m RPO; BR-02) |
| IT.DET-03.1, timely alert triage | 5/6 sampled alerts met local severity targets | A-003 (55m; TR-03) |

## Evidence request and remediation register

| Priority | Owner to involve | Request / action | Closure evidence |
| --- | --- | --- | --- |
| High | Identity lead | Verify the sampled SMS-only account and migrate it to approved phishing resistant MFA; examine unsampled accounts. | New method export and sign-in test for the affected account. |
| High | Backup owner | Investigate CRM restore duration and data loss against the agreed RTO/RPO; run another restore. | Dated restore log showing both targets met and owner sign-off. |
| Medium | Asset management | Reconcile any stale or absent asset discovery records with the inventory and collection source. | Current discovery export plus confirmed asset inventory entries. |
| Medium | SOC lead | Review A-003 queue/assignment timestamps and high-severity triage staffing. | Dated alert ticket and follow-up sample against the 30-minute exercise target. |

## Assessment limits

The JSON records are the complete exercise evidence and each has an `evidence_id`. There are no source screenshots, administrator attestations, configuration exports, interviews, or production logs. The MFA records are a sample, not the full population. Asset discovery uses a local exercise threshold; alert triage targets are illustrative organisation choices, not ASD-prescribed numbers. An assessor would need an agreed scope, applicability decision, evidence authenticity and currency checks, sampling plan, interviews, and further action coverage before assigning ASD assessment ratings. The sample has no basis for a whole-of-organisation verdict.
