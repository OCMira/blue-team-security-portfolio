SELECT s.id AS signin_event, a.id AS consent_event, s.identity, a.target AS application
FROM identity AS s
JOIN identity AS a ON a.actor = s.identity
WHERE s.source = 'sign_in' AND s.result = 'success' AND s.risk = 'high'
  AND a.source = 'audit' AND a.result = 'success'
  AND a.activity = 'Consent to application' AND a.approved = 0
  AND unixepoch(a.time) BETWEEN unixepoch(s.time) AND unixepoch(s.time) + 3600
ORDER BY s.time;
