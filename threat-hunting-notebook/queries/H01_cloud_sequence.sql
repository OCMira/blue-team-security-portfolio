SELECT a.id AS key_event, p.id AS policy_event, l.id AS logging_event, a.user AS identity
FROM case_cloud AS a
JOIN case_cloud AS p ON p.user = a.user
JOIN case_cloud AS l ON l.user = a.user
WHERE a.kind = 'CreateAccessKey'
  AND p.kind = 'AttachUserPolicy'
  AND l.kind = 'StopLogging'
  AND a.approved = 0 AND p.approved = 0 AND l.approved = 0
  AND unixepoch(p.time) BETWEEN unixepoch(a.time) AND unixepoch(a.time) + 1800
  AND unixepoch(l.time) BETWEEN unixepoch(p.time) AND unixepoch(a.time) + 1800
ORDER BY a.time;
