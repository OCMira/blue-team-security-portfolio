SELECT p.id AS process_event, n.id AS network_event, t.id AS task_event, p.host
FROM endpoint AS p
JOIN endpoint AS n ON n.scenario = p.scenario AND n.process_guid = p.process_guid
JOIN endpoint AS t ON t.scenario = p.scenario AND t.process_guid = p.process_guid
WHERE p.type = 'process' AND n.type = 'network' AND t.type = 'scheduled_task'
  AND lower(p.process_name) = 'powershell.exe'
  AND lower(p.command_line) LIKE '%-encodedcommand %'
  AND p.approved = 0 AND n.approved = 0 AND t.approved = 0
  AND unixepoch(n.time) BETWEEN unixepoch(p.time) AND unixepoch(p.time) + 1800
  AND unixepoch(t.time) BETWEEN unixepoch(p.time) AND unixepoch(p.time) + 1800
ORDER BY p.time;
