SELECT source_ip, COUNT(DISTINCT dns_name) AS distinct_long_names
FROM packet
WHERE dns_name != '' AND length(dns_name) >= 50
GROUP BY source_ip
HAVING COUNT(DISTINCT dns_name) >= 5;
