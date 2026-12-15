# Correlating packet and host evidence

The [public PCAP review](case.md) establishes an HTTP flow but cannot identify its originating process or prove an NTDS copy. OTRF provides a [companion host capture](https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip) under the same [MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). This analysis joins the two sources using the four endpoint fields, process ID, process GUID, and checked time anchors. The host file is downloaded only for reproduction; the repository publishes selected fields, never raw PowerShell content.

- Host ZIP SHA-256: `89bf86818a94eb093c8cc22482ea768b2595a807e86f8d557a44ce4c71bbe8c1`
- Inner JSON SHA-256: `3133461c34c154c854fde13b440c83b0b457955d13c58c828a137bc2499f733f`
- Host records scanned: 13,969
- Packet requests on the same TCP stream: 24; stream 0

| Evidence | Source reference | What it supports |
| --- | --- | --- |
| PCAP frame 8 | `requests.csv` | `192.168.1.4:59559 → 192.168.56.40:8888` HTTP GET. |
| Security 5156 | Host JSON line 123 | Windows Filtering Platform ties that tuple to PowerShell PID 6448. |
| Sysmon 1 | Host JSON line 1478 | PID 6448 / process GUID `{fe86be69-80bd-64b8-d804-000000001000}` launched from `launcher.exe`. |
| Sysmon 3 | Host JSON line 2881 | Same process GUID and four endpoint fields; outbound TCP connection. |
| Sysmon 11 | Host JSON line 9153 | Same process GUID created `C:\Windows\Temp\ntds-copy.dit`. |
| PowerShell 800 | Host JSON line 12210 | Logged an `Invoke-NinjaCopy` command naming source `ntds.dit` and the copy target. |

## Time and attribution quality

The first HTTP frame and the matching Security 5156 event differ by 19 hours plus 0.001757 seconds when their exported timestamps are compared. Sysmon 1 and 11 `UtcTime` fields are also about 19 hours ahead of their `@timestamp` values (68399.971, 68399.973 seconds). This source has conflicting timestamp representations, so the case joins primarily on the tuple and process GUID, and treats the 19-hour adjustment as a dataset-specific alignment. The Sysmon 3 `UtcTime` is inconsistent even with that adjustment; it is not used for chronology.

The packet comments for frames 28, 832 name PIDs other than 6448, despite those requests sharing the same TCP stream and endpoint tuple. The WFP and Sysmon connection records support PID 6448 as the flow owner. Packet comments are annotations, not sufficient process-attribution evidence.

## Assessment and limits

The host command and file-create event strengthen the lead: this lab captured a command naming `ntds.dit` and the creation of its named target by the network-connected PowerShell process. No file hash or content verification was available, and neither source proves the copied bytes or an outbound transfer of that file. The large HTTP response in the PCAP should not be labelled exfiltration on size alone.

For an authorized investigation, preserve the file and hash it, inspect the PowerShell script block in a safe evidence environment, correlate server-side logs, and confirm time settings across sources before drawing a transfer conclusion.
