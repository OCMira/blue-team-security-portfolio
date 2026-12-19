# Captured encoded PowerShell rule review

The [OTRF public attack-simulation host capture](https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip) is pinned by ZIP and inner JSON SHA-256 hashes in `captured_rule_review.py`. This is the same host source as the [packet-to-host case](../../network-traffic-investigation/public_capture/build/host_network_case.md), distributed under the [OTRF MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The script evaluated all 16 captured Sysmon Event 1 process starts against the existing [encoded PowerShell rule](../rules/01_encoded_powershell.yml) and an **unpromoted candidate change**. Only derived process fields and the switch shape are exported; the encoded command and script content are not republished.

| Check | Existing rule | Candidate with `-enc ` alternative |
| --- | ---: | ---: |
| Captured Sysmon 1 hits | 0 | 1 |
| Synthetic challenge C02 (`-enc`) | Missed | Matched |

| Captured source line | PID | Observed switch shape | Existing rule | Candidate |
| ---: | ---: | --- | --- | --- |
| 1478 | 6448 | `-enc` | Missed | Matched |

The candidate recovers the captured baseline miss at source line(s) 1478. This is a coverage finding on a small lab capture, not a measured real-world miss rate.

Host JSON line 1478 is PowerShell PID 6448 with the abbreviated `-enc` switch. The companion [network investigation](../../network-traffic-investigation/public_capture/build/host_network_case.md) links this process to the HTTP flow and a named file-create event.

## Cross-channel check

The same archive contains 17 Security 4688 process starts. The candidate-hit Sysmon process has the following 4688 corroboration after matching host, hex/decimal PID, image, exact command line, user, and a five-second source-local `TimeCreated` window. This verifies the process observation in a second Windows event channel within one lab capture; it does not provide an independent incident or a false-positive rate.

| Sysmon line | Security 4688 line | PID | Source-local separation |
| ---: | ---: | ---: | ---: |
| 1478 | 76 | 6448 | 29 ms |

The candidate adds `-enc ` to the rule's command-line alternatives while keeping the PowerShell image and approved-user checks. It remains a proposal because the other process starts in this small capture are not independently labelled benign, and the fictional approved-user filter needs review. The synthetic C01 approved-admin false-positive concern remains. Before promoting a rule, test more known-good admin scripts and encoded-switch variants, validate field mapping and event volume in an authorized SIEM, and review exception provenance.

**Reproduce:** install `requirements.txt`; run `python captured_rule_review.py` (or pass `--archive PATH` for the pinned local ZIP), then `python -m unittest discover -s tests -v`. The [derived event rows](captured_process_review.csv) and [machine summary](captured_rule_review.json) support offline review.
