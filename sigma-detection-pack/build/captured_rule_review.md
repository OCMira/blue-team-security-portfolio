# Captured encoded PowerShell rule review

The [OTRF public attack-simulation host capture](https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip) is pinned by ZIP and inner JSON SHA-256 hashes in `captured_rule_review.py`. This is the same host source as the [packet-to-host case](../../network-traffic-investigation/public_capture/build/host_network_case.md), distributed under the [OTRF MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The script evaluated all 16 captured Sysmon Event 1 process starts against the existing [encoded PowerShell rule](../rules/01_encoded_powershell.yml) and an **unpromoted candidate change**. Only derived process fields and the switch shape are exported; the encoded command and script content are not republished.

| Check | Existing rule | Candidate with `-enc ` alternative |
| --- | ---: | ---: |
| Captured Sysmon 1 hits | 0 | 1 |
| Captured encoded-switch process, host JSON line 1478 | Missed | Matched |
| Synthetic challenge C02 (`-enc`) | Missed | Matched |

Host JSON line 1478 is PowerShell PID 6448. Its original command line uses the abbreviated `-enc` switch; the existing rule requires the longer `-EncodedCommand ` string. The companion [network investigation](../../network-traffic-investigation/public_capture/build/host_network_case.md) links this process to the HTTP flow and a named file-create event. This confirms a **rule coverage gap on one captured lab process**, not a measured real-world miss rate.

The candidate adds `-enc ` to the rule's command-line alternatives while keeping the PowerShell image and approved-user checks. It detects the captured record and the earlier synthetic C02 challenge. It remains a proposal because the only other process starts in this small capture are not independently labelled benign, and the existing fictional approved-user filter needs review. The synthetic C01 approved-admin false positive remains possible. Before promoting a rule, test more known-good admin scripts and encoded-switch variants, validate field mapping and event volume in an authorized SIEM, and review exception provenance.

**Reproduce:** install `requirements.txt`; run `python captured_rule_review.py` (or pass `--archive PATH` for the pinned local ZIP), then `python -m unittest discover -s tests -v`. The [derived event rows](captured_process_review.csv) and [machine summary](captured_rule_review.json) support offline review.
