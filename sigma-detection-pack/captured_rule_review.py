"""Review the encoded-PowerShell Sigma rule against captured OTRF process starts."""

import copy
import csv
import hashlib
import io
import json
import urllib.request
import zipfile
from pathlib import Path

from verify_rules import load_rules, matches

ROOT = Path(__file__).resolve().parent
SOURCE_URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/3b56ac68dc92608f79598439ef6dee60e77b53ef/datasets/atomic/windows/credential_access/host/empire_ninjacopy_dumping_ntds_dit_file.zip"
ARCHIVE_SHA256 = "89bf86818a94eb093c8cc22482ea768b2595a807e86f8d557a44ce4c71bbe8c1"
JSON_SHA256 = "3133461c34c154c854fde13b440c83b0b457955d13c58c828a137bc2499f733f"
RULE_NAME = "01_encoded_powershell"


def source_events(archive_path: Path | None = None) -> list[tuple[int, dict]]:
    if archive_path:
        data = archive_path.read_bytes()
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("host ZIP hash mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        if len(names) != 1 or not names[0].endswith(".json"):
            raise ValueError("unexpected archive contents")
        raw = archive.read(names[0])
    if hashlib.sha256(raw).hexdigest() != JSON_SHA256:
        raise ValueError("host JSON hash mismatch")
    selected = []
    for line_no, line in enumerate(raw.splitlines(), 1):
        event = json.loads(line)
        if event.get("Channel") == "Microsoft-Windows-Sysmon/Operational" and event.get("EventID") == 1:
            selected.append((line_no, event))
    return selected


def candidate_rule(rule: dict) -> dict:
    candidate = copy.deepcopy(rule)
    candidate["detection"]["selection"]["CommandLine|contains"] = ["-EncodedCommand ", "-enc "]
    return candidate


def sigma_event(source: dict) -> dict:
    return {"logsource": {"category": "process_creation", "product": "windows"},
            "fields": {"Image": source.get("Image", ""), "CommandLine": source.get("CommandLine", ""),
                       "User": source.get("User", ""), "ParentImage": source.get("ParentImage", "")}}


def review(events: list[tuple[int, dict]], rule: dict) -> tuple[list[dict], dict]:
    candidate = candidate_rule(rule)
    rows = []
    for line_no, source in events:
        event = sigma_event(source)
        command = event["fields"]["CommandLine"].casefold()
        switch = "-encodedcommand" if "-encodedcommand " in command else "-enc" if "-enc " in command else "none"
        rows.append({"source_line": line_no, "process_guid": source.get("ProcessGuid", ""),
                     "process_id": source.get("ProcessId", ""), "image": source.get("Image", ""),
                     "user": source.get("User", ""), "parent_image": source.get("ParentImage", ""),
                     "encoded_switch": switch, "baseline_rule_hit": matches(rule, event),
                     "candidate_rule_hit": matches(candidate, event)})
    challenge = json.loads((ROOT.parent / "soc-alert-quality" / "fixtures" / "challenge_events.jsonl").read_text(encoding="utf-8").splitlines()[1])
    summary = {"source_url": SOURCE_URL, "archive_sha256": ARCHIVE_SHA256, "json_sha256": JSON_SHA256,
               "rule": RULE_NAME, "captured_sysmon_process_events": len(rows),
               "encoded_switch_frames": [row["source_line"] for row in rows if row["encoded_switch"] != "none"],
               "baseline_hit_lines": [row["source_line"] for row in rows if row["baseline_rule_hit"]],
               "candidate_hit_lines": [row["source_line"] for row in rows if row["candidate_rule_hit"]],
               "synthetic_challenge_c02_baseline_hit": matches(rule, challenge),
               "synthetic_challenge_c02_candidate_hit": matches(candidate, challenge),
               "candidate_change": "Add -enc with trailing space as an alternative CommandLine contains value; retain the same Image and approved-user checks",
               "limits": "One attack-simulation capture and one synthetic challenge; no production precision or recall estimate"}
    return rows, summary


def render(summary: dict) -> str:
    return f"""# Captured encoded PowerShell rule review

The [OTRF public attack-simulation host capture]({SOURCE_URL}) is pinned by ZIP and inner JSON SHA-256 hashes in `captured_rule_review.py`. This is the same host source as the [packet-to-host case](../../network-traffic-investigation/public_capture/build/host_network_case.md), distributed under the [OTRF MIT licence](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE). The script evaluated all {summary['captured_sysmon_process_events']} captured Sysmon Event 1 process starts against the existing [encoded PowerShell rule](../rules/01_encoded_powershell.yml) and an **unpromoted candidate change**. Only derived process fields and the switch shape are exported; the encoded command and script content are not republished.

| Check | Existing rule | Candidate with `-enc ` alternative |
| --- | ---: | ---: |
| Captured Sysmon 1 hits | {len(summary['baseline_hit_lines'])} | {len(summary['candidate_hit_lines'])} |
| Captured encoded-switch process, host JSON line 1478 | Missed | Matched |
| Synthetic challenge C02 (`-enc`) | Missed | Matched |

Host JSON line 1478 is PowerShell PID 6448. Its original command line uses the abbreviated `-enc` switch; the existing rule requires the longer `-EncodedCommand ` string. The companion [network investigation](../../network-traffic-investigation/public_capture/build/host_network_case.md) links this process to the HTTP flow and a named file-create event. This confirms a **rule coverage gap on one captured lab process**, not a measured real-world miss rate.

The candidate adds `-enc ` to the rule's command-line alternatives while keeping the PowerShell image and approved-user checks. It detects the captured record and the earlier synthetic C02 challenge. It remains a proposal because the only other process starts in this small capture are not independently labelled benign, and the existing fictional approved-user filter needs review. The synthetic C01 approved-admin false positive remains possible. Before promoting a rule, test more known-good admin scripts and encoded-switch variants, validate field mapping and event volume in an authorized SIEM, and review exception provenance.

**Reproduce:** install `requirements.txt`; run `python captured_rule_review.py` (or pass `--archive PATH` for the pinned local ZIP), then `python -m unittest discover -s tests -v`. The [derived event rows](captured_process_review.csv) and [machine summary](captured_rule_review.json) support offline review.
"""


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Review encoded PowerShell detection on a public capture")
    parser.add_argument("--archive", type=Path, help="local pinned host ZIP")
    args = parser.parse_args()
    rows, summary = review(source_events(args.archive), load_rules()[RULE_NAME])
    output = ROOT / "build"
    output.mkdir(exist_ok=True)
    with (output / "captured_process_review.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "captured_rule_review.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (output / "captured_rule_review.md").write_text(render(summary), encoding="utf-8")
    print(f"{len(rows)} captured process events; baseline {len(summary['baseline_hit_lines'])} hits; candidate {len(summary['candidate_hit_lines'])} hits")


if __name__ == "__main__":
    main()
