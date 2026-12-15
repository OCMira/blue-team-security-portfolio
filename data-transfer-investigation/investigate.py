"""Offline synthetic DNS, endpoint, and proxy volume investigation."""

import csv
import json
import statistics
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
MB = 1024 * 1024


def utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs timezone")
    return parsed.astimezone(timezone.utc)


def load_events(path: Path) -> list[dict]:
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = [item["id"] for item in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate event ID")
    for item in events:
        utc(item["time_utc"])
        if item.get("source") not in {"dns", "endpoint", "proxy"} or not item.get("host"):
            raise ValueError(f"{item['id']}: invalid source or host")
        if item["source"] == "proxy" and (not isinstance(item.get("bytes_out"), int) or item["bytes_out"] < 0):
            raise ValueError(f"{item['id']}: invalid bytes_out")
    return sorted(events, key=lambda item: (utc(item["time_utc"]), item["id"]))


def load_baseline(path: Path) -> dict[str, dict]:
    by_host = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            by_host[row["host"]].append(int(row["daily_bytes_out"]))
    return {host: {"days": len(values), "median_bytes": int(statistics.median(values))} for host, values in by_host.items()}


def investigate(events: list[dict], baseline: dict, sanctioned: dict) -> dict:
    by_host = defaultdict(list)
    for item in events:
        by_host[item["host"]].append(item)
    leads, controls, gaps = [], [], []
    for host, group in sorted(by_host.items()):
        base = baseline.get(host)
        proxies = [item for item in group if item["source"] == "proxy"]
        if not proxies:
            continue
        if not base or base["days"] < 5:
            gaps.append({"host": host, "reason": "fewer than five baseline days; manual volume review needed", "proxy_ids": [item["id"] for item in proxies]})
            continue
        for proxy in proxies:
            ratio = round(proxy["bytes_out"] / base["median_bytes"], 1) if base["median_bytes"] else None
            if proxy["bytes_out"] < 100 * MB or ratio is None or ratio < 5:
                controls.append({"host": host, "proxy_id": proxy["id"], "reason": "below volume threshold", "ratio": ratio})
                continue
            if proxy["destination"] in sanctioned.get(host, []):
                controls.append({"host": host, "proxy_id": proxy["id"], "reason": "sanctioned destination requires routine validation", "ratio": ratio})
                continue
            start = utc(proxy["time_utc"]) - timedelta(minutes=30)
            end = utc(proxy["time_utc"])
            dns = [item for item in group if item["source"] == "dns" and item.get("query") == proxy["destination"] and start <= utc(item["time_utc"]) <= end]
            endpoint = [item for item in group if item["source"] == "endpoint" and item.get("activity") == "bulk_file_read" and start <= utc(item["time_utc"]) <= end]
            if dns and endpoint:
                leads.append({"host": host, "destination": proxy["destination"], "bytes_out": proxy["bytes_out"], "baseline_median_bytes": base["median_bytes"],
                              "ratio": ratio, "evidence_ids": [dns[-1]["id"], endpoint[-1]["id"], proxy["id"]],
                              "assessment": "large outbound transfer after DNS and bulk file-read events; data content and exfiltration unverified",
                              "next_check": "Validate proxy direction, destination ownership, process identity, file access, user intent, and approved transfer records"})
            else:
                gaps.append({"host": host, "reason": "large new transfer lacks required DNS or endpoint context", "proxy_ids": [proxy["id"]]})
    return {"scope": "Synthetic transfer investigation; no network connection made", "events_reviewed": len(events), "leads": leads,
            "controls": controls, "data_gaps": gaps}


def report(result: dict) -> str:
    lines = ["# Data-transfer investigation", "", "Synthetic DNS, endpoint, proxy, and baseline records only. Outbound volume is a review lead, not proof of exfiltration.", "",
             f"- Events reviewed: {result['events_reviewed']}", f"- Correlated leads: {len(result['leads'])}",
             f"- Volume/sanctioned controls: {len(result['controls'])}", f"- Data gaps: {len(result['data_gaps'])}", ""]
    for lead in result["leads"]:
        lines += [f"## {lead['host']} to {lead['destination']}", "",
                  f"Evidence IDs: {', '.join(lead['evidence_ids'])}",
                  f"Outbound volume: {lead['bytes_out'] / MB:.0f} MiB; historical median: {lead['baseline_median_bytes'] / MB:.0f} MiB; ratio: {lead['ratio']}×.",
                  f"Assessment: {lead['assessment']}", f"Next check: {lead['next_check']}", ""]
    lines += ["## Controls", ""]
    for item in result["controls"]:
        lines.append(f"- {item['host']} / {item['proxy_id']}: {item['reason']}; {item['ratio']}× baseline.")
    lines += ["", "## Data gaps", ""]
    for item in result["data_gaps"]:
        lines.append(f"- {item['host']}: {item['reason']} ({', '.join(item['proxy_ids'])}).")
    lines += ["", "The baseline is seven fictional daily totals per host, not measured enterprise traffic. Destination sanctioning is a fixture assumption. A real case needs data classification, proxy and DNS completeness, NAT/proxy attribution, business context, and legal handling before a disposition.", ""]
    return "\n".join(lines)


def main() -> None:
    events = load_events(ROOT / "fixtures" / "events.jsonl")
    baseline = load_baseline(ROOT / "fixtures" / "daily_baseline.csv")
    sanctioned = json.loads((ROOT / "fixtures" / "sanctioned_destinations.json").read_text(encoding="utf-8"))
    result = investigate(events, baseline, sanctioned)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "findings.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(report(result), encoding="utf-8")
    print(f"{len(result['leads'])} lead(s), {len(result['controls'])} control(s), {len(result['data_gaps'])} gap(s)")


if __name__ == "__main__":
    main()
