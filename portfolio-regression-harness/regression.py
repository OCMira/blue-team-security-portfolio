"""Cross-project checks for source links, benign controls, and fixture drift."""

import json
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit


REPO = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parent


def read_json(path: str):
    return json.loads((REPO / path).read_text(encoding="utf-8"))


def read_jsonl(path: str) -> list[dict]:
    return [json.loads(line) for line in (REPO / path).read_text(encoding="utf-8").splitlines() if line.strip()]


def check_cloudtrail(events: list[dict], findings: list[dict], timeline: list[dict]) -> list[str]:
    errors = []
    source_ids = [item["eventID"] for item in events]
    finding_ids = [item["event_id"] for item in findings]
    timeline_ids = [item["event_id"] for item in timeline]
    if len(source_ids) != len(set(source_ids)):
        errors.append("duplicate source event ID")
    if len(timeline_ids) != len(set(timeline_ids)) or set(timeline_ids) != set(source_ids):
        errors.append("timeline does not cover source exactly once")
    if not set(finding_ids) <= set(source_ids):
        errors.append("finding references absent source event")
    if {item["event_id"] for item in timeline if item["flagged"]} != set(finding_ids):
        errors.append("timeline flags disagree with findings")
    if [item["time_utc"] for item in timeline] != sorted(item["time_utc"] for item in timeline):
        errors.append("timeline is not chronological")
    if any(item.get("errorCode") for item in events if item["eventID"] in finding_ids):
        errors.append("failed API call reported as successful-change finding")
    return errors


def check_entra(events: list[dict], findings: dict) -> list[str]:
    errors = []
    ids = [item["id"] for item in events]
    if len(ids) != len(set(ids)) or findings["event_count"] != len(events):
        errors.append("source ID uniqueness or event count mismatch")
    for lead in findings["spray_leads"]:
        if not set(lead["evidence"]) <= set(ids):
            errors.append("spray lead references absent event")
    for case in findings["cases"]:
        evidence = case["evidence"]
        timeline = case["timeline"]
        if not set(evidence) <= set(ids) or [item["id"] for item in timeline] != evidence:
            errors.append(f"{case['case_id']} evidence/timeline mismatch")
        if [item["time"] for item in timeline] != sorted(item["time"] for item in timeline):
            errors.append(f"{case['case_id']} timeline out of order")
    return errors


def check_sigma(events: list[dict], validation: dict) -> list[str]:
    errors = []
    ids = [item["id"] for item in events]
    results = validation["results"]
    if len(ids) != len(set(ids)) or {item["event_id"] for item in results} != set(ids):
        errors.append("validation results do not cover unique source fixtures")
    if not validation["passed"] or any(item["expected"] != item["observed"] or not item["passed"] for item in results):
        errors.append("Sigma expectation mismatch")
    if any(item["observed"] for item in results if item["event_id"].startswith("N")):
        errors.append("benign Sigma control produced an alert")
    return errors


def check_quality(source_ids: set[str], result: dict) -> list[str]:
    errors = []
    rows = result["events"]
    ids = [item["event_id"] for item in rows]
    if len(ids) != len(set(ids)) or set(ids) != source_ids:
        errors.append("quality events do not match source fixtures")
    counts = {label: sum(item["classification"] == label for item in rows) for label in ("TP", "FP", "FN", "TN")}
    if any(result["metrics"][label] != count for label, count in counts.items()):
        errors.append("confusion matrix differs from event rows")
    for item in rows:
        expected = ("TP" if item["truth_review_required"] else "FP") if item["matched_rules"] else ("FN" if item["truth_review_required"] else "TN")
        if item["classification"] != expected:
            errors.append(f"{item['event_id']} classification disagrees with truth and rule hits")
    if result["triage"]["alert_count"] != sum(bool(item["matched_rules"]) for item in rows):
        errors.append("triage alert count differs from rule hits")
    return errors


def check_campaign(messages: list[dict], result: dict) -> list[str]:
    errors = []
    ids = [item["message_id"] for item in messages]
    assigned = [value for cluster in result["clusters"] for value in cluster["message_ids"]]
    if len(ids) != len(set(ids)) or len(assigned) != len(set(assigned)):
        errors.append("duplicate message or cluster membership")
    if set(assigned) | set(result["unclustered_ids"]) != set(ids) or set(assigned) & set(result["unclustered_ids"]):
        errors.append("cluster and unclustered coverage mismatch")
    by_id = {item["message_id"]: item for item in messages}

    def indicators(item: dict) -> dict[str, set[str]]:
        address = parseaddr(item.get("reply_to", ""))[1]
        reply = address.rsplit("@", 1)[-1].lower() if "@" in address else ""
        hosts = {parsed.hostname.lower().rstrip(".") for url in item.get("urls", [])
                 if (parsed := urlsplit(url)).scheme.lower() in {"http", "https"} and parsed.hostname}
        return {"reply_to_domain": {reply} if reply else set(), "url_host": hosts,
                "attachment_sha256": {attachment["sha256"].lower() for attachment in item.get("attachments", [])}}

    for cluster in result["clusters"]:
        members = set(cluster["message_ids"])
        if len(members) < 2:
            errors.append("single-message cluster")
        for edge in cluster["edges"]:
            if {edge["left"], edge["right"]} - members or len(edge["shared"]) < 2:
                errors.append("edge lacks two independent indicators or member link")
            if edge["left"] in by_id and edge["right"] in by_id:
                left, right = indicators(by_id[edge["left"]]), indicators(by_id[edge["right"]])
                expected = {category: sorted(left[category] & right[category]) for category in left if left[category] & right[category]}
                if edge["shared"] != expected:
                    errors.append(f"{edge['left']} to {edge['right']} shared evidence differs from source")
    return errors


def evaluate() -> dict:
    baseline = json.loads((ROOT / "baseline.json").read_text(encoding="utf-8"))
    checks = []

    def add(name: str, errors: list[str], observed: dict, expected: dict) -> None:
        drift = [f"{key} changed: expected {value}, got {observed.get(key)}" for key, value in expected.items() if observed.get(key) != value]
        checks.append({"name": name, "passed": not errors and not drift, "errors": errors + drift, "observed": observed})

    for name, folder, sample, output in (
        ("CloudTrail IAM", "cloudtrail-iam-investigation", "cloudtrail_synthetic.jsonl", "demo"),
        ("CloudTrail expansion", "cloudtrail-iam-investigation", "cloudtrail_expansion_synthetic.jsonl", "expansion"),
    ):
        events = read_jsonl(f"{folder}/samples/{sample}")
        findings = read_json(f"{folder}/build/{output}/findings.json")
        timeline = read_json(f"{folder}/build/{output}/timeline.json")
        add(name, check_cloudtrail(events, findings, timeline), {"events": len(events), "findings": len(findings)}, baseline[name])

    entra_events = read_jsonl("entra-identity-investigation/samples/synthetic_identity.jsonl")
    entra = read_json("entra-identity-investigation/build/demo/findings.json")
    add("Entra identity", check_entra(entra_events, entra), {"events": len(entra_events), "cases": len(entra["cases"]), "spray_leads": len(entra["spray_leads"])}, baseline["Entra identity"])

    sigma_events = read_jsonl("sigma-detection-pack/fixtures/events.jsonl")
    sigma = read_json("sigma-detection-pack/build/demo/validation.json")
    add("Sigma pack", check_sigma(sigma_events, sigma), {"fixtures": len(sigma_events), "rules": sigma["rule_count"]}, baseline["Sigma pack"])

    quality_challenges = read_jsonl("soc-alert-quality/fixtures/challenge_events.jsonl")
    quality = read_json("soc-alert-quality/build/demo/quality.json")
    quality_observed = {"events": len(quality["events"]), **{key: quality["metrics"][key] for key in ("TP", "FP", "FN", "TN")}}
    add("SOC alert quality", check_quality({item["id"] for item in sigma_events + quality_challenges}, quality), quality_observed, baseline["SOC alert quality"])

    messages = read_jsonl("phishing-campaign-cluster/samples/synthetic_messages.jsonl")
    campaign = read_json("phishing-campaign-cluster/build/demo/clusters.json")
    add("Phishing campaign cluster", check_campaign(messages, campaign), {"messages": len(messages), "clusters": len(campaign["clusters"]), "unclustered": len(campaign["unclustered_ids"])}, baseline["Phishing campaign cluster"])
    return {"scope": "Cross-project checks on synthetic fixture artifacts only", "passed": all(item["passed"] for item in checks), "checks": checks}


def main() -> None:
    result = evaluate()
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "regression.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    lines = ["# Portfolio regression report", "", "Synthetic fixture artifacts only. This checks source links, known controls, and expected fixture counts; it does not test a live SIEM or SOC.", "", "| Project | Result | Observed |", "| --- | --- | --- |"]
    for item in result["checks"]:
        lines.append(f"| {item['name']} | {'PASS' if item['passed'] else 'FAIL'} | {json.dumps(item['observed'], sort_keys=True)} |")
        for error in item["errors"]:
            lines.append(f"\n- {item['name']}: {error}")
    lines += ["", "Baseline changes require reviewing the source fixtures and expected outcomes before updating `baseline.json`.", ""]
    (output / "report.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"{sum(item['passed'] for item in result['checks'])}/{len(result['checks'])} cross-project checks passed")
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
