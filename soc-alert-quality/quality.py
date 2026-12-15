"""Measure synthetic Sigma alert quality and generate reviewable dashboards."""

import csv
import html
import json
import statistics
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SIGMA = ROOT.parent / "sigma-detection-pack"
sys.path.insert(0, str(SIGMA))
from verify_rules import load_events, load_rules, matches  # noqa: E402


def challenge_events() -> list[dict]:
    path = ROOT / "fixtures" / "challenge_events.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def predictions(rules: dict, baseline: list[dict], challenges: list[dict]) -> list[dict]:
    events = [{**event, "truth_review_required": bool(event["expected_rule"]), "reason": "Original Sigma labeled fixture"} for event in baseline]
    events += challenges
    ids = [event["id"] for event in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate quality event ID")
    results = []
    for event in events:
        hits = sorted(name for name, rule in rules.items() if matches(rule, event))
        truth = event["truth_review_required"]
        label = ("TP" if truth else "FP") if hits else ("FN" if truth else "TN")
        results.append({"event_id": event["id"], "truth_review_required": truth, "matched_rules": hits, "classification": label, "reason": event["reason"]})
    return results


def triage_metrics(rows: list[dict]) -> dict:
    alerts = {row["event_id"] for row in rows if row["matched_rules"]}
    path = ROOT / "fixtures" / "triage_log.csv"
    with path.open(encoding="utf-8", newline="") as source:
        triage = list(csv.DictReader(source))
    if {row["event_id"] for row in triage} != alerts:
        raise ValueError("triage log must cover every and only generated alert")
    closed = [int(row["triage_minutes"]) for row in triage if row["state"] == "closed"]
    open_ages = [int(row["open_age_minutes"]) for row in triage if row["state"] == "open"]
    if not closed or any(value < 0 for value in closed + open_ages):
        raise ValueError("invalid triage timing fixture")
    return {
        "alert_count": len(alerts),
        "closed_count": len(closed),
        "open_count": len(open_ages),
        "median_closed_triage_minutes": statistics.median(closed),
        "oldest_open_minutes": max(open_ages, default=0),
        "timing_scope": "Illustrative manually assigned fixture times, not observed analyst performance",
    }


def metrics(rows: list[dict]) -> dict:
    counts = {label: sum(row["classification"] == label for row in rows) for label in ("TP", "FP", "FN", "TN")}
    precision = counts["TP"] / (counts["TP"] + counts["FP"]) if counts["TP"] + counts["FP"] else 0.0
    recall = counts["TP"] / (counts["TP"] + counts["FN"]) if counts["TP"] + counts["FN"] else 0.0
    return {**counts, "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(2 * precision * recall / (precision + recall), 3) if precision + recall else 0.0}


def report(result: dict) -> str:
    m = result["metrics"]
    t = result["triage"]
    lines = [
        "# SOC alert quality — synthetic labeled exercise",
        "",
        f"**Dataset:** {len(result['events'])} synthetic events: 20 original Sigma fixtures plus five challenge cases. **TP {m['TP']} · FP {m['FP']} · FN {m['FN']} · TN {m['TN']}.**",
        f"**Fixture precision:** {m['precision']:.1%}; **fixture recall:** {m['recall']:.1%}; **F1:** {m['f1']:.1%}.",
        f"**Illustrative triage:** {t['alert_count']} alerts; {t['closed_count']} closed; {t['open_count']} open; median closed time {t['median_closed_triage_minutes']} minutes; oldest open {t['oldest_open_minutes']} minutes.",
        "",
        "## False positives and misses",
        "",
        "| Event | Class | Rule hit | Reason |",
        "| --- | --- | --- | --- |",
    ]
    for row in result["events"]:
        if row["classification"] in ("FP", "FN"):
            lines.append(f"| {row['event_id']} | {row['classification']} | {', '.join(row['matched_rules']) or 'none'} | {row['reason']} |")
    lines.extend([
        "",
        "## Tuning decisions to test next",
        "",
        "1. Expand the PowerShell switch pattern to cover `-enc`, then add benign script variants and check whether recall improves without too many extra alerts.",
        "2. Add a maintained, independently verified change context for the approved admin script and security-log reset. A name-only allowlist is unsafe.",
        "3. Add `DeleteTrail` and related logging changes to the CloudTrail hypothesis and test approved maintenance controls.",
        "4. Validate field mappings and timing in a permitted SIEM before deployment. Keep the two false negatives visible until a tested rule covers them.",
        "",
        "These metrics describe a tiny, deliberately constructed fixture. The triage durations and backlog age are invented planning values, not measured SOC performance or a production accuracy claim.",
        "",
    ])
    return "\n".join(lines)


def html_dashboard(result: dict) -> str:
    m, t = result["metrics"], result["triage"]
    cards = "".join(f'<div class="card"><strong>{html.escape(label)}</strong><span>{html.escape(value)}</span></div>' for label, value in (
        ("Precision", f"{m['precision']:.1%}"), ("Recall", f"{m['recall']:.1%}"),
        ("False positives", str(m["FP"])), ("Missed cases", str(m["FN"])),
        ("Median triage (sample)", f"{t['median_closed_triage_minutes']} min"),
        ("Oldest open (sample)", f"{t['oldest_open_minutes']} min"),
    ))
    rows = "".join(f"<tr><td>{html.escape(row['event_id'])}</td><td>{html.escape(row['classification'])}</td><td>{html.escape(', '.join(row['matched_rules']) or 'none')}</td><td>{html.escape(row['reason'])}</td></tr>" for row in result["events"] if row["classification"] in ("FP", "FN"))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SOC alert quality lab</title><style>body{{font:16px/1.5 system-ui,sans-serif;max-width:1100px;margin:auto;padding:2rem;color:#142238;background:#f3f7fb}}h1{{margin-bottom:.2rem}}.note{{color:#42566e}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:1rem;margin:2rem 0}}.card{{background:white;border:1px solid #ced9e6;border-radius:.6rem;padding:1rem;box-shadow:0 2px 5px #d5deea}}.card strong{{display:block;font-size:.9rem;color:#42566e}}.card span{{font-size:1.7rem;font-weight:700}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{padding:.7rem;text-align:left;border-bottom:1px solid #d9e3ed;vertical-align:top}}th{{background:#dfeaf6}}footer{{margin-top:2rem;color:#42566e}}</style><main><h1>SOC alert quality lab</h1><p class="note">Synthetic labeled cases and invented triage times. These are not production accuracy or analyst performance metrics.</p><div class="cards">{cards}</div><h2>False positives and misses</h2><table><thead><tr><th>Event</th><th>Class</th><th>Rule hit</th><th>Reason</th></tr></thead><tbody>{rows}</tbody></table><footer>Review the repository's report and source fixtures for definitions, evidence, and tuning proposals.</footer></main></html>"""


def main() -> None:
    rules = load_rules(SIGMA / "rules")
    rows = predictions(rules, load_events(SIGMA / "fixtures" / "events.jsonl"), challenge_events())
    result = {"scope": "Synthetic labeled fixture quality only", "metrics": metrics(rows), "triage": triage_metrics(rows), "events": rows}
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "quality.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "report.md").write_text(report(result), encoding="utf-8")
    (output / "dashboard.html").write_text(html_dashboard(result), encoding="utf-8")
    print(f"{len(rows)} cases; TP={result['metrics']['TP']} FP={result['metrics']['FP']} FN={result['metrics']['FN']} TN={result['metrics']['TN']}")


if __name__ == "__main__":
    main()
