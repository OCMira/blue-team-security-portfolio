"""Evidence-backed evaluation and analyst-facing reports."""

from __future__ import annotations

import html
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

from .model import Alert, parse_time


def evaluate(alerts: list[Alert], labels: list[dict[str, str]]) -> dict[str, Any]:
    expected = {(item["rule_id"], item["anchor_event_id"]) for item in labels}
    actual = {(alert.rule_id, alert.anchor_event_id) for alert in alerts}
    true_positive = len(expected & actual)
    false_positive = len(actual - expected)
    false_negative = len(expected - actual)
    precision = true_positive / (true_positive + false_positive) if actual else 0.0
    recall = true_positive / (true_positive + false_negative) if expected else 0.0
    return {
        "labeled_scenarios": len(expected),
        "alerts": len(alerts),
        "true_positive": true_positive,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "evaluation_scope": "Deterministic synthetic fixture only; these metrics do not estimate production performance.",
    }


def triage_groups(alerts: list[Alert], window_minutes: int = 30) -> list[dict[str, Any]]:
    """Suggest investigation groups using shared identity/host and time proximity.

    A group is a triage aid, not evidence that the alerts share a cause.
    """
    if window_minutes <= 0:
        raise ValueError("triage group window must be positive")
    parent = list(range(len(alerts)))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    for left in range(len(alerts)):
        for right in range(left + 1, len(alerts)):
            a, b = alerts[left], alerts[right]
            close = abs(parse_time(a.timestamp) - parse_time(b.timestamp)) <= timedelta(minutes=window_minutes)
            shared_user = bool(a.user and a.user == b.user)
            shared_host = bool(a.host and a.host == b.host)
            if close and (shared_user or shared_host):
                parent[root(right)] = root(left)

    components: dict[int, list[Alert]] = {}
    for index, alert in enumerate(alerts):
        components.setdefault(root(index), []).append(alert)
    groups = []
    for number, group in enumerate(components.values(), start=1):
        group.sort(key=lambda a: a.timestamp)
        groups.append({
            "group_id": f"TG-{number:03}",
            "status": "requires analyst validation",
            "priority": "high" if any(a.severity == "high" for a in group) else "medium",
            "rule_ids": [a.rule_id for a in group],
            "alert_count": len(group),
            "first_seen": group[0].timestamp,
            "last_seen": group[-1].timestamp,
            "shared_users": sorted({a.user for a in group if a.user and sum(x.user == a.user for x in group) > 1}),
            "shared_hosts": sorted({a.host for a in group if a.host and sum(x.host == a.host for x in group) > 1}),
            "reason": "Alerts were linked by shared accounts or hosts within the time window; this does not prove a common cause."
                      if len(group) > 1 else "Single alert requires individual triage.",
        })
    return groups


def case_markdown(alert: Alert, by_id: dict[str, dict[str, Any]]) -> str:
    a = alert
    lines = [
        f"# Case: {a.title}", "",
        f"- **Rule:** {a.rule_id}",
        f"- **Severity:** {a.severity}",
        f"- **MITRE ATT&CK:** [{a.technique}](https://attack.mitre.org/techniques/{a.technique.replace('.', '/')}/)",
        f"- **Time (UTC):** {a.timestamp}",
        f"- **Host:** {a.host}",
        f"- **Account:** {a.user or 'N/A'}",
        f"- **Source IP:** {a.src_ip or 'N/A'}", "",
        "## Triage finding", "", a.summary, "",
        "## Supporting events", "",
        "| Event ID | Time (UTC) | Source | Type | Key details |",
        "| --- | --- | --- | --- | --- |",
    ]
    for event_id in a.event_ids:
        event = by_id[event_id]
        details = ", ".join(f"{key}={value}" for key, value in event.items()
                            if key not in {"id", "timestamp", "source", "host", "event_type"})
        details = details.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {event_id} | {event['timestamp']} | {event['source']} | {event['event_type']} | {details} |")
    lines += ["", "## Recommended response", "", a.recommendation, "",
              "## Analyst decision", "", "Pending manual validation. This case was generated from a synthetic lab dataset; no real incident is claimed.", ""]
    return "\n".join(lines)


def dashboard_html(alerts: list[Alert], groups: list[dict[str, Any]], metrics: dict[str, Any] | None) -> str:
    def esc(value: Any) -> str:
        return html.escape(str(value), quote=True)

    cards = "".join(
        f'<article class="card"><div class="eyebrow">{esc(a.rule_id)} · {esc(a.severity.upper())}</div>'
        f'<h2>{esc(a.title)}</h2><p>{esc(a.summary)}</p>'
        f'<div class="meta">{esc(a.timestamp)} · {esc(a.host)} · {esc(a.technique)}</div>'
        f'<a href="cases/{esc(a.rule_id)}.md">Read evidence and response →</a></article>'
        for a in alerts
    )
    metric_html = ""
    if metrics:
        metric_html = (f'<div class="stats"><div><strong>{metrics["alerts"]}</strong><span>alerts</span></div>'
                       f'<div><strong>{metrics["true_positive"]}</strong><span>matched labels</span></div>'
                       f'<div><strong>{metrics["false_positive"]}</strong><span>false positives</span></div>'
                       f'<div><strong>{metrics["false_negative"]}</strong><span>missed labels</span></div></div>')
    group_html = "".join(
        f'<article class="card"><div class="eyebrow">{esc(g["group_id"])} · {esc(g["priority"].upper())}</div>'
        f'<h2>{esc(", ".join(g["rule_ids"]))}</h2><p>{esc(g["reason"])}</p>'
        f'<div class="meta">{esc(g["first_seen"])} to {esc(g["last_seen"])}</div></article>'
        for g in groups
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SignalDesk SOC Lab</title><style>
:root {{ color-scheme: dark; font-family: system-ui, sans-serif; background: #0b1220; color: #ecf2ff; }}
body {{ max-width: 1100px; padding: 40px 22px; margin: auto; line-height: 1.55; }}
h1 {{ font-size: clamp(2.2rem, 5vw, 4rem); margin: 0 0 10px; }}
.lead {{ color: #b5c4dd; max-width: 780px; }}
.stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin: 30px 0; }}
.stats div, .card {{ background: #15233a; border: 1px solid #2d4263; border-radius: 16px; padding: 20px; }}
.stats strong {{ display: block; font-size: 2rem; color: #72dfc2; }}
.stats span, .meta {{ color: #b5c4dd; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 14px; }}
.eyebrow {{ color: #72dfc2; font-size: .78rem; font-weight: 700; letter-spacing: .11em; }}
h2 {{ margin: 10px 0; font-size: 1.25rem; }}
a {{ color: #90c4ff; }} .meta {{ margin: 14px 0; font-size: .85rem; }}
footer {{ margin-top: 36px; color: #b5c4dd; font-size: .86rem; }}
</style></head><body>
<header><div class="eyebrow">SECURITY OPERATIONS PORTFOLIO</div><h1>SignalDesk SOC Lab</h1>
<p class="lead">A reproducible detection and incident triage exercise using synthetic Windows and Linux telemetry. Every alert links to its supporting events and a proposed analyst response.</p></header>
{metric_html}<h2>Investigation queue</h2><section class="grid">{group_html}</section>
<h2>Detection alerts</h2><main class="grid">{cards}</main>
<footer>Evaluation figures describe the included labeled fixture only. Human validation is required before any real-world containment action.</footer>
</body></html>"""


def write_reports(output_dir: Path, events: list[dict[str, Any]], alerts: list[Alert],
                  metrics: dict[str, Any] | None) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    cases_dir = output_dir / "cases"
    cases_dir.mkdir(exist_ok=True)
    by_id = {event["id"]: event for event in events}
    groups = triage_groups(alerts)
    (output_dir / "alerts.json").write_text(json.dumps([a.as_dict() for a in alerts], indent=2) + "\n", encoding="utf-8")
    (output_dir / "triage_groups.json").write_text(json.dumps(groups, indent=2) + "\n", encoding="utf-8")
    if metrics is not None:
        (output_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    (output_dir / "dashboard.html").write_text(dashboard_html(alerts, groups, metrics), encoding="utf-8")
    for alert in alerts:
        (cases_dir / f"{alert.rule_id}.md").write_text(case_markdown(alert, by_id), encoding="utf-8")
