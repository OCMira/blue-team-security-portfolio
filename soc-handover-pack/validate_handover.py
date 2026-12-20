"""Validate source-backed lab handovers and render an incoming-shift brief."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


PROJECT = Path(__file__).resolve().parent
ROOT = PROJECT.parent
SOURCES = {
    "packet": (ROOT / "network-traffic-investigation/public_capture/build/requests.csv", "frame.number"),
    "host": (ROOT / "network-traffic-investigation/public_capture/build/host_evidence.csv", "source_line"),
    "quality": (ROOT / "ingestion-quality-lab/build/events.csv", "record_id"),
    "aws": (ROOT / "cloudtrail-iam-investigation/public_capture/build/events.csv", "source_line"),
}
PRIORITIES = {"urgent_review", "standard_review", "information_only"}


def source_rows():
    indexed = {}
    for name, (path, key) in SOURCES.items():
        with path.open(encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
        if not rows or key not in rows[0]:
            raise ValueError(f"Missing source rows or key: {path}")
        by_key = {row[key]: row for row in rows}
        if len(by_key) != len(rows):
            raise ValueError(f"Duplicate source keys: {path}")
        indexed[name] = by_key
    return indexed


def validate(data, indexed):
    if not isinstance(data.get("cases"), list) or not data["cases"]:
        raise ValueError("At least one case is required")
    seen = set()
    count = 0
    for case in data["cases"]:
        case_id = case.get("case_id")
        if not case_id or case_id in seen:
            raise ValueError(f"Missing or duplicate case ID: {case_id}")
        seen.add(case_id)
        if case.get("review_priority") not in PRIORITIES:
            raise ValueError(f"Invalid review priority: {case_id}")
        for field in ("title", "summary", "status", "escalation_trigger", "actions_performed"):
            if not case.get(field):
                raise ValueError(f"Missing {field}: {case_id}")
        if not case.get("known_limitations") or not case.get("next_actions"):
            raise ValueError(f"Missing limitations or next actions: {case_id}")
        if case["actions_performed"] != "None; retrospective public lab analysis only.":
            raise ValueError(f"Unverified performed-action claim: {case_id}")
        for action in case["next_actions"]:
            if not action.get("owner_role") or not action.get("action") or not isinstance(action.get("approval_required"), bool):
                raise ValueError(f"Incomplete owner/action/approval record: {case_id}")
        if not case.get("evidence"):
            raise ValueError(f"Missing evidence: {case_id}")
        for evidence in case["evidence"] + case.get("control_evidence", []):
            dataset = evidence.get("dataset")
            if dataset not in indexed:
                raise ValueError(f"Unknown evidence dataset: {case_id}/{dataset}")
            ref = evidence.get("ref")
            row = indexed[dataset].get(ref)
            if row is None:
                raise ValueError(f"Missing evidence reference: {case_id}/{dataset}/{ref}")
            field = evidence.get("field")
            if field not in row or row[field] != evidence.get("equals"):
                raise ValueError(f"Evidence mismatch: {case_id}/{dataset}/{ref}/{field}")
            for extra_field, expected in evidence.get("checks", {}).items():
                if extra_field not in row or row[extra_field] != expected:
                    raise ValueError(f"Evidence mismatch: {case_id}/{dataset}/{ref}/{extra_field}")
            if not evidence.get("observation"):
                raise ValueError(f"Missing observation: {case_id}/{dataset}/{ref}")
            count += 1
    return {"cases_validated": len(seen), "evidence_references_validated": count, "result": "passed"}


def evidence_line(evidence):
    name = evidence["dataset"]
    path, _ = SOURCES[name]
    relative = "../../" + path.relative_to(ROOT).as_posix()
    locator = {"packet": "frame", "quality": "normalized record"}.get(name, "source line")
    checked = {evidence['field']: evidence['equals'], **evidence.get('checks', {})}
    values = "; ".join(f"`{field}` = `{value}`" for field, value in checked.items())
    return f"| [{name} {locator} {evidence['ref']}]({relative}) | {values} | {evidence['observation']} |"


def render(data, result):
    lines = [
        "# Incoming shift handover — public lab exercise",
        "",
        f"Prepared {data['prepared_date']}. This is a retrospective practice brief, not a live incident handover or proof of employment experience.",
        f"Validation: {result['cases_validated']} cases and {result['evidence_references_validated']} source references checked against committed exports.",
        "",
        "Review priority is a lab workflow choice; it is not a confirmed incident severity.",
        "",
    ]
    for case in data["cases"]:
        lines += [
            f"## {case['case_id']}: {case['title']}", "",
            f"- **Review priority:** {case['review_priority'].replace('_', ' ')}",
            f"- **Status:** {case['status'].replace('_', ' ')}",
            f"**Actions performed:** {case['actions_performed']}", "",
            f"**Handover summary:** {case['summary']}", "",
            "### Source-backed observations", "",
            "| Source locator | Checked value | Analyst note |", "| --- | --- | --- |",
        ]
        lines += [evidence_line(e) for e in case["evidence"]]
        if case.get("control_evidence"):
            lines += ["", "### Excluded or control evidence", "", "| Source locator | Checked value | Analyst note |", "| --- | --- | --- |"]
            lines += [evidence_line(e) for e in case["control_evidence"]]
        lines += ["", "### Known limits and open questions", ""]
        lines += [f"- {limit}" for limit in case["known_limitations"]]
        lines += ["", "### Incoming shift actions", ""]
        lines += [f"- **{action['owner_role']}** — {action['action']} Approval required: {'yes' if action['approval_required'] else 'no'}." for action in case["next_actions"]]
        lines += ["", f"**Escalation trigger:** {case['escalation_trigger']}", ""]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=PROJECT / "build")
    args = parser.parse_args()
    data = json.loads((PROJECT / "cases.json").read_text(encoding="utf-8"))
    result = validate(data, source_rows())
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "handover.md").write_text(render(data, result), encoding="utf-8")
    (args.output / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
