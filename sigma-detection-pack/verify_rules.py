"""Parse Sigma rules with pySigma and run a documented fixture-only matcher.

The matcher deliberately implements only the condition and field modifiers used
by this pack. It is not a Sigma backend or production SIEM evaluation engine.
"""

import json
import uuid
from pathlib import Path

import yaml
from sigma.collection import SigmaCollection


ROOT = Path(__file__).resolve().parent


def load_rules(folder: Path = ROOT / "rules") -> dict[str, dict]:
    rules = {}
    ids = set()
    for path in sorted(folder.glob("*.yml")):
        contents = path.read_text(encoding="utf-8")
        parsed = SigmaCollection.from_yaml(contents)
        if len(parsed.rules) != 1:
            raise ValueError(f"expected one pySigma rule in {path.name}")
        rule = yaml.safe_load(contents)
        rule_id = str(uuid.UUID(rule["id"]))
        if rule_id in ids:
            raise ValueError(f"duplicate rule UUID: {rule_id}")
        ids.add(rule_id)
        if not all(key in rule for key in ("title", "description", "logsource", "detection", "falsepositives", "level", "tags")):
            raise ValueError(f"missing required review metadata: {path.name}")
        if not rule["falsepositives"] or not rule["tags"]:
            raise ValueError(f"missing false-positive or ATT&CK notes: {path.name}")
        condition = rule["detection"]["condition"]
        if condition not in ("selection", "selection and not filter_approved"):
            raise ValueError(f"fixture matcher does not support condition: {condition}")
        rules[path.stem] = rule
    if len(rules) != 10:
        raise ValueError(f"expected ten rules, found {len(rules)}")
    return rules


def load_events(path: Path = ROOT / "fixtures" / "events.jsonl") -> list[dict]:
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = [row["id"] for row in events]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate fixture event ID")
    return events


def field_match(actual, operator: str, wanted) -> bool:
    choices = wanted if isinstance(wanted, list) else [wanted]
    for choice in choices:
        if operator == "equals":
            if isinstance(actual, str) and isinstance(choice, str):
                if actual.casefold() == choice.casefold():
                    return True
            elif actual == choice:
                return True
        else:
            if not isinstance(actual, str) or not isinstance(choice, str):
                continue
            value, needle = actual.casefold(), choice.casefold()
            if operator == "contains" and needle in value:
                return True
            if operator == "endswith" and value.endswith(needle):
                return True
            if operator == "startswith" and value.startswith(needle):
                return True
    return False


def selection_match(selection: dict, event: dict) -> bool:
    for expression, wanted in selection.items():
        parts = expression.split("|")
        if len(parts) > 2:
            raise ValueError(f"unsupported field expression: {expression}")
        field = parts[0]
        operator = parts[1] if len(parts) == 2 else "equals"
        if operator not in ("equals", "contains", "endswith", "startswith"):
            raise ValueError(f"unsupported modifier: {operator}")
        if not field_match(event["fields"].get(field), operator, wanted):
            return False
    return True


def matches(rule: dict, event: dict) -> bool:
    if any(event["logsource"].get(key) != value for key, value in rule["logsource"].items()):
        return False
    detection = rule["detection"]
    if not selection_match(detection["selection"], event):
        return False
    if detection["condition"] == "selection and not filter_approved":
        return not selection_match(detection["filter_approved"], event)
    return True


def evaluate(rules: dict[str, dict], events: list[dict]) -> dict:
    results = []
    for event in events:
        found = sorted(name for name, rule in rules.items() if matches(rule, event))
        expected = [event["expected_rule"]] if event["expected_rule"] else []
        results.append({"event_id": event["id"], "expected": expected, "observed": found, "passed": found == expected})
    positive = sum(bool(row["expected"]) for row in results)
    negative = len(results) - positive
    return {
        "engine": "pySigma 2.4.0 parser plus project-local limited fixture matcher",
        "scope": "Synthetic event fixtures only; no SIEM backend or live telemetry",
        "rule_count": len(rules),
        "positive_fixtures": positive,
        "negative_fixtures": negative,
        "passed": all(row["passed"] for row in results),
        "results": results,
    }


def render_report(rules: dict[str, dict], result: dict) -> str:
    lines = [
        "# Sigma detection regression report",
        "",
        f"Parsed {result['rule_count']} rules with pySigma 2.4.0. Evaluated {result['positive_fixtures']} positive and {result['negative_fixtures']} negative synthetic fixtures with the pack's limited matcher. All results matched expectation: **{result['passed']}**.",
        "",
        "| Rule | Positive | Negative | Level | ATT&CK tag | False-positive review |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for number, (name, rule) in enumerate(rules.items(), 1):
        lines.append(f"| [{name}](../rules/{name}.yml) | P{number:02} | N{number:02} | {rule['level']} | {', '.join(rule['tags'])} | {rule['falsepositives'][0]} |")
    lines.extend([
        "",
        "## Limits",
        "",
        "The parser confirms Sigma syntax. The fixture matcher supports only equality, contains, endswith, startswith, and the two conditions used here. It is not pySigma's SIEM conversion backend and does not test ingestion, field mappings, event volume, alert scheduling, or operational false-positive rates. A 10/10 result describes these small fixtures only. Two filters are lab assumptions and would need independently verified approval sources in production.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    rules = load_rules()
    events = load_events()
    result = evaluate(rules, events)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "report.md").write_text(render_report(rules, result), encoding="utf-8")
    print(f"{len(rules)} pySigma rules; {len(events)} fixtures; {sum(row['passed'] for row in result['results'])} passed")
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
