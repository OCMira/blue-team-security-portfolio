"""CLI for generating, analyzing and validating SOC lab telemetry."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .detect import detect
from .fixtures import build_fixture
from .model import validate_event
from .report import evaluate, write_reports


def _write_jsonl(path: Path, events: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(event, sort_keys=True) + "\n" for event in events), encoding="utf-8")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    events = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                validate_event(event)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
            events.append(event)
    return events


def _load_json(path: Path | None, default: Any) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path else default


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SignalDesk SOC portfolio lab")
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="Generate fixture and evidence reports")
    demo.add_argument("--output", type=Path, default=Path("build/demo"))
    analyze = sub.add_parser("analyze", help="Analyze normalized JSONL events")
    analyze.add_argument("--input", type=Path, required=True)
    analyze.add_argument("--config", type=Path)
    analyze.add_argument("--labels", type=Path, help="Optional synthetic ground truth for evaluation")
    analyze.add_argument("--output", type=Path, default=Path("build/analysis"))
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            events, labels, config = build_fixture()
            args.output.mkdir(parents=True, exist_ok=True)
            _write_jsonl(args.output / "events.jsonl", events)
            (args.output / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")
            (args.output / "config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        else:
            events = _read_jsonl(args.input)
            config = _load_json(args.config, {})
            labels = _load_json(args.labels, None)
        alerts = detect(events, config)
        metrics = evaluate(alerts, labels) if labels is not None else None
        write_reports(args.output, events, alerts, metrics)
        print(f"Analyzed {len(events)} events; wrote {len(alerts)} alerts to {args.output}")
        if metrics:
            print(f"Fixture precision={metrics['precision']:.2f}, recall={metrics['recall']:.2f}")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
