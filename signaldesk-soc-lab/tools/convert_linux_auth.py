"""Convert common sshd auth.log lines to SignalDesk JSONL.

Usage: python tools/convert_linux_auth.py --input auth.log --output auth.jsonl --year 2026
The year and UTC offset are supplied by the analyst because syslog lines omit them.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path


LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+\S+\s+for\s+(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)


def convert_line(line: str, line_number: int, year: int, offset_hours: int = 0) -> dict | None:
    match = LINE.search(line)
    if not match:
        return None
    data = match.groupdict()
    local = datetime.strptime(f"{year} {data['month']} {data['day']} {data['time']}", "%Y %b %d %H:%M:%S")
    local = local.replace(tzinfo=timezone(timedelta(hours=offset_hours)))
    return {
        "id": f"linux-{data['host']}-{line_number}",
        "timestamp": local.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "linux_auth",
        "host": data["host"],
        "event_type": "auth_failure" if data["result"] == "Failed" else "auth_success",
        "user": data["user"],
        "src_ip": data["ip"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert sshd auth.log entries to SignalDesk JSONL")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--year", type=int, required=True)
    parser.add_argument("--offset-hours", type=int, default=0, help="Source log's UTC offset")
    args = parser.parse_args()
    if not -12 <= args.offset_hours <= 14:
        parser.error("--offset-hours must be between -12 and +14")
    converted = []
    for number, line in enumerate(args.input.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        event = convert_line(line, number, args.year, args.offset_hours)
        if event:
            converted.append(event)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("".join(json.dumps(event) + "\n" for event in converted), encoding="utf-8")
    print(f"Converted {len(converted)} sshd events to {args.output}")


if __name__ == "__main__":
    main()
