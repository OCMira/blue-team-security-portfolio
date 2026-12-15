"""Execute synthetic KQL cases against Microsoft's public Log Analytics demo API."""

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
ENDPOINT = "https://api.loganalytics.azure.com/v1/workspaces/DEMO_WORKSPACE/query"
EXPECTED = {
    "01_password_spray": {"S02", "S03", "S04", "S05"},
    "02_failures_then_success": {"S02", "S03", "S06"},
    "03_rapid_country_change": {"S01", "S06"},
    "04_legacy_auth_success": {"S07"},
    "05_high_risk_signin": {"S06"},
    "06_encoded_powershell": {"W01"},
    "07_privileged_group_add": {"W03"},
    "08_security_log_clear": {"W05"},
    "09_entra_role_grant": {"A01"},
    "10_auth_method_registration": {"A02"},
}


def execute(query: str) -> tuple[list[str], list[list]]:
    body = json.dumps({"query": query}).encode("utf-8")
    request = urllib.request.Request(
        ENDPOINT,
        data=body,
        headers={"X-Api-Key": "DEMO_KEY", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"HTTP {error.code}: {error.read().decode('utf-8')}") from error
    table = result["tables"][0]
    return [column["name"] for column in table["columns"]], table["rows"]


def evidence(columns: list[str], rows: list[list]) -> set[str]:
    names = set(columns)
    if "Evidence" in names:
        position = columns.index("Evidence")
        return {
            item
            for row in rows
            for item in (
                json.loads(row[position])
                if isinstance(row[position], str)
                else row[position]
            )
        }
    keys = [name for name in ("EventId", "EventRecordId", "Id") if name in names]
    if keys:
        position = columns.index(keys[0])
        found = {str(row[position]) for row in rows}
        if "PreviousEvent" in names:
            position = columns.index("PreviousEvent")
            found |= {str(row[position]) for row in rows}
        return found
    raise ValueError(f"No evidence identifier in {columns}")


def main() -> int:
    fixtures = (ROOT / "fixtures.kql").read_text(encoding="utf-8")
    report = {
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "engine": "Microsoft Azure Monitor public DEMO_WORKSPACE Log Analytics API",
        "data": "Synthetic inline datatable fixtures, not tenant or Sentinel logs",
        "cases": [],
    }
    for path in sorted((ROOT / "queries").glob("*.kql")):
        name = path.stem
        columns, rows = execute(fixtures + "\n" + path.read_text(encoding="utf-8"))
        observed = evidence(columns, rows)
        expected = EXPECTED[name]
        case = {
            "query": path.name,
            "rows": len(rows),
            "expected_evidence": sorted(expected),
            "observed_evidence": sorted(observed),
            "passed": observed == expected,
            "columns": columns,
            "result_rows": rows,
        }
        report["cases"].append(case)
        print(f"{'PASS' if case['passed'] else 'FAIL'} {path.name}: {sorted(observed)}")
    destination = ROOT / "build" / "demo_validation.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {destination}")
    return 0 if all(case["passed"] for case in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
