"""Run four documented hunt hypotheses over existing synthetic portfolio data."""

import csv
import hashlib
import json
import sqlite3
from pathlib import Path


ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent
SOURCES = {
    "case_cloud": REPO / "caseweaver-incident-capstone" / "samples" / "synthetic_events.jsonl",
    "endpoint": REPO / "endpoint-investigation-lab" / "samples" / "synthetic_endpoint.jsonl",
    "identity": REPO / "entra-identity-investigation" / "samples" / "synthetic_identity.jsonl",
    "packet": REPO / "network-traffic-investigation" / "build" / "packet_evidence.csv",
}
HYPOTHESES = {
    "H01_cloud_sequence": {
        "question": "Did key creation, administrator policy attachment, and logging stop occur for one user within 30 minutes?",
        "expected_evidence": ["C-001", "C-002", "C-003"],
        "expected_rows": 1,
        "pivot": "Check actual key use, actor session, policy target, alternate CloudTrail delivery, and change approval.",
    },
    "H02_endpoint_persistence": {
        "question": "Did one encoded PowerShell process create a task and make an outbound connection within 30 minutes?",
        "expected_evidence": ["B02", "B03", "B04"],
        "expected_rows": 1,
        "pivot": "Inspect command content, binary hash, process ancestry, task action, and destination context.",
    },
    "H03_risky_consent": {
        "question": "Did an account grant app consent within an hour of a high-risk successful sign-in?",
        "expected_evidence": ["S06", "A03"],
        "expected_rows": 1,
        "pivot": "Inspect app publisher, service principal, scopes, user confirmation, and token usage.",
    },
    "H04_dns_tunnel_negative": {
        "question": "Does the 30-packet lab capture show at least five distinct DNS names of 50 or more characters from one client?",
        "expected_evidence": [],
        "expected_rows": 0,
        "pivot": "Review longer captures, DNS-over-HTTPS, query entropy, and endpoint DNS telemetry before excluding tunneling.",
    },
}


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def database() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript("""
        CREATE TABLE case_cloud (id TEXT, time TEXT, user TEXT, kind TEXT, approved INTEGER);
        CREATE TABLE endpoint (id TEXT, time TEXT, scenario TEXT, host TEXT, type TEXT, process_guid TEXT, process_name TEXT, command_line TEXT, approved INTEGER);
        CREATE TABLE identity (id TEXT, time TEXT, source TEXT, identity TEXT, result TEXT, risk TEXT, activity TEXT, actor TEXT, target TEXT, approved INTEGER);
        CREATE TABLE packet (frame TEXT, time_epoch TEXT, source_ip TEXT, dns_name TEXT);
    """)
    for row in jsonl(SOURCES["case_cloud"]):
        if row["source"] == "cloud":
            connection.execute("INSERT INTO case_cloud VALUES (?,?,?,?,?)", (row["id"], row["timestamp"], row["user"], row["kind"], int(row["details"].get("approved_change", False))))
    for row in jsonl(SOURCES["endpoint"]):
        connection.execute("INSERT INTO endpoint VALUES (?,?,?,?,?,?,?,?,?)", (row["id"], row["time"], row["scenario"], row["host"], row["type"], row["process_guid"], row.get("process_name", ""), row.get("command_line", ""), int(bool(row.get("approved_change")))))
    for row in jsonl(SOURCES["identity"]):
        connection.execute("INSERT INTO identity VALUES (?,?,?,?,?,?,?,?,?,?)", (row["id"], row["time"], row["source"], row["identity"], row["result"], row.get("risk", ""), row.get("activity", ""), row.get("actor", ""), row.get("target", ""), int(bool(row.get("details", {}).get("approved_change")))))
    with SOURCES["packet"].open(encoding="utf-8-sig", newline="") as source:
        for row in csv.DictReader(source):
            connection.execute("INSERT INTO packet VALUES (?,?,?,?)", (row["frame.number"], row["frame.time_epoch"], row["ip.src"], row["dns.qry.name"]))
    return connection


def run_hunts(connection: sqlite3.Connection, queries: Path = ROOT / "queries") -> dict:
    results = []
    for name, hypothesis in HYPOTHESES.items():
        sql = (queries / f"{name}.sql").read_text(encoding="utf-8")
        rows = [dict(row) for row in connection.execute(sql)]
        evidence = sorted({value for row in rows for key, value in row.items() if key.endswith("_event")})
        expected = sorted(hypothesis["expected_evidence"])
        results.append({
            "id": name,
            "question": hypothesis["question"],
            "query_file": f"queries/{name}.sql",
            "row_count": len(rows),
            "rows": rows,
            "evidence": evidence,
            "expected_evidence": expected,
            "passed": evidence == expected and len(rows) == hypothesis["expected_rows"],
            "pivot": hypothesis["pivot"],
            "interpretation": "No matching rows in this small capture; absence is limited to the inspected packets." if not rows else "Correlated review lead; the joined records do not prove causality or malicious intent.",
        })
    return {
        "scope": "Four SQL hypotheses over synthetic portfolio sources; no live hunt or production SIEM",
        "source_sha256": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in SOURCES.items()},
        "results": results,
        "passed": all(row["passed"] for row in results),
    }


def notebook(result: dict) -> str:
    lines = [
        "# Threat-hunting notebook — synthetic portfolio data",
        "",
        "Four hypotheses were executed as SQLite queries against normalized copies of existing portfolio fixtures. Query files and source hashes make each result reproducible. These are lab leads, not findings from a live hunt.",
        "",
    ]
    for hunt in result["results"]:
        lines.extend([
            f"## {hunt['id']}",
            "",
            f"**Hypothesis:** {hunt['question']}",
            f"**Query:** [`{hunt['query_file']}`](../{hunt['query_file']}).",
            f"**Rows:** {hunt['row_count']}. **Evidence:** {', '.join(hunt['evidence']) or 'none'}.",
            f"**Interpretation:** {hunt['interpretation']}",
            f"**Next pivot:** {hunt['pivot']}",
            "",
        ])
        if hunt["rows"]:
            columns = list(hunt["rows"][0])
            lines.append("| " + " | ".join(columns) + " |")
            lines.append("| " + " | ".join("---" for _ in columns) + " |")
            for row in hunt["rows"]:
                lines.append("| " + " | ".join(str(row[column]) for column in columns) + " |")
            lines.append("")
    lines.extend([
        "## Limits",
        "",
        "The cloud and endpoint joins use synthetic identity/process keys and short windows. Approved-change flags are fixture assumptions. The DNS negative hunt uses a simple long-name count, which misses many tunneling patterns and cannot examine encrypted DNS. Source data is sparse, so none of these result counts estimates real detection quality. A live hunt would need authorized telemetry, timestamps/coverage checks, and analyst validation.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    result = run_hunts(database())
    build = ROOT / "build" / "demo"
    build.mkdir(parents=True, exist_ok=True)
    (build / "hunt_results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (build / "hunt_notebook.md").write_text(notebook(result), encoding="utf-8")
    print(f"{len(result['results'])} hunts; {sum(row['passed'] for row in result['results'])} expected results; {sum(row['row_count'] == 0 for row in result['results'])} negative hunt")
    if not result["passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
