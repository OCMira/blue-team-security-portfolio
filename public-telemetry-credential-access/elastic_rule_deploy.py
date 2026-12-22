"""Deploy the reviewed EQL rule to a localhost-only Kibana lab."""

import argparse
import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from elastic_lab import INDEX, QUERY


ROOT = Path(__file__).resolve().parent
RULE = ROOT / "elastic_rule.json"


def call(endpoint: str, auth: str, method: str, path: str, body=None) -> dict:
    # Kibana requires an anti-CSRF header for mutations. Keep the same strict
    # loopback, no-proxy, no-redirect transport used by the EQL validation.
    from elastic_lab import NoLabRedirects, local_endpoint
    endpoint = local_endpoint(endpoint)
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("expected a relative local API path")
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(endpoint + path, data=data, method=method,
        headers={"Authorization": auth, "Content-Type": "application/json", "kbn-xsrf": "soc-local-lab"})
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoLabRedirects())
        with opener.open(req, timeout=45) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:2000]
        raise RuntimeError(f"Kibana HTTP {exc.code}: {detail}") from None


def validate_rule(actual: dict, expected: dict) -> None:
    for field in ("rule_id", "type", "language", "query", "index", "interval", "from", "enabled"):
        if actual.get(field) != expected[field]:
            raise ValueError(f"deployed rule differs from the reviewed definition: {field}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials-file", type=Path, required=True)
    parser.add_argument("--endpoint", default="http://127.0.0.1:5601")
    args = parser.parse_args()
    from elastic_lab import local_endpoint
    try:
        args.endpoint = local_endpoint(args.endpoint)
    except ValueError as exc:
        parser.error(str(exc))
    password = json.loads(args.credentials_file.read_text(encoding="utf-8"))["elastic"]
    auth = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()
    rule = json.loads(RULE.read_text(encoding="utf-8"))
    if rule["query"] != QUERY or rule["index"] != [INDEX]:
        raise ValueError("rule differs from the executed EQL validation")
    rule_path = "/api/detection_engine/rules"
    identifier = urllib.parse.quote(rule["rule_id"])
    try:
        created = call(args.endpoint, auth, "GET", rule_path + f"?rule_id={identifier}")
        action = "already existed"
    except RuntimeError as exc:
        if "HTTP 404" not in str(exc):
            raise
        created = call(args.endpoint, auth, "POST", rule_path, rule)
        action = "created"
    validate_rule(created, rule)
    version = call(args.endpoint, auth, "GET", "/api/status")["version"]["number"]
    result = {"observed_at_utc": datetime.now(timezone.utc).isoformat(),
              "engine": f"Kibana {version} Elastic Security detection engine",
              "action": action, "rule_id": created["rule_id"],
              "rule_uuid": created.get("id"), "rule_type": created["type"],
              "enabled": created.get("enabled"), "query_matches_eql_validation": True,
              "alert_validation_performed": False,
              "alert_observed": None}
    target = ROOT / "build" / "elastic_lab"
    target.mkdir(parents=True, exist_ok=True)
    (target / "rule_deployment.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Kibana EQL rule {action}; enabled={result['enabled']}; id={result['rule_id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
