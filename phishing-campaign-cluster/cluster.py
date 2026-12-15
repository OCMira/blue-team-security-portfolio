"""Offline, evidence-linked clustering of synthetic phishing message metadata."""

import json
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent


def utc_time(value: str) -> str:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp needs a timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def domain(address: str) -> str:
    email = parseaddr(address)[1]
    return email.rsplit("@", 1)[-1].lower() if "@" in email else ""


def features(message: dict) -> dict[str, set[str]]:
    reply = domain(message.get("reply_to", ""))
    hosts = set()
    for url in message.get("urls", []):
        parsed = urlsplit(url)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            hosts.add(parsed.hostname.lower().rstrip("."))
    hashes = {item["sha256"].lower() for item in message.get("attachments", []) if item.get("sha256")}
    return {"reply_to_domain": {reply} if reply else set(), "url_host": hosts, "attachment_sha256": hashes}


def load(path: Path) -> list[dict]:
    messages = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    ids = [item["message_id"] for item in messages]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate message_id")
    for item in messages:
        item["time_utc"] = utc_time(item["time_utc"])
        if not isinstance(item.get("urls", []), list) or not isinstance(item.get("attachments", []), list):
            raise ValueError("urls and attachments must be lists")
        for attachment in item.get("attachments", []):
            digest = attachment.get("sha256", "")
            if len(digest) != 64 or any(char not in "0123456789abcdefABCDEF" for char in digest):
                raise ValueError("attachment sha256 must be 64 hex characters")
    return sorted(messages, key=lambda item: (item["time_utc"], item["message_id"]))


def shared_indicators(left: dict, right: dict) -> dict[str, list[str]]:
    a, b = features(left), features(right)
    return {category: sorted(a[category] & b[category]) for category in a if a[category] & b[category]}


def build_clusters(messages: list[dict]) -> dict:
    by_id = {item["message_id"]: item for item in messages}
    if len(by_id) != len(messages):
        raise ValueError("duplicate message_id")
    parents = {item["message_id"]: item["message_id"] for item in messages}

    def root(value: str) -> str:
        while parents[value] != value:
            parents[value] = parents[parents[value]]
            value = parents[value]
        return value

    edges = []
    for i, left in enumerate(messages):
        for right in messages[i + 1:]:
            shared = shared_indicators(left, right)
            if len(shared) < 2:
                continue
            edges.append({"left": left["message_id"], "right": right["message_id"], "shared": shared})
            parents[root(right["message_id"])] = root(left["message_id"])

    components: dict[str, list[str]] = {}
    for item in messages:
        components.setdefault(root(item["message_id"]), []).append(item["message_id"])
    grouped = [ids for ids in components.values() if len(ids) > 1]
    grouped.sort(key=lambda ids: (by_id[ids[0]]["time_utc"], ids[0]))
    clusters = []
    for number, ids in enumerate(grouped, 1):
        selected = [by_id[value] for value in ids]
        edge_list = [edge for edge in edges if edge["left"] in ids and edge["right"] in ids]
        clusters.append({"cluster_id": f"CL-{number:02d}", "message_ids": ids,
                         "first_utc": selected[0]["time_utc"], "last_utc": selected[-1]["time_utc"],
                         "edges": edge_list})
    grouped_ids = {value for cluster in clusters for value in cluster["message_ids"]}
    return {"scope": "Synthetic message metadata; clusters are triage leads only",
            "messages_reviewed": len(messages), "clusters": clusters,
            "unclustered_ids": [item["message_id"] for item in messages if item["message_id"] not in grouped_ids]}


def case_report(messages: list[dict], result: dict) -> str:
    by_id = {item["message_id"]: item for item in messages}
    lines = ["# Phishing campaign cluster analysis", "", "Synthetic message metadata only. Shared indicators suggest review groups; they do not establish a common actor or malicious intent.", "",
             f"- Messages reviewed: {result['messages_reviewed']}", f"- Multi-message review groups: {len(result['clusters'])}",
             f"- Unclustered controls: {len(result['unclustered_ids'])}", ""]
    for cluster in result["clusters"]:
        lines += [f"## {cluster['cluster_id']}: {', '.join(cluster['message_ids'])}", "",
                  f"Window: {cluster['first_utc']} to {cluster['last_utc']}", "",
                  "| Time (UTC) | Message | Subject | From | Reply-To | Authentication header | URL hosts | Attachments |",
                  "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for message_id in cluster["message_ids"]:
            item = by_id[message_id]
            data = features(item)
            lines.append(f"| {item['time_utc']} | {message_id} | {item['subject']} | {item['from']} | {item['reply_to']} | {item.get('authentication_results', 'unknown')} | {', '.join(sorted(data['url_host'])) or 'none'} | {', '.join(a['name'] for a in item.get('attachments', [])) or 'none'} |")
        lines += ["", "### Shared evidence", ""]
        for edge in cluster["edges"]:
            indicators = "; ".join(f"{key}: {', '.join(values)}" for key, values in edge["shared"].items())
            lines.append(f"- {edge['left']} ↔ {edge['right']}: {indicators}")
        lines += ["", "**Next checks:** compare trusted gateway authentication results, original headers, URL destinations in an approved sandbox, attachment hashes, recipient exposure, and user reports. Preserve original emails before containment.", ""]
    lines += ["## Unclustered messages", "", ", ".join(result["unclustered_ids"]) or "none", "",
              "## Limits", "", "The two-category rule avoids linking messages on one common host alone. It can still merge unrelated messages that share two indicators or miss a campaign that rotates infrastructure. Header values can be forged. These fixture hashes are synthetic labels, not malware indicators. No URLs are visited and no attachments are opened.", ""]
    return "\n".join(lines)


def main() -> None:
    messages = load(ROOT / "samples" / "synthetic_messages.jsonl")
    result = build_clusters(messages)
    output = ROOT / "build" / "demo"
    output.mkdir(parents=True, exist_ok=True)
    (output / "clusters.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    (output / "case.md").write_text(case_report(messages, result), encoding="utf-8")
    print(f"Reviewed {len(messages)} messages; {len(result['clusters'])} clusters; {len(result['unclustered_ids'])} unclustered")


if __name__ == "__main__":
    main()
