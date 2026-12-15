"""Offline phishing triage for an authorized mailbox export or synthetic samples.

This is decision support, not a verdict. Authentication-Results and other mail
headers can be forged unless the receiving gateway and header provenance are
known. No links are fetched and no attachments are opened.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit


URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
EXECUTABLE_EXTENSIONS = {".exe", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".scr", ".hta", ".iso"}
URGENCY_RE = re.compile(r"\b(urgent|immediate(?:ly)?|within 24 hours|account suspended|verify now)\b", re.IGNORECASE)


def clean(value: object) -> str:
    """Keep report fields on one line and avoid Markdown control characters."""
    return re.sub(r"[\r\n`|]", " ", str(value)).strip()[:300]


def domain(address: str) -> str:
    parsed = parseaddr(address)[1]
    return parsed.rsplit("@", 1)[-1].lower() if "@" in parsed else ""


def body_text(message) -> str:
    if message.is_multipart():
        parts = [part.get_content() for part in message.walk()
                 if part.get_content_type() == "text/plain" and not part.get_filename()]
        return "\n".join(str(part) for part in parts)
    if message.get_content_type() == "text/plain":
        return str(message.get_content())
    return ""


def analyze(path: Path) -> dict:
    raw = path.read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(raw)
    sender = str(message.get("From", ""))
    reply_to = str(message.get("Reply-To", ""))
    subject = str(message.get("Subject", ""))
    text = body_text(message)
    signals: list[dict] = []

    def add(code: str, points: int, evidence: str) -> None:
        signals.append({"code": code, "points": points, "evidence": clean(evidence)})

    if reply_to and domain(reply_to) and domain(sender) != domain(reply_to):
        add("REPLY_TO_MISMATCH", 2, f"From domain {domain(sender)}; Reply-To domain {domain(reply_to)}")

    auth = " ".join(str(h) for h in message.get_all("Authentication-Results", []))
    for mechanism in ("dmarc", "spf", "dkim"):
        if re.search(rf"\b{mechanism}\s*=\s*fail\b", auth, re.IGNORECASE):
            add(f"{mechanism.upper()}_FAIL_HEADER", 2 if mechanism == "dmarc" else 1,
                f"Authentication-Results contains {mechanism}=fail; verify gateway provenance")

    urls: list[dict] = []
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".,);]")
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        urls.append({"url": url[:300], "host": host[:150]})
        if host.startswith("xn--") or ".xn--" in host:
            add("PUNYCODE_URL", 2, f"URL uses IDN punycode host {host}")
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            add("IP_LITERAL_URL", 2, f"URL uses IP literal host {host}")

    attachments: list[dict] = []
    for part in message.walk():
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        suffix = Path(filename.lower()).suffix
        attachments.append({"name": clean(filename), "sha256": hashlib.sha256(payload).hexdigest(),
                            "bytes": len(payload)})
        if suffix in EXECUTABLE_EXTENSIONS:
            add("EXECUTABLE_ATTACHMENT", 3, f"Attachment {filename} has executable/script extension {suffix}")
        if re.search(r"\.[^.]+\.(exe|js|vbs|scr|bat|cmd)$", filename, re.IGNORECASE):
            add("DOUBLE_EXTENSION", 2, f"Attachment {filename} uses a double extension")

    if URGENCY_RE.search(subject + " " + text):
        add("URGENCY_LANGUAGE", 1, "Subject or body contains urgency language")

    score = sum(s["points"] for s in signals)
    priority = "high" if score >= 5 else "medium" if score >= 2 else "low"
    return {"file": path.name, "sha256": hashlib.sha256(raw).hexdigest(),
            "subject": clean(subject), "from": clean(sender), "reply_to": clean(reply_to),
            "auth_results_present": bool(auth), "urls": urls, "attachments": attachments,
            "signals": signals, "score": score, "priority": priority,
            "disposition": "analyst_review_required"}


def render_case(result: dict) -> str:
    lines = [f"# Mail triage: {clean(result['file'])}", "", f"Priority: **{result['priority']}** (heuristic score {result['score']})",
             "Disposition: analyst review required", "", "## Evidence", "",
             f"- Message SHA-256: `{result['sha256']}`", f"- Subject: {result['subject']}",
             f"- From: {result['from']}", f"- Reply-To: {result['reply_to'] or '(absent)'}"]
    lines.extend(f"- {s['code']}: {s['evidence']}" for s in result["signals"])
    lines += ["", "## URLs and attachments", ""]
    lines.extend(f"- URL host: {clean(u['host'])} (link deliberately not made clickable)" for u in result["urls"])
    lines.extend(f"- Attachment: {a['name']}; {a['bytes']} bytes; SHA-256 `{a['sha256']}`" for a in result["attachments"])
    lines += ["", "## Analyst next steps", "", "1. Verify sender and authentication results in trusted mail gateway logs.",
              "2. Check URL and attachment reputation in approved isolated tools; do not open them from the message.",
              "3. Confirm user exposure and similar messages, then document the final disposition.", "",
              "Headers and heuristics alone do not prove malicious intent. This tool performs no network requests."]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Offline, evidence-linked phishing email triage")
    parser.add_argument("input", type=Path, help=".eml file or directory of .eml files")
    parser.add_argument("--output", type=Path, default=Path("build/mailshield"))
    args = parser.parse_args()
    paths = sorted(args.input.glob("*.eml")) if args.input.is_dir() else [args.input]
    if not paths:
        parser.error("no .eml files found")
    args.output.mkdir(parents=True, exist_ok=True)
    results = [analyze(path) for path in paths]
    (args.output / "triage.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    for index, result in enumerate(results, 1):
        (args.output / f"case-{index:02d}.md").write_text(render_case(result), encoding="utf-8")
    print(f"Triaged {len(results)} messages: " + ", ".join(f"{r['file']}={r['priority']}" for r in results))


if __name__ == "__main__":
    main()
