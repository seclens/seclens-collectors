"""Security news from Joho no Todai's mixed English RSS; no article crawl."""

from __future__ import annotations

import logging
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import now_utc_iso
from shared.vendor_research import PublisherClient, validate_url

SLUG = "joho_todai_security"
DC_CREATOR = "{http://purl.org/dc/elements/1.1/}creator"
logger = logging.getLogger(__name__)
# Deliberately exclude generic AI/Linux/hardware/"leak" signals. Coolant leaks
# and chip export reporting are not information-security incidents.
SECURITY = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[\w-]+|cyber\w*|infosec|security|"
    r"vulnerabilit\w*|exploit\w*|ransomware|malware|phish\w*|backdoor\w*|"
    r"breach\w*|botnet\w*|spyware|zero[- ]day|DDoS|"
    r"prompt[- ]injection|SQL[- ]injection|remote[- ]code[- ]execution|"
    r"denial[- ]of[- ]service|privilege[- ]escalation|buffer[- ]overflow|"
    r"out[- ]of[- ]bounds|memory[- ](?:disclosure|corruption)|"
    r"cryptograph\w*|post[- ]quantum|authentication|authorization|"
    r"unauthorized[- ]access|credential[- ](?:theft|leak\w*)|OpenSSH)\b",
    re.IGNORECASE,
)


def collect(state=None, *, client=None):
    """Fetch and select a complete visible window without writes or secrets."""
    state = state or {}
    manifest, digest, version = load_manifest_for_slug(SLUG)
    if not manifest:
        raise ValueError("Missing Joho no Todai manifest")
    source, cfg = manifest["source"], manifest["collection"]
    confirmed = (
        state.get("manifest_hash") == digest and state.get("window_confirmed") is True
    )
    headers = {"Accept": "application/rss+xml, application/xml"}
    if confirmed:
        for key, header in [
            ("etag", "If-None-Match"),
            ("last_modified", "If-Modified-Since"),
        ]:
            if state.get(key):
                headers[header] = state[key]
    body, final_url, response_headers, status = (client or PublisherClient()).get(
        source["feed_url"], cfg["feed_hosts"], headers=headers, limit=2_000_000
    )
    if status == 304:
        if not confirmed:
            raise ValueError("Unconfirmed RSS window returned HTTP 304")
        return {"items": [], "unchanged": True}
    if status != 200:
        raise ValueError(f"Unexpected RSS status: {status}")
    root = ET.fromstring(body)
    nodes = root.findall("./channel/item")
    if root.tag != "rss" or not nodes:
        raise ValueError("Joho no Todai RSS is empty or has an unexpected format")
    entries = parse_feed(body.decode("utf-8"), final_url)
    items, ids = [], set()
    for entry, node in zip(entries, nodes, strict=True):
        origin = validate_url(entry["url"], cfg["article_hosts"])
        if (
            not urlsplit(origin).path.startswith("/en/")
            or urlsplit(origin).path == "/en/"
        ):
            raise ValueError("RSS entry is outside the English article section")
        if entry["id"] in ids or not entry["published_at"] or not entry["summary"]:
            raise ValueError("RSS identity, publication date or summary is invalid")
        ids.add(entry["id"])
        categories = [
            (n.text or "").strip()
            for n in node.findall("category")
            if (n.text or "").strip()
        ]
        match = SECURITY.search(entry["title"] + "\n" + entry["summary"])
        category_match = bool(
            {v.casefold() for v in categories} & {"security", "cybersecurity"}
        )
        if not match and not category_match:
            continue
        excerpt = entry["summary"][:1200]
        author = (node.findtext(DC_CREATOR) or "").strip()
        items.append(
            {
                "source": {
                    "source_slug": SLUG,
                    "external_id": entry["id"],
                    "origin_url": origin,
                    "manifest": manifest,
                    "manifest_hash": digest,
                    "manifest_version": version,
                },
                "content": {
                    "title": entry["title"],
                    "summary": excerpt,
                    "body_text": excerpt,
                    "published_at": entry["published_at"],
                    "language": "en",
                },
                "extra": {
                    "content_type": "news",
                    "content_scope": "feed_summary",
                    "detail_fetched": False,
                    "publisher": source["publisher"],
                    "authors": [author] if author else [],
                    "discovery_url": final_url,
                    "publisher_categories": categories,
                    "selection_rule": "security-signals-v1",
                    "selection_match": "publisher_category"
                    if category_match
                    else match.group(0),
                },
                "labels": ["technology-news", "security-filtered"],
                "topics": manifest["topics"],
                "fetched_at": now_utc_iso(),
            }
        )
    response_headers = {k.lower(): v for k, v in response_headers.items()}
    return {
        "items": items,
        "unchanged": False,
        "window_count": len(entries),
        "manifest_hash": digest,
        "etag": response_headers.get("etag"),
        "last_modified": response_headers.get("last-modified"),
    }


def main():
    logging.basicConfig(level=logging.INFO)
    state = load_state(SLUG)
    result = collect(state)
    delivery = push_incremental(SLUG, result["items"], state=state)
    if not result["unchanged"]:
        ids = {item["source"]["external_id"] for item in result["items"]}
        state["records"] = {
            k: v for k, v in state.get("records", {}).items() if k in ids
        }
        for key in ("manifest_hash", "etag", "last_modified"):
            state[key] = result[key]
        state["window_confirmed"] = True
        save_state(SLUG, state)
    logger.info("%s: selected=%s delivery=%s", SLUG, len(result["items"]), delivery)
    return delivery


if __name__ == "__main__":
    main()
