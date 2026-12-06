"""Collect Haowai's cybersecurity RSS with publisher and platform provenance."""

from __future__ import annotations

import logging
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import now_utc_iso
from shared.vendor_research import PublisherClient, validate_url

SLUG = "haowai_cybersecurity"
DC_CREATOR = "{http://purl.org/dc/elements/1.1/}creator"
logger = logging.getLogger(__name__)


def collect(state=None, *, client=None):
    """Read a feed without loading credentials, saving state or posting data."""
    state = state or {}
    manifest, digest, version = load_manifest_for_slug(SLUG)
    if not manifest:
        raise ValueError("Missing Haowai source manifest")
    source = manifest["source"]
    cfg = manifest["collection"]
    url = source["feed_url"]
    same_manifest = state.get("manifest_hash") == digest
    headers = {"Accept": "application/rss+xml, application/xml"}
    if same_manifest and state.get("records"):
        if state.get("etag"):
            headers["If-None-Match"] = state["etag"]
        if state.get("last_modified"):
            headers["If-Modified-Since"] = state["last_modified"]
    body, final_url, response_headers, status = (client or PublisherClient()).get(
        url, cfg["feed_hosts"], headers=headers, limit=2_000_000
    )
    if status == 304:
        if not same_manifest or not state.get("records"):
            raise ValueError("Unconfirmed feed window returned HTTP 304")
        return {"items": [], "unchanged": True}
    if status != 200:
        raise ValueError(f"Unexpected Haowai RSS status: {status}")
    root = ET.fromstring(body)
    nodes = root.findall("./channel/item")
    if root.tag != "rss" or not nodes:
        raise ValueError("Haowai RSS is empty or has an unexpected format")
    entries = parse_feed(body.decode("utf-8"), final_url)
    if len(entries) != len(nodes):
        raise ValueError("Haowai RSS item metadata is inconsistent")
    items, ids = [], set()
    for entry, node in zip(entries, nodes):
        if entry["id"] in ids:
            raise ValueError("Haowai RSS repeats an article identity")
        if not entry["published_at"]:
            raise ValueError("Haowai article publication date is missing")
        ids.add(entry["id"])
        origin_url = validate_url(entry["url"], cfg["article_hosts"])
        author = (node.findtext(DC_CREATOR) or "").strip()
        items.append(
            {
                "source": {
                    "source_slug": SLUG,
                    "external_id": entry["id"],
                    "origin_url": origin_url,
                    "manifest": manifest,
                    "manifest_hash": digest,
                    "manifest_version": version,
                },
                "content": {
                    "title": entry["title"],
                    "summary": entry["summary"],
                    "body_text": entry["feed_body"],
                    "published_at": entry["published_at"],
                    "language": "zh-CN",
                },
                "extra": {
                    "content_type": "news",
                    "content_scope": "platform_feed_summary",
                    "feed_provider": source["publisher"],
                    "discovery_url": final_url,
                    "original_publisher": author,
                    "authors": [author] if author else [],
                    "publisher_categories": [
                        (n.text or "").strip()
                        for n in node.findall("category")
                        if (n.text or "").strip()
                    ],
                    "detail_fetched": False,
                },
                "labels": ["wechat", "platform-feed"],
                "topics": manifest["topics"],
                "fetched_at": now_utc_iso(),
            }
        )
    response_headers = {k.lower(): v for k, v in response_headers.items()}
    return {
        "items": items,
        "unchanged": False,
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
        save_state(SLUG, state)
    logger.info("%s: feed_items=%s delivery=%s", SLUG, len(result["items"]), delivery)
    return delivery


if __name__ == "__main__":
    main()
