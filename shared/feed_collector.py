"""RSS/Atom adapter for official feeds; HTML challenges are failures."""

from __future__ import annotations

import hashlib
import logging
import os
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import now_utc_iso, parse_datetime


def _text(node, *names: str) -> str:
    for child in node:
        if child.tag.rsplit("}", 1)[-1] in names:
            value = "".join(child.itertext()).strip()
            if value:
                return value
    return ""


def parse_feed(body: str, feed_url: str) -> list[dict]:
    root = ET.fromstring(body)
    kind = root.tag.rsplit("}", 1)[-1]
    if kind not in {"rss", "feed", "RDF"}:
        raise ValueError("Expected RSS/Atom, received an unsupported document")
    entries = []
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1] not in {"item", "entry"}:
            continue
        link = _text(node, "link")
        if not link:
            for child in node:
                if (
                    child.tag.rsplit("}", 1)[-1] == "link"
                    and child.get("rel", "alternate") == "alternate"
                ):
                    link = child.get("href", "")
                    break
        link = urljoin(feed_url, link)
        if urlsplit(link).scheme not in {"http", "https"} or len(link) > 1024:
            raise ValueError("Invalid feed entry link")
        identifier = _text(node, "guid", "id") or link
        if len(identifier) > 512:
            identifier = hashlib.sha256(identifier.encode()).hexdigest()
        title = _text(node, "title")
        if not title:
            raise ValueError("Feed entry has no title")
        entries.append(
            {
                "id": identifier,
                "url": link,
                "title": title[:500],
                "summary": BeautifulSoup(
                    _text(node, "description", "summary", "content"), "html.parser"
                ).get_text(" ", strip=True)[:20000],
                "published_at": parse_datetime(
                    _text(node, "pubDate", "published", "date", "updated")
                ),
            }
        )
    return entries


def run_feed(slug: str) -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    manifest, digest, version = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing source manifest")
    url = os.environ.get(slug.upper() + "_FEED_URL", manifest["source"]["feed_url"])
    state = load_state(slug)
    headers = {
        "User-Agent": f"SecLensCollector/2.1 ({slug})",
        "Accept": "application/atom+xml, application/rss+xml, application/xml",
    }
    if state.get("etag"):
        headers["If-None-Match"] = state["etag"]
    if state.get("last_modified"):
        headers["If-Modified-Since"] = state["last_modified"]
    response = requests.get(url, headers=headers, timeout=30)
    if response.status_code == 304:
        logging.info("%s: feed unchanged", slug)
        return
    response.raise_for_status()
    if len(response.content) > 10_000_000:
        raise ValueError("Feed exceeds 10 MB size limit")
    entries = parse_feed(response.text, url)
    items = [
        {
            "source": {
                "source_slug": slug,
                "external_id": e["id"],
                "origin_url": e["url"],
                "manifest": manifest,
                "manifest_hash": digest,
                "manifest_version": version,
            },
            "content": {
                "title": e["title"],
                "summary": e["summary"],
                "published_at": e["published_at"],
                "language": manifest.get("language", "en"),
            },
            "labels": ["official-source"],
            "topics": ["security-advisory"],
            "fetched_at": now_utc_iso(),
        }
        for e in entries
    ]
    result = push_incremental(slug, items, state=state)
    state["etag"] = response.headers.get("ETag")
    state["last_modified"] = response.headers.get("Last-Modified")
    # Keep fingerprints for the live feed, not an unbounded historical catalogue.
    ids = {e["id"] for e in entries}
    state["records"] = {k: v for k, v in state.get("records", {}).items() if k in ids}
    save_state(slug, state)
    logging.info("%s: entries=%s result=%s", slug, len(entries), result)
