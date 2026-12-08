"""RSS/Atom adapter for official feeds; HTML challenges are failures."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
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


def parse_feed(
    body: str, feed_url: str, *, include_categories: bool = False
) -> list[dict]:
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
                "feed_body": BeautifulSoup(
                    _text(node, "encoded", "content")
                    or _text(node, "description", "summary"),
                    "html.parser",
                ).get_text(" ", strip=True)[:100000],
            }
        )
        if include_categories:
            entries[-1]["categories"] = [
                child.get("term") or (child.text or "").strip()
                for child in node
                if child.tag.rsplit("}", 1)[-1] == "category"
            ]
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
    settings = manifest.get("collection", {})
    headers = {
        "User-Agent": f"SecLensCollector/2.1 ({slug})",
        "Accept": "application/atom+xml, application/rss+xml, application/xml",
    }
    expired_details = bool(settings.get("detail_selector")) and any(
        time.time() - cached.get("retrieved_at", 0)
        >= settings.get("detail_cache_seconds", 86400)
        for cached in state.get("details", {}).values()
    )
    if state.get("etag") and not expired_details:
        headers["If-None-Match"] = state["etag"]
    if state.get("last_modified") and not expired_details:
        headers["If-Modified-Since"] = state["last_modified"]
    response = requests.get(url, headers=headers, timeout=30)
    if response.status_code == 304:
        logging.info("%s: feed unchanged", slug)
        return
    response.raise_for_status()
    if len(response.content) > 10_000_000:
        raise ValueError("Feed exceeds 10 MB size limit")
    entries = parse_feed(response.text, url)
    if settings.get("require_nonempty") and not entries:
        raise ValueError("Official feed unexpectedly contains no entries")
    if pattern := settings.get("match_pattern"):
        entries = [e for e in entries if re.search(pattern, e["title"], re.I)]
    # Limit initial history, without changing the established feed adapters.
    if settings.get("max_entries"):
        entries = entries[: int(settings["max_entries"])]
    detail_cache = state.setdefault("details", {}) if settings else {}
    items = []
    last_detail_request = None
    for entry in entries:
        body = entry["feed_body"]
        detail_fetched = False
        if selector := settings.get("detail_selector"):
            key = hashlib.sha256(
                json.dumps(entry, sort_keys=True, ensure_ascii=False).encode()
            ).hexdigest()
            cached = detail_cache.get(entry["id"], {})
            if cached.get("key") == key and time.time() - cached.get(
                "retrieved_at", 0
            ) < settings.get("detail_cache_seconds", 86400):
                body = cached["body"]
            else:
                interval = settings.get("detail_interval_seconds", 1)
                if last_detail_request is not None:
                    time.sleep(
                        max(0, interval - (time.monotonic() - last_detail_request))
                    )
                last_detail_request = time.monotonic()
                detail = requests.get(
                    entry["url"],
                    headers={"User-Agent": headers["User-Agent"]},
                    timeout=30,
                )
                detail.raise_for_status()
                if len(detail.content) > 2_000_000:
                    raise ValueError("Official detail exceeds 2 MB limit")
                soup = BeautifulSoup(detail.text, "html.parser")
                content = soup.select_one(selector)
                if content is None:
                    raise ValueError(f"Official detail selector missing: {selector}")
                for node in content.select("script, style, nav"):
                    node.decompose()
                body = content.get_text("\n", strip=True)
                if len(body) < 80:
                    raise ValueError("Official detail is unexpectedly short")
                detail_cache[entry["id"]] = {
                    "key": key,
                    "retrieved_at": time.time(),
                    "body": body,
                }
            detail_fetched = True
        if settings and not body:
            raise ValueError("Official feed entry has no readable content")
        item = build_item(slug, entry, manifest, digest, version)
        if settings:
            item["content"]["body_text"] = body
            item["content"]["summary"] = entry["summary"] or body[:300]
            item["extra"] = {
                "content_scope": "article" if detail_fetched else "feed_summary",
                "detail_fetched": detail_fetched,
            }
            item["labels"] += [
                f"cve:{cve}"
                for cve in sorted(
                    {
                        m.upper()
                        for m in re.findall(
                            r"CVE-\d{4}-\d{4,}", body + " " + entry["title"], re.I
                        )
                    }
                )
            ]
        items.append(item)
    result = push_incremental(slug, items, state=state)
    state["etag"] = response.headers.get("ETag")
    state["last_modified"] = response.headers.get("Last-Modified")
    # Keep fingerprints and article cache for the live feed only.
    ids = {e["id"] for e in entries}
    state["records"] = {k: v for k, v in state.get("records", {}).items() if k in ids}
    if settings:
        state["details"] = {k: v for k, v in detail_cache.items() if k in ids}
    save_state(slug, state)
    logging.info("%s: entries=%s result=%s", slug, len(entries), result)


def build_item(
    slug: str, entry: dict, manifest: dict, digest: str, version: str
) -> dict:
    """Map feed identity without changing existing official-source payloads."""
    e = entry
    return {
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
        "topics": manifest.get("topics", ["security-advisory"]),
        "fetched_at": now_utc_iso(),
    }
