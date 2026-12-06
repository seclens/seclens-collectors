"""First-party vendor publications with bounded fetches and acknowledged checkpoints.

No cross-publisher CVE deduplication. RSS candidates are filtered before the
per-run limit, so a large rules feed drains over successive scheduled runs.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date, readable

logger = logging.getLogger(__name__)


class PublisherClient:
    def __init__(self):
        self.session = requests.Session()
        self.last = None

    def get(self, url, hosts, *, headers=None, limit=10_000_000):
        for _ in range(6):
            validate_url(url, hosts)
            if self.last is not None:
                time.sleep(max(0, 1 - (time.monotonic() - self.last)))
            self.last = time.monotonic()
            with self.session.get(
                url,
                stream=True,
                allow_redirects=False,
                timeout=(10, 35),
                headers={
                    "User-Agent": "SecLensCollector/2.6 (+https://seclens.info/)",
                    **(headers or {}),
                },
            ) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    url = urljoin(url, response.headers["Location"])
                    continue
                response.raise_for_status()
                chunks, size = [], 0
                for chunk in response.iter_content(65536):
                    size += len(chunk)
                    if size > limit:
                        raise ValueError("Publisher response exceeds size limit")
                    chunks.append(chunk)
                return (
                    b"".join(chunks),
                    url,
                    dict(response.headers),
                    response.status_code,
                )
        raise ValueError("Too many publisher redirects")


def validate_url(url, hosts):
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or parts.hostname not in hosts
        or parts.username
        or parts.password
        or parts.port not in {None, 80, 443}
    ):
        raise ValueError("URL is outside the configured publisher: " + url)
    return urlunsplit(("https", parts.hostname, parts.path, parts.query, ""))


def allowed(entry, cfg):
    path = urlsplit(entry["url"]).path
    if not re.search(cfg["path_pattern"], path):
        return False
    if cfg.get("exclude_categories") and set(entry.get("categories", [])) & set(
        cfg["exclude_categories"]
    ):
        return False
    if cfg.get("include_categories") and not set(entry.get("categories", [])) & set(
        cfg["include_categories"]
    ):
        return False
    return not (
        cfg.get("exclude_title")
        and re.search(cfg["exclude_title"], entry["title"], re.IGNORECASE)
    )


def parse_candidates(body, feed_url, cfg):
    entries = parse_feed(body, feed_url)
    nodes = [
        n
        for n in ET.fromstring(body).iter()
        if n.tag.rsplit("}", 1)[-1] in {"entry", "item"}
    ]
    if not entries:
        raise ValueError("Vendor feed unexpectedly contains no records")
    result = []
    for entry, node in zip(entries, nodes, strict=True):
        entry["url"] = validate_url(entry["url"], cfg["allowed_hosts"])
        entry["categories"] = [
            n.text or "" for n in node if n.tag.rsplit("}", 1)[-1] == "category"
        ]
        entry["authors"] = [
            " ".join(n.itertext()).strip()
            for n in node
            if n.tag.rsplit("}", 1)[-1] in {"creator", "author"}
        ]
        entry["revision"] = hashlib.sha256(ET.tostring(node)).hexdigest()
        if allowed(entry, cfg):
            if not entry["published_at"] and cfg.get("feed_date_format"):
                value = next(
                    (n.text for n in node if n.tag.rsplit("}", 1)[-1] == "pubDate"), ""
                )
                entry["published_at"] = (
                    datetime.strptime(value, cfg["feed_date_format"])
                    .astimezone(timezone.utc)  # noqa: UP017 - JP02 runs Python 3.10
                    .isoformat()
                )
            if not entry["published_at"]:
                raise ValueError("Vendor feed publication date is invalid")
            result.append(entry)
    return result


def detail(entry, cfg, client):
    body, final_url, _, _ = client.get(
        entry["url"], cfg["allowed_hosts"], limit=2_500_000
    )
    soup = BeautifulSoup(body, "html.parser")
    contents = soup.select(cfg["detail_selector"])
    if not contents:
        raise ValueError("Vendor article content selector missing: " + entry["url"])
    contents = [
        node
        for node in contents
        if not any(parent in contents for parent in node.parents)
    ]
    text = "\n\n".join(readable(node) for node in contents)
    if len(text) < 100:
        raise ValueError("Vendor article content is unexpectedly short")
    canonical = soup.select_one('link[rel="canonical"]')
    url = validate_url(
        urljoin(
            final_url, canonical.get("href", final_url) if canonical else final_url
        ),
        cfg["allowed_hosts"],
    )
    if not re.search(
        cfg.get("canonical_path_pattern", cfg["path_pattern"]), urlsplit(url).path
    ):
        raise ValueError("Canonical URL leaves the publication channel")
    return text, url, soup


def collect(slug, state=None, client=None):
    """Read-only collection. Return staged revisions; never persist or ingest."""
    state = {} if state is None else state
    client = client or PublisherClient()
    manifest, digest, _ = load_manifest_for_slug(slug)
    cfg, source = manifest["collection"], manifest["source"]
    revisions = state.get("entries", {}) if state.get("manifest_hash") == digest else {}
    url = source.get("feed_url") or source["index_url"]
    conditional = {}
    if revisions and not state.get("backlog") and cfg.get("adapter", "feed") == "feed":
        if state.get("etag"):
            conditional["If-None-Match"] = state["etag"]
        if state.get("last_modified"):
            conditional["If-Modified-Since"] = state["last_modified"]
    body, _, headers, status = client.get(
        url, cfg["allowed_hosts"], headers=conditional
    )
    headers = requests.structures.CaseInsensitiveDict(headers)
    if status == 304:
        return {"items": [], "revisions": {}, "unchanged": True, "backlog": False}
    if cfg.get("adapter", "feed") == "index":
        soup = BeautifulSoup(body, "html.parser")
        entries = {}
        for a in soup.select(cfg["link_selector"]):
            link = validate_url(urljoin(url, a["href"]), cfg["allowed_hosts"])
            title = a.get_text(" ", strip=True)
            if title and re.search(cfg["path_pattern"], urlsplit(link).path):
                entries.setdefault(
                    link,
                    {
                        "id": link,
                        "url": link,
                        "title": title,
                        "revision": hashlib.sha256((title + link).encode()).hexdigest(),
                        "authors": [],
                        "categories": [],
                        "published_at": None,
                    },
                )
        entries = list(entries.values())
        if not entries:
            raise ValueError("Vendor publication index unexpectedly empty")
    else:
        entries = parse_candidates(body, url, cfg)
    # Only publisher-local revisions are checkpointed; CVEs never identify articles.
    entries.sort(key=lambda e: (e.get("published_at") or "", e["url"]), reverse=True)
    pending = [e for e in entries if revisions.get(e["url"]) != e["revision"]]
    records, staged = [], {}
    for entry in pending[: cfg["max_entries"]]:
        article_url = entry["url"]
        if cfg.get("detail_selector"):
            text, article_url, soup = detail(entry, cfg, client)
            scope = (
                "official_advisory_article"
                if slug == "splunk_advisories"
                else "original_publisher_article"
            )
            if cfg.get("adapter") == "index":
                heading = soup.select_one("h1")
                entry["title"] = (
                    heading.get_text(" ", strip=True) if heading else entry["title"]
                )
                # Visible editorial date takes precedence over CMS metadata.
                date_node = soup.select_one(cfg["date_selector"])
                entry["published_at"] = (
                    parsed_date(
                        date_node.get("datetime") or date_node.get_text(" ", strip=True)
                    )
                    if date_node
                    else None
                )
                if not entry["published_at"]:
                    raise ValueError("Vendor article publication date missing")
        else:
            text, scope = entry["feed_body"], cfg["content_scope"]
        record = item(
            slug,
            entry["id"],
            article_url,
            entry["title"].strip(),
            text,
            entry["published_at"],
            scope=scope,
            extra={
                "primary_source": True,
                "publisher": source["publisher"],
                "primary_basis": source["primary_basis"],
                "publication_url": article_url,
                "discovery_url": url,
                "authors": entry["authors"],
                "publisher_categories": entry["categories"],
                "content_type": cfg.get("content_type", "research"),
            },
        )
        record["labels"].append("primary-source")
        records.append(record)
        staged[entry["url"]] = entry["revision"]
    return {
        "items": records,
        "revisions": staged,
        "backlog": len(pending) > len(records),
        "eligible": len(entries),
        "excluded_or_unchanged": len(entries) - len(pending),
        "etag": headers.get("ETag"),
        "last_modified": headers.get("Last-Modified"),
        "manifest_hash": digest,
    }


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    result = collect(slug, state)
    # push_incremental verifies accepted + duplicates before persisting each batch.
    delivery = push_incremental(slug, result["items"], state=state)
    if not result.get("unchanged"):
        if state.get("manifest_hash") != result["manifest_hash"]:
            state["entries"] = {}
        state.setdefault("entries", {}).update(result["revisions"])
        for key in ("backlog", "etag", "last_modified", "manifest_hash"):
            state[key] = result[key]
        save_state(slug, state)
    logger.info(
        "%s: records=%s eligible=%s backlog=%s result=%s",
        slug,
        len(result["items"]),
        result.get("eligible"),
        result["backlog"],
        delivery,
    )
    return delivery
