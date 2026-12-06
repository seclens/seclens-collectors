"""Recovered first-party international sources from expansion batch A.

Public feed/HTML contracts reuse the existing batch-A adapter. Barracuda's AEM
extensionless aliases can return 404 while the public .html document works.
Catalog-only fallbacks are explicit metadata, never presented as full articles.
"""

import logging
import re
import time
from datetime import datetime, timedelta, timezone

import requests

from shared import expansion_batch_a as base
from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item
from shared.vendor_research import PublisherClient

logger = logging.getLogger(__name__)
UTC = timezone(timedelta(0))


def barracuda_article(entry, cfg, client):
    """Retry two transient gateway failures without treating them as HTML."""
    for attempt in range(3):
        try:
            return base.article(entry, cfg, client)
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status not in {502, 503} or attempt == 2:
                raise
            logger.warning(
                "Barracuda transient HTTP%s; retrying article %s", status, entry["url"]
            )
            time.sleep(attempt + 1)


def collect_barracuda(slug, client=None, limit=None):
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    client = client or PublisherClient()
    index = manifest["source"]["index_url"]
    body, _ = base.read(client, index, cfg)
    entries = base.html_candidates(body, index, cfg)
    records = []
    for original in entries[: limit or cfg.get("max_entries", 5)]:
        entry = dict(original)
        detail_error, alias = None, None
        try:
            text, published = barracuda_article(entry, cfg, client)
        except requests.HTTPError as exc:
            if exc.response is None or exc.response.status_code not in {404, 502, 503}:
                raise
            alternate = {**entry, "url": entry["url"] + ".html"}
            try:
                text, published = barracuda_article(alternate, cfg, client)
                entry = alternate
                alias = original["url"]
            except requests.HTTPError as alternate_error:
                if (
                    alternate_error.response is None
                    or alternate_error.response.status_code not in {404, 502, 503}
                ):
                    raise
                detail_error = (
                    f"HTTP {exc.response.status_code} on official catalog URL; "
                    f"HTTP {alternate_error.response.status_code} on public .html alias "
                    "after bounded gateway retries"
                )
                published = entry.get("published_at")
                text = (
                    "Official Barracuda security advisory catalog entry.\nTitle: "
                    + entry["title"]
                    + "\nPublished: "
                    + str(published or "not provided")
                    + "\nOriginal URL: "
                    + original["url"]
                    + "\nArticle fetch deferred: "
                    + detail_error
                )
                logger.warning("%s: article deferred: %s", slug, original["url"])
        extra = {
            "publisher": manifest["source"]["publisher"],
            "content_type": "security-advisory",
            "primary_source": True,
            "catalog_url": index,
            "catalog_origin_url": original["url"],
            "detail_fetched": detail_error is None,
            "article_fetch_error": detail_error,
            "resolved_public_alias": bool(alias),
        }
        records.append(
            item(
                slug,
                original["url"],
                entry["url"],
                entry["title"],
                text,
                published,
                scope="official_advisory_catalog_metadata"
                if detail_error
                else "official_security_advisory",
                extra=extra,
            )
        )
    return records


def collect_dlink(slug, client=None, limit=None):
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    client = client or PublisherClient()
    index = manifest["source"]["index_url"]
    body, _ = base.read(client, index, cfg)
    records = []
    for entry in base.html_candidates(body, index, cfg)[
        : limit or cfg.get("max_entries", 5)
    ]:
        text, _ = base.article(entry, cfg, client)
        flat = " ".join(text.split())
        match = re.search(
            r"Published on:\s*(\d{1,2} [A-Za-z]+ \d{4})(?: (\d{1,2}:\d{2}) GMT)?", flat
        )
        published = None
        if match:
            stamp = match.group(1) + (" " + match.group(2) if match.group(2) else "")
            fmt = "%d %B %Y %H:%M" if match.group(2) else "%d %B %Y"
            published = datetime.strptime(stamp, fmt).replace(tzinfo=UTC).isoformat()
        records.append(
            item(
                slug,
                entry["url"],
                entry["url"],
                entry["title"],
                text,
                published,
                scope="official_security_advisory",
                extra={
                    "publisher": "D-Link",
                    "primary_source": True,
                    "content_type": "security-advisory",
                    "detail_fetched": True,
                },
            )
        )
    return records


def collect(slug, client=None, limit=None):
    if slug == "dlink_security":
        return collect_dlink(slug, client, limit)
    if slug == "barracuda_security":
        return collect_barracuda(slug, client, limit)
    return base.collect(slug, client=client, limit=limit)


def run(slug):
    logging.basicConfig(level=logging.INFO)
    records = collect(slug)
    state = load_state(slug)
    receipt = push_incremental(slug, records, state=state)
    # Persist the unresolved article ledger only after complete acknowledgement.
    state["article_access_issues"] = {
        r["source"]["external_id"]: r["extra"]["article_fetch_error"]
        for r in records
        if r["extra"].get("article_fetch_error")
    }
    save_state(slug, state)
    logger.info(
        "%s: records=%d article_access_issues=%s result=%s",
        slug,
        len(records),
        state["article_access_issues"],
        receipt,
    )
    return receipt
