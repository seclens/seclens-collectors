"""Public official alternatives found while recovering blocked candidates."""

from __future__ import annotations

import logging
import re

from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item
from shared.vendor_research import PublisherClient, validate_url

logger = logging.getLogger(__name__)


def normalize_feed(slug, document, feed_url, config):
    """Keep publisher-provided feed text, without claiming detail retrieval."""
    rows = parse_feed(document, feed_url)
    if not rows:
        raise ValueError("Official vulnerability feed has no entries")
    records = []
    for row in rows[: config.get("max_entries", 10)]:
        validate_url(row["url"], config["allowed_hosts"])
        if not re.fullmatch(config["path_pattern"], row["url"]):
            raise ValueError("Unexpected official vulnerability entry path")
        records.append(
            item(
                slug,
                row["id"],
                row["url"],
                row["title"],
                row["feed_body"],
                row["published_at"],
                scope="official_vulnerability_database_feed",
                extra={
                    "feed_url": feed_url,
                    "detail_fetched": False,
                    "date_unavailable": row["published_at"] is None,
                    "originality_note": "Publisher-operated vulnerability database; entries may reference external disclosures",
                },
            )
        )
    return records


def run(slug="incibe_vulnerability_database"):
    manifest, _, _ = load_manifest_for_slug(slug)
    config = manifest["collection"]
    url = manifest["source"]["feed_url"]
    document, final_url, _, _ = PublisherClient().get(
        url,
        config["allowed_hosts"],
        headers={"Accept": "application/rss+xml, application/xml"},
        limit=2_000_000,
    )
    records = normalize_feed(slug, document, final_url, config)
    state = load_state(slug)
    result = push_incremental(slug, records, state=state)
    save_state(slug, state)
    logger.info("%s: %s records, %s", slug, len(records), result)
