"""Recovery feeds preserve scope, dates and acknowledged checkpoints."""

import copy

import pytest

from shared import expansion_remaining as module
from shared.manifest import load_manifest_for_slug

SLUG = "incibe_vulnerability_database"
URL = "https://www.incibe.es/feed/vulnerabilities"
FEED = """<rss version="2.0"><channel><item>
<guid>CVE-2026-12345</guid><title>CVE-2026-12345</title>
<link>https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades/cve-2026-12345</link>
<pubDate>Sun, 06 Dec 2026 08:18:37 +0000</pubDate>
<description><![CDATA[<p>The affected official product permits authentication bypass. Upgrade to the corrected release.</p>]]></description>
</item></channel></rss>"""


def config():
    return copy.deepcopy(load_manifest_for_slug(SLUG)[0]["collection"])


def test_official_database_feed_preserves_body_date_url_and_scope():
    record = module.normalize_feed(SLUG, FEED, URL, config())[0]
    assert record["content"]["published_at"] == "2026-12-06T08:18:37+00:00"
    assert record["content"]["language"] == "es"
    assert "authentication bypass" in record["content"]["body_text"]
    assert record["source"]["origin_url"].endswith("cve-2026-12345")
    assert record["extra"]["detail_fetched"] is False
    assert record["extra"]["content_scope"] == "official_vulnerability_database_feed"


def test_empty_or_challenge_feed_never_counts_as_success():
    with pytest.raises(ValueError):
        module.normalize_feed(SLUG, "<html>Client challenge</html>", URL, config())
    with pytest.raises(ValueError, match="no entries"):
        module.normalize_feed(SLUG, "<rss><channel/></rss>", URL, config())


def test_feed_link_cannot_escape_publisher():
    hostile = FEED.replace(
        "https://www.incibe.es/incibe-cert/", "https://evil.example/incibe-cert/"
    )
    with pytest.raises(ValueError, match="outside"):
        module.normalize_feed(SLUG, hostile, URL, config())


def test_missing_published_date_stays_null_and_stable():
    feed = FEED.replace("<pubDate>Sun, 06 Dec 2026 08:18:37 +0000</pubDate>", "")
    first = module.normalize_feed(SLUG, feed, URL, config())[0]
    second = module.normalize_feed(SLUG, feed, URL, config())[0]
    assert first["content"]["published_at"] is None
    assert first["extra"]["date_unavailable"] is True
    assert first["content"] == second["content"]


def test_delivery_failure_never_saves_checkpoint(monkeypatch):
    class Client:
        def get(self, *args, **kwargs):
            return FEED, URL, {}, 200

    monkeypatch.setattr(module, "PublisherClient", Client)
    monkeypatch.setattr(module, "load_state", lambda slug: {})
    monkeypatch.setattr(
        module,
        "push_incremental",
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("No acknowledgement")),
    )
    saved = []
    monkeypatch.setattr(module, "save_state", lambda *args: saved.append(args))
    with pytest.raises(RuntimeError, match="acknowledgement"):
        module.run()
    assert saved == []
