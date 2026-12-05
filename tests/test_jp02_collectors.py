from types import SimpleNamespace
import json
import xml.etree.ElementTree as ET

import pytest
import requests

from shared import delivery, feed_collector
from shared.manifest import load_manifest_for_slug


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://example.test")
    monkeypatch.setenv("SECLENS_TOKEN", "not-a-real-token")
    return tmp_path


def response(text="", result=None, headers=None):
    return SimpleNamespace(
        status_code=200,
        content=text.encode(),
        text=text,
        headers=headers or {},
        raise_for_status=lambda: None,
        json=lambda: result,
    )


FEED = """<rss><channel><item><guid>one</guid><title>Security notice</title>
<link>https://example.test/one</link><description>Summary for CVE-2026-12345.</description>
<pubDate>Fri, 04 Dec 2026 00:00:00 GMT</pubDate></item></channel></rss>"""
ARTICLE = (
    '<div id="mainarea"><div id="leftarea"><article><pre>'
    + ("Official vulnerability mitigation CVE-2026-12345. " * 8)
    + "</pre></article></div></div>"
)
NEW_SOURCES = [
    "jvn_vulnerability",
    "jpcert_alerts",
    "debian_security",
    "cert_eu_advisories",
    "cisa_advisories",
]


@pytest.mark.parametrize("slug", NEW_SOURCES)
def test_new_feed_ingests_once_and_caches_required_articles(runtime, monkeypatch, slug):
    manifest, _, _ = load_manifest_for_slug(slug)
    gets = []
    posts = []

    def get(url, **kwargs):
        gets.append(url)
        return response(FEED if url == manifest["source"]["feed_url"] else ARTICLE)

    def post(url, **kwargs):
        posts.append(kwargs["json"])
        return response(result={"accepted": len(kwargs["json"]), "duplicates": 0})

    monkeypatch.setattr(feed_collector.requests, "get", get)
    monkeypatch.setattr(delivery.requests, "post", post)
    feed_collector.run_feed(slug)
    payload = posts[0][0]
    assert payload["source"]["source_slug"] == slug
    assert payload["source"]["external_id"] == "one"
    assert payload["content"]["body_text"]
    assert "cve:CVE-2026-12345" in payload["labels"]
    full = bool(manifest["collection"].get("detail_selector"))
    assert payload["extra"] == {
        "content_scope": "article" if full else "feed_summary",
        "detail_fetched": full,
    }
    feed_collector.run_feed(slug)
    assert len(posts) == 1
    assert gets.count("https://example.test/one") == (1 if full else 0)


def test_detail_failure_never_posts_or_checkpoints(runtime, monkeypatch):
    manifest, _, _ = load_manifest_for_slug("jpcert_alerts")

    def get(url, **kwargs):
        if url == manifest["source"]["feed_url"]:
            return response(FEED)
        raise requests.HTTPError("403 Forbidden")

    monkeypatch.setattr(feed_collector.requests, "get", get)
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **kw: pytest.fail("Partial data must not be posted"),
    )
    with pytest.raises(requests.HTTPError):
        feed_collector.run_feed("jpcert_alerts")
    assert delivery.load_state("jpcert_alerts") == {}


def test_expired_article_cache_bypasses_conditional_feed_and_updates(
    runtime, monkeypatch
):
    manifest, _, _ = load_manifest_for_slug("jpcert_alerts")
    calls = []
    posts = []
    version = [ARTICLE]

    def get(url, **kwargs):
        calls.append((url, dict(kwargs["headers"])))
        return (
            response(FEED, headers={"ETag": "v1"})
            if url == manifest["source"]["feed_url"]
            else response(version[0])
        )

    def post(url, **kwargs):
        posts.append(kwargs["json"])
        return response(result={"accepted": 1, "duplicates": 0})

    monkeypatch.setattr(feed_collector.requests, "get", get)
    monkeypatch.setattr(delivery.requests, "post", post)
    feed_collector.run_feed("jpcert_alerts")
    state = delivery.load_state("jpcert_alerts")
    state["details"]["one"]["retrieved_at"] = 0
    delivery.save_state("jpcert_alerts", state)
    version[0] = ARTICLE.replace("mitigation", "new mitigation")
    feed_collector.run_feed("jpcert_alerts")
    second_feed_headers = [
        headers for url, headers in calls if url == manifest["source"]["feed_url"]
    ][1]
    assert "If-None-Match" not in second_feed_headers
    assert len(posts) == 2
    assert "new mitigation" in posts[-1][0]["content"]["body_text"]


def test_empty_official_feed_is_not_success(runtime, monkeypatch):
    monkeypatch.setattr(
        feed_collector.requests,
        "get",
        lambda *a, **kw: response("<rss><channel/></rss>"),
    )
    with pytest.raises(ValueError, match="no entries"):
        feed_collector.run_feed("jvn_vulnerability")
    assert delivery.load_state("jvn_vulnerability") == {}


def test_chrome_incomplete_confirmation_preserves_legacy_cursor(tmp_path, monkeypatch):
    from collectors.chrome_stable_updates import collector as module

    cursor = tmp_path / ".cursor"
    cursor.write_text("old")
    monkeypatch.setattr(module, "_state_file_path", lambda: cursor)
    monkeypatch.setattr(module, "SECLENS_URL", "https://example.test")
    monkeypatch.setattr(module, "SECLENS_TOKEN", "test")
    monkeypatch.setattr(
        module,
        "fetch_listing",
        lambda *a, **kw: [{"post_id": "new"}, {"post_id": "old"}],
    )
    monkeypatch.setattr(
        module, "normalize", lambda row: {"source": {"external_id": row["post_id"]}}
    )
    monkeypatch.setattr(
        module.requests,
        "post",
        lambda *a, **kw: response(result={"accepted": 0, "duplicates": 0}),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        module.main()
    assert cursor.read_text() == "old"
    monkeypatch.setattr(
        module.requests,
        "post",
        lambda *a, **kw: response(result={"accepted": 1, "duplicates": 0}),
    )
    module.main()
    assert cursor.read_text() == "new"


def test_chrome_missing_listing_is_failure(monkeypatch):
    from collectors.chrome_stable_updates import collector as module

    monkeypatch.setattr(
        module.requests, "get", lambda *a, **kw: response("<html>challenge</html>")
    )
    with pytest.raises(RuntimeError, match="container"):
        module.fetch_listing()


def test_thn_delivery_is_incremental_and_plain_text(runtime, monkeypatch):
    from collectors.the_hacker_news import collector as module

    item = ET.fromstring(
        "<item><guid>one</guid><title>News</title><link>https://example.test/one</link><description>&lt;p&gt;Article summary&lt;/p&gt;</description></item>"
    )
    payload = module.normalize(item)
    assert payload["content"]["body_text"] == "Article summary"
    posts = []

    def post(url, **kwargs):
        posts.append(kwargs["json"])
        return response(result={"accepted": 1, "duplicates": 0})

    monkeypatch.setattr(delivery.requests, "post", post)
    assert module.push_to_seclens([payload])["accepted"] == 1
    assert module.push_to_seclens([module.normalize(item)])["unchanged"] == 1
    assert len(posts) == 1


def test_rsac_checkpoint_follows_complete_confirmation(tmp_path, monkeypatch):
    from collectors.rsac_podcast import collector as module

    cursor = tmp_path / ".cursor"
    monkeypatch.setattr(module, "CACHE_FILE", cursor)
    collector = module.RSACPodcastCollector()
    monkeypatch.setattr(
        collector,
        "fetch_track_links",
        lambda: ["https://soundcloud.com/rsa-conference/one"],
    )
    monkeypatch.setattr(
        collector,
        "fetch_oembed_data",
        lambda _: {"title": "Episode", "description": "Full episode introduction"},
    )
    monkeypatch.setattr(collector, "fetch_track_metadata", lambda _: None)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    payload, _ = collector.collect()
    assert payload and not cursor.exists()
    monkeypatch.setattr(module, "SECLENS_URL", "https://example.test")
    monkeypatch.setattr(module, "SECLENS_TOKEN", "test")
    monkeypatch.setattr(module, "RSACPodcastCollector", lambda: collector)
    monkeypatch.setattr(
        module.requests,
        "post",
        lambda *a, **kw: response(result={"accepted": 0, "duplicates": 0}),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        module.main()
    assert not cursor.exists()
    monkeypatch.setattr(
        module.requests,
        "post",
        lambda *a, **kw: response(result={"accepted": 1, "duplicates": 0}),
    )
    module.main()
    assert "one" in json.loads(cursor.read_text())


def test_corrupt_rsac_cache_is_failure(tmp_path):
    from collectors.rsac_podcast.collector import CacheManager

    cursor = tmp_path / ".cursor"
    cursor.write_text("not-json")
    with pytest.raises(RuntimeError, match="Cannot load"):
        CacheManager(cursor)
