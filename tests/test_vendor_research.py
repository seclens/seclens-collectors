import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import vendor_research as vendor
from shared.manifest import load_manifest_for_slug

URL = "https://research.splunk.com/index.xml"


def xml(rows):
    return (
        "<rss><channel>"
        + "".join(
            f"<item><guid>{identity}</guid><title>{title}</title><link>https://research.splunk.com/{path}/{identity}/</link><pubDate>Tue, 01 Dec 2026 00:00:00 GMT</pubDate><category>{category}</category><description>Original research explaining observed attack behavior and mitigations.</description></item>"
            for identity, title, path, category in rows
        )
        + "</channel></rss>"
    ).encode()


class Client:
    def __init__(self, feed, status=200):
        self.feed, self.status, self.calls = feed, status, []

    def get(self, url, hosts, **kwargs):
        self.calls.append((url, kwargs))
        if url == URL:
            return self.feed, url, {"etag": '"revision"'}, self.status
        return (
            b'<link rel="canonical" href="'
            + url.encode()
            + b'"><main class="content"><h1>Original research</h1><pre>index=endpoint | stats count by host</pre><p>'
            + b"Original observed behavior, detection conditions and mitigation. " * 5
            + b"</p></main>",
            url,
            {},
            200,
        )


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    posts = []

    def post(url, **kwargs):
        posts.extend(kwargs["json"])
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": len(kwargs["json"]), "duplicates": 0},
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    return posts


def test_ingestion_keeps_two_reports_for_same_cve_and_preserves_spl(
    runtime, monkeypatch
):
    client = Client(
        xml(
            [
                ("one", "CVE-2026-12345 research one", "network", ""),
                ("two", "CVE-2026-12345 research two", "endpoint", ""),
            ]
        )
    )
    monkeypatch.setattr(vendor, "PublisherClient", lambda: client)
    result = vendor.run("splunk_research")
    assert result["accepted"] == 2 and len(runtime) == 2
    assert {r["source"]["external_id"] for r in runtime} == {"one", "two"}
    assert all("stats count by host" in r["content"]["body_text"] for r in runtime)
    assert all(r["extra"]["content_type"] == "detection-engineering" for r in runtime)
    assert all(r["content"]["published_at"].startswith("2026-12-01") for r in runtime)
    vendor.run("splunk_research")
    assert len(runtime) == 2
    assert client.calls[-1][1]["headers"]["If-None-Match"] == '"revision"'


def test_backlog_drains_beyond_first_window_and_does_not_cache_before_complete(
    runtime, monkeypatch
):
    manifest, digest, version = load_manifest_for_slug("splunk_research")
    manifest = copy.deepcopy(manifest)
    manifest["collection"]["max_entries"] = 1
    monkeypatch.setattr(
        vendor, "load_manifest_for_slug", lambda _: (manifest, digest, version)
    )
    client = Client(
        xml(
            [
                ("one", "One", "network", ""),
                ("two", "Two", "network", ""),
                ("three", "Three", "network", ""),
            ]
        )
    )
    monkeypatch.setattr(vendor, "PublisherClient", lambda: client)
    vendor.run("splunk_research")
    assert delivery.load_state("splunk_research")["backlog"] is True
    vendor.run("splunk_research")
    vendor.run("splunk_research")
    assert (
        len(runtime) == 3 and delivery.load_state("splunk_research")["backlog"] is False
    )
    feed_calls = [kw for url, kw in client.calls if url == URL]
    assert all(not kw["headers"] for kw in feed_calls)


def test_manifest_upgrade_does_not_mark_remaining_old_revisions_as_current(
    runtime, monkeypatch
):
    manifest, digest, version = load_manifest_for_slug("splunk_research")
    manifest = copy.deepcopy(manifest)
    manifest["collection"]["max_entries"] = 1
    monkeypatch.setattr(
        vendor, "load_manifest_for_slug", lambda _: (manifest, digest, version)
    )
    feed = xml([("one", "One", "network", ""), ("two", "Two", "network", "")])
    entries = vendor.parse_candidates(feed, URL, manifest["collection"])
    delivery.save_state(
        "splunk_research",
        {"manifest_hash": "old", "entries": {e["url"]: e["revision"] for e in entries}},
    )
    monkeypatch.setattr(vendor, "PublisherClient", lambda: Client(feed))
    vendor.run("splunk_research")
    assert len(delivery.load_state("splunk_research")["entries"]) == 1
    vendor.run("splunk_research")
    assert len(runtime) == 2


def test_partial_ack_never_advances_vendor_revisions(runtime, monkeypatch):
    monkeypatch.setattr(
        vendor, "PublisherClient", lambda: Client(xml([("one", "One", "network", "")]))
    )
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        vendor.run("splunk_research")
    assert delivery.load_state("splunk_research") == {}


def test_editorial_filters_precede_limit_and_skip_test_datasets():
    manifest, _, _ = load_manifest_for_slug("splunk_research")
    rows = vendor.parse_candidates(
        xml(
            [
                ("data", "Test dataset", "attack_data", ""),
                ("rule", "Real detection", "network", ""),
            ]
        ),
        URL,
        manifest["collection"],
    )
    assert [r["id"] for r in rows] == ["rule"]
    manifest, _, _ = load_manifest_for_slug("checkpoint_research")
    assert not vendor.allowed(
        {
            "url": "https://research.checkpoint.com/2026/weekly/",
            "title": "Weekly report",
            "categories": ["Global Cyber Attack Reports"],
        },
        manifest["collection"],
    )
    assert vendor.allowed(
        {
            "url": "https://research.checkpoint.com/2026/original/",
            "title": "Independent incident analysis",
            "categories": ["Check Point Research Publications"],
        },
        manifest["collection"],
    )


@pytest.mark.parametrize(
    "body", [b"<html>Access denied</html>", b"<rss><channel/></rss>"]
)
def test_challenges_and_empty_feeds_are_failures(body):
    cfg = load_manifest_for_slug("splunk_research")[0]["collection"]
    with pytest.raises(ValueError):
        vendor.parse_candidates(body, URL, cfg)


def test_foreign_origin_and_redirect_are_rejected_before_fetch(monkeypatch):
    with pytest.raises(ValueError, match="outside"):
        vendor.validate_url("https://foreign.test/article", ["research.splunk.com"])
    calls = []

    class Response:
        status_code = 302

        def __init__(self):
            self.headers = {"Location": "http://127.0.0.1/private"}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    client = vendor.PublisherClient()
    monkeypatch.setattr(
        client.session, "get", lambda *a, **k: calls.append(a[0]) or Response()
    )
    with pytest.raises(ValueError, match="outside"):
        client.get(URL, ["research.splunk.com"])
    assert calls == [URL]


def test_crowdstrike_nonstandard_date_and_index_editorial_date():
    cfg = load_manifest_for_slug("crowdstrike_blog")[0]["collection"]
    feed = b"<rss><channel><item><title>Research</title><link>https://www.crowdstrike.com/en-us/blog/research/</link><pubDate>Dec 04, 2026 00:00:00-0600</pubDate></item></channel></rss>"
    assert (
        vendor.parse_candidates(feed, URL, cfg)[0]["published_at"]
        == "2026-12-04T06:00:00+00:00"
    )
    assert vendor.parsed_date("October 14, 2026").startswith("2026-10-14")


def test_304_never_replays_history(runtime, monkeypatch):
    _, digest, _ = load_manifest_for_slug("splunk_research")
    state = {"manifest_hash": digest, "entries": {"old": "revision"}, "etag": '"etag"'}
    result = vendor.collect("splunk_research", state, Client(b"", 304))
    assert result["unchanged"] and not result["items"]
    assert state["entries"] == {"old": "revision"}


def test_all_new_manifests_have_first_party_topics_and_independent_entrypoints():
    root = Path(__file__).resolve().parents[1]
    names = json.loads((root / "profiles/jp02.example.json").read_text())["enabled"]
    new = [
        p
        for p in (root / "collectors").glob("*/manifest.json")
        if json.loads(p.read_text())
        .get("description", "")
        .startswith("First-party vendor publications")
    ]
    assert len(new) == 14
    for p in new:
        m = json.loads(p.read_text())
        assert m["slug"] in names
        assert m["source"]["primary_basis"] and m["collection"]["allowed_hosts"]
        assert (
            "research" in m["topics"]
            or "security-advisory" in m["topics"]
            or "detection-engineering" in m["topics"]
        )
        assert (p.parent / "collector.py").exists()


def test_http_size_limit_stops_stream_before_full_response(monkeypatch):
    class Response:
        status_code = 200

        def __init__(self):
            self.headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def raise_for_status(self):
            pass

        def iter_content(self, _):
            yield b"12345678"
            yield b"90123456"
            raise AssertionError("Oversized response was consumed past the bound")

    client = vendor.PublisherClient()
    monkeypatch.setattr(client.session, "get", lambda *a, **kw: Response())
    with pytest.raises(ValueError, match="size limit"):
        client.get(URL, ["research.splunk.com"], limit=10)
