import json
from types import SimpleNamespace
from xml.sax.saxutils import escape

import pytest

from collectors.haowai_cybersecurity import collector
from shared import delivery
from shared.manifest import load_manifest_for_slug

URL = "https://haowai.thesignalwise.com/feeds/categories/cybersecurity.xml"


def feed(count=2, *, date="Sun, 06 Dec 2026 08:00:00 GMT", host="mp.weixin.qq.com"):
    articles = "".join(
        f"<item><guid>article-{i}</guid><title>CVE-2026-12345 原始播报 {i}</title>"
        f"<link>https://{host}/s?mid={i}</link><dc:creator>公众号 {i}</dc:creator>"
        f"<description>{escape('公众号摘要 <b>内容</b>')}</description><category>网络安全</category>"
        f"<pubDate>{date}</pubDate></item>"
        for i in range(count)
    )
    return (
        f'<rss xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>{articles}</channel></rss>'
    ).encode()


class Client:
    def __init__(self, body=None, status=200):
        self.body = feed() if body is None else body
        self.status, self.calls = status, []

    def get(self, url, hosts, **kwargs):
        self.calls.append((url, hosts, kwargs))
        return self.body, url, {"ETag": 'W/"haowai-window"'}, self.status


def test_keeps_platform_identity_original_author_and_summary_scope():
    client = Client()
    result = collector.collect(client=client)
    assert len(result["items"]) == 2  # Same CVE does not collapse distinct articles.
    first = result["items"][0]
    assert first["source"]["source_slug"] == "haowai_cybersecurity"
    assert first["source"]["external_id"] == "article-0"
    assert first["source"]["origin_url"] == "https://mp.weixin.qq.com/s?mid=0"
    assert first["extra"]["authors"] == ["公众号 0"]
    assert first["extra"]["original_publisher"] == "公众号 0"
    assert first["extra"]["content_scope"] == "platform_feed_summary"
    assert first["extra"]["detail_fetched"] is False
    assert first["content"]["published_at"].startswith("2026-12-06T08:00:00")
    assert "<b>" not in first["content"]["body_text"]
    assert "official-source" not in first["labels"]
    assert client.calls[0][0] == URL and len(client.calls) == 1


@pytest.mark.parametrize(
    "body",
    [
        b"<html>Challenge</html>",
        b"<rss><channel/></rss>",
        feed(date=""),
        feed(host="unexpected.example"),
    ],
)
def test_invalid_or_blocked_feed_does_not_look_like_a_success(body):
    with pytest.raises(ValueError):
        collector.collect(client=Client(body))


def test_304_requires_an_acknowledged_window_and_matching_manifest():
    _, digest, _ = load_manifest_for_slug(collector.SLUG)
    state = {
        "manifest_hash": digest,
        "etag": 'W/"previous"',
        "records": {"article-0": "digest"},
    }
    before = json.dumps(state, sort_keys=True)
    client = Client(status=304)
    assert collector.collect(state, client=client) == {"items": [], "unchanged": True}
    assert client.calls[0][2]["headers"]["If-None-Match"] == state["etag"]
    assert json.dumps(state, sort_keys=True) == before
    with pytest.raises(ValueError):
        collector.collect({}, client=Client(status=304))
    client = Client()
    collector.collect({**state, "manifest_hash": "outdated"}, client=client)
    assert "If-None-Match" not in client.calls[0][2]["headers"]


def test_partial_ack_keeps_batch_progress_but_not_new_feed_validator(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    client = Client(feed(51))
    monkeypatch.setattr(collector, "PublisherClient", lambda: client)
    batches = []

    def post(_url, **kwargs):
        batches.append(kwargs["json"])
        accepted = 0 if len(batches) == 2 else len(kwargs["json"])
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": accepted, "duplicates": 0},
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    with pytest.raises(RuntimeError, match="Incomplete"):
        collector.main()
    state = delivery.load_state(collector.SLUG)
    assert len(state["records"]) == 50
    assert not state.get("etag")
    assert not state.get("manifest_hash")
    assert [len(x) for x in batches] == [50, 1]
    assert collector.main()["accepted"] == 1
    state = delivery.load_state(collector.SLUG)
    assert len(state["records"]) == 51 and state["etag"] == 'W/"haowai-window"'
    assert collector.main()["unchanged"] == 51
    assert [len(x) for x in batches] == [50, 1, 1]
