import json
from types import SimpleNamespace
from xml.sax.saxutils import escape

import pytest

from collectors.joho_todai_security import collector
from shared import delivery
from shared.manifest import load_manifest_for_slug


def feed(rows, *, host="joho-todai.com", date="Mon, 07 Dec 2026 01:00:00 GMT"):
    items = "".join(
        f"<item><guid>id-{i}</guid><title>{escape(title)}</title>"
        f"<link>https://{host}/en/article-{i}/</link><pubDate>{date}</pubDate>"
        f"<description>{escape(summary)}</description>"
        "<content:encoded>Full article deliberately excluded</content:encoded>"
        "<dc:creator>Publisher</dc:creator></item>"
        for i, (title, summary) in enumerate(rows)
    )
    return (
        '<rss xmlns:content="http://purl.org/rss/1.0/modules/content/" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>'
        + items
        + "</channel></rss>"
    ).encode()


class Client:
    def __init__(self, body, status=200):
        self.body, self.status, self.calls = body, status, []

    def get(self, url, hosts, **kwargs):
        self.calls.append((url, hosts, kwargs))
        return self.body, url, {"ETag": '"window"'}, self.status


def test_mixed_feed_keeps_security_summaries_and_provenance_only():
    client = Client(
        feed(
            [
                ("Vendor breach", "API keys were exposed."),
                ("New agent tool", "Detects prompt injection in external content."),
                ("OpenSSH adds post-quantum authentication", "A composite signature."),
                (
                    "Cooler shipments halted over leaks",
                    "Coolant leaks from the pump housing.",
                ),
                ("Linux outperforms Windows", "CPU benchmark results."),
                ("AI tools for students", "New university subscription."),
                ("Steam festival delayed", "Games launch in June."),
            ]
        )
    )
    result = collector.collect(client=client)
    assert result["window_count"] == 7 and len(result["items"]) == 3
    item = result["items"][0]
    assert item["source"]["external_id"] == "id-0"
    assert item["source"]["origin_url"] == "https://joho-todai.com/en/article-0/"
    assert item["content"]["body_text"] == "API keys were exposed."
    assert item["content"]["published_at"].startswith("2026-12-07T01:00:00")
    assert item["content"]["language"] == "en"
    assert item["extra"]["authors"] == ["Publisher"]
    assert item["extra"]["detail_fetched"] is False
    assert item["extra"]["content_scope"] == "feed_summary"
    assert "official-source" not in item["labels"]
    assert len(client.calls) == 1  # No article/detail crawl.


@pytest.mark.parametrize(
    "body",
    [
        b"<html>Challenge</html>",
        b"<rss><channel/></rss>",
        feed([("Security update", "Fixes a vulnerability")], date=""),
        feed([("Security update", "Fixes a vulnerability")], host="other.example"),
    ],
)
def test_invalid_feed_does_not_become_success(body):
    with pytest.raises(ValueError):
        collector.collect(client=Client(body))


def test_empty_selection_is_valid_but_not_an_empty_source():
    result = collector.collect(
        client=Client(feed([("GPU benchmark", "Gaming performance")]))
    )
    assert result["window_count"] == 1 and result["items"] == []
    assert result["unchanged"] is False


def test_304_requires_confirmed_window_including_zero_matches():
    _, digest, _ = load_manifest_for_slug(collector.SLUG)
    state = {
        "manifest_hash": digest,
        "window_confirmed": True,
        "etag": '"old"',
        "records": {},
    }
    before = json.dumps(state)
    client = Client(b"", 304)
    assert collector.collect(state, client=client)["unchanged"] is True
    assert client.calls[0][2]["headers"]["If-None-Match"] == '"old"'
    assert json.dumps(state) == before
    with pytest.raises(ValueError):
        collector.collect({}, client=Client(b"", 304))


def test_incomplete_delivery_never_confirms_feed_and_repeat_is_incremental(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    client = Client(
        feed([("Vendor breach", "An incident."), ("Security fix", "A patch.")])
    )
    monkeypatch.setattr(collector, "PublisherClient", lambda: client)
    batches = []

    def post(_url, **kwargs):
        batches.append(kwargs["json"])
        n = 0 if len(batches) == 1 else len(kwargs["json"])
        return SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": n, "duplicates": 0}
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    with pytest.raises(RuntimeError, match="Incomplete"):
        collector.main()
    assert not delivery.load_state(collector.SLUG).get("window_confirmed")
    assert collector.main()["accepted"] == 2
    assert collector.main()["unchanged"] == 2
    assert len(batches) == 2
    state = delivery.load_state(collector.SLUG)
    assert state["window_confirmed"] is True and state["etag"] == '"window"'
