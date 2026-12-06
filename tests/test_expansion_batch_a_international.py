"""Recovered catalogs preserve source scope and acknowledged delivery."""

from types import SimpleNamespace

import pytest
import requests

from shared import delivery
from shared import expansion_batch_a_international as intl


class PublicPages:
    def __init__(self, index, pages, denied=()):
        self.index, self.pages, self.denied = index, pages, denied
        self.calls = []

    def get(self, url, hosts):
        self.calls.append(url)
        if url in self.denied:
            raise requests.HTTPError("404", response=SimpleNamespace(status_code=404))
        return self.pages[url].encode(), url, {}, 200


def test_veeam_security_fixes_are_included_but_generic_kb_is_not():
    url = "https://www.veeam.com/services/open/kb/rss-feed?type=security"
    xml = """<rss><channel>
    <item><title>List of Security Fixes and Improvements</title><link>https://www.veeam.com/kb4962</link><guid>kb4962</guid><pubDate>Tue, 01 Dec 2026 00:00:00 GMT</pubDate></item>
    <item><title>How to configure a backup job</title><link>https://www.veeam.com/kb1000</link><guid>kb1000</guid></item>
    </channel></rss>"""
    pages = {
        url: xml,
        "https://www.veeam.com/kb4962": "<main><h1>Security Fixes</h1>"
        + "<p>Original security fix and affected versions.</p>" * 5
        + "</main>",
    }
    client = PublicPages(url, pages)
    records = intl.collect("veeam_security", client=client)
    assert len(records) == 1 and records[0]["source"]["external_id"] == "kb4962"
    assert "https://www.veeam.com/kb1000" not in client.calls


def test_dlink_publication_label_wins_over_unrelated_dates():
    url = "https://supportannouncement.us.dlink.com/"
    article = url + "security/publication.aspx?name=SAP10526"
    pages = {
        url: '<a href="security/publication.aspx?name=SAP10526">Router security advisory</a>',
        article: '<div id="ctl00_cphContent_pnlPublication">Published on: 21 November 2026 4:20 GMT Last updated on: 21 November 2026 4:20 GMT '
        + "Historical exploit date 2022-01-01. Original analysis and fixes. " * 5
        + "</div>",
    }
    records = intl.collect("dlink_security", client=PublicPages(url, pages))
    assert records[0]["content"]["published_at"] == "2026-11-21T04:20:00+00:00"
    assert records[0]["extra"]["detail_fetched"] is True


@pytest.mark.parametrize("alias_works", [True, False])
def test_barracuda_alias_recovery_or_explicit_catalog_scope(alias_works):
    url = "https://trust.barracuda.com/security"
    article = url + "/java-vulnerability"
    pages = {
        url: '<table><tr><td><a href="'
        + article
        + '">Java Vulnerability CVE-2026-114938</a></td><td>November 18, 2026</td></tr></table>',
        article + ".html": "<main><h1>Java Vulnerability CVE-2026-114938</h1><p>"
        + "Vendor findings and mitigation. " * 6
        + "</p></main>",
    }
    denied = [article] + ([] if alias_works else [article + ".html"])
    records = intl.collect("barracuda_security", client=PublicPages(url, pages, denied))
    assert records[0]["source"]["external_id"] == article
    assert records[0]["content"]["published_at"].startswith("2026-11-18")
    if alias_works:
        assert records[0]["source"]["origin_url"] == article + ".html"
        assert records[0]["extra"]["resolved_public_alias"] is True
        assert records[0]["extra"]["article_fetch_error"] is None
    else:
        assert (
            records[0]["extra"]["content_scope"] == "official_advisory_catalog_metadata"
        )
        assert records[0]["extra"]["article_fetch_error"].startswith("HTTP 404")
        assert records[0]["extra"]["detail_fetched"] is False


def test_partial_ingest_ack_retains_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    row = {
        "source": {"external_id": "one"},
        "content": {"body_text": "Original advisory"},
        "extra": {"article_fetch_error": "HTTP404"},
    }
    monkeypatch.setattr(intl, "collect", lambda _: [row])
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        intl.run("barracuda_security")
    assert not delivery.load_state("barracuda_security")


def test_barracuda_gateway_retries_are_bounded_and_visible(monkeypatch):
    monkeypatch.setattr(intl.time, "sleep", lambda _: None)
    index = "https://trust.barracuda.com/security"
    article = index + "/java-vulnerability"
    html = (
        '<table><tr><td><a href="'
        + article
        + '">Java Vulnerability CVE-2026-114938</a></td><td>November 18, 2026</td></tr></table>'
    )

    class Gateway:
        def __init__(self):
            self.calls = []

        def get(self, url, hosts):
            if url == index:
                return html.encode(), url, {}, 200
            self.calls.append(url)
            raise requests.HTTPError(
                "gateway", response=SimpleNamespace(status_code=502)
            )

    client = Gateway()
    records = intl.collect("barracuda_security", client=client)
    assert len(client.calls) == 6  # Original + alias, each at most two retries.
    assert records[0]["extra"]["content_scope"] == "official_advisory_catalog_metadata"
    assert "HTTP 502" in records[0]["extra"]["article_fetch_error"]
    assert records[0]["extra"]["detail_fetched"] is False
