"""First-party ingestion contracts and failure/checkpoint boundaries."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import expansion_batch_b as batch
from shared.manifest import load_manifest_for_slug

ROOT = Path(__file__).resolve().parents[1]
SLUGS = sorted(
    p.parent.name
    for p in (ROOT / "collectors").glob("*/manifest.json")
    if p.parent.name
    in {
        "schneider_security",
        "honeywell_security",
        "emerson_security",
        "phoenix_contact_security",
        "wago_security",
        "beckhoff_security",
        "bosch_security",
        "codesys_security",
        "nccgroup_research",
        "wiz_research",
        "orca_research",
        "aqua_research",
        "sysdig_research",
        "datadog_research",
        "elastic_research",
        "jfrog_research",
        "sonatype_research",
        "snyk_research",
        "socket_research",
        "huntress_research",
        "redcanary_research",
        "reliaquest_research",
        "recordedfuture_research",
        "trailofbits_research",
        "quarkslab_research",
        "bishopfox_research",
        "sec_consult_research",
        "searchlight_research",
        "watchtowr_research",
        "reversinglabs_research",
    }
)


def feed(urls):
    return (
        "<rss><channel>"
        + "".join(
            "<item><title>Original CVE-2026-12345 report</title><link>"
            + u
            + "</link><guid>"
            + u
            + "</guid><pubDate>Tue, 01 Dec 2026 00:00:00 GMT</pubDate>"
            "<description>Original findings and mitigations by the reporting team.</description>"
            "</item>"
            for u in urls
        )
        + "</channel></rss>"
    ).encode()


class FakeClient:
    def __init__(self, base, payload):
        self.base, self.payload, self.calls = base, payload, []

    def get(self, url, hosts, **kwargs):
        batch.publisher_url(url, hosts)
        self.calls.append((url, kwargs))
        if url == self.base:
            return self.payload, url, {"ETag": '"feed-v1"'}, 200
        html = (
            "<main><article><h1>Original CVE-2026-12345 report</h1>"
            "<pre>query | stats count by process</pre><p>"
            + "Original observed attack behavior and mitigation. " * 8
            + "</p></article></main>"
        )
        return html.encode(), url, {}, 200


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "unit-test-token")
    posted = []

    def post(url, **kwargs):
        posted.extend(kwargs["json"])
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": len(kwargs["json"]), "duplicates": 0},
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    return posted


def configured(monkeypatch, slug, maximum=5):
    m, _, version = load_manifest_for_slug(slug)
    m = copy.deepcopy(m)
    host = m["collection"]["allowed_hosts"][0]
    base = "https://" + host + "/fixture-feed.xml"
    m["source"]["feed_url"] = base
    m["collection"] = {
        "adapter": "feed",
        "allowed_hosts": [host],
        "link_pattern": r"/report-",
        "detail_selectors": ["article"],
        "max_entries": maximum,
        "content_type": "research",
    }
    monkeypatch.setattr(
        batch, "load_manifest_for_slug", lambda _: (m, "test-digest", version)
    )
    return base, host


@pytest.mark.parametrize("slug", SLUGS)
def test_publisher_ingest_and_replay_is_stable(slug, sandbox, monkeypatch):
    base, host = configured(monkeypatch, slug)
    urls = ["https://" + host + "/report-one", "https://" + host + "/report-two"]
    client = FakeClient(base, feed(urls))
    monkeypatch.setattr(batch, "Client", lambda: client)
    result = batch.run(slug)
    assert result["accepted"] == 2
    assert len(sandbox) == 2
    assert len({x["source"]["external_id"] for x in sandbox}) == 2
    assert all(
        "query | stats count by process" in x["content"]["body_text"] for x in sandbox
    )
    assert all(x["content"]["published_at"].startswith("2026-12-01") for x in sandbox)
    assert all(x["extra"]["primary_source"] is True for x in sandbox)
    assert len(delivery.load_state(slug)["entries"]) == 2
    batch.run(slug)
    assert (
        len(sandbox) == 2
    )  # Same-CVE articles coexist; unchanged replays do not resend.


def test_partial_ack_does_not_advance_discovery(sandbox, monkeypatch):
    slug = "aqua_research"
    base, host = configured(monkeypatch, slug)
    monkeypatch.setattr(
        batch,
        "Client",
        lambda: FakeClient(base, feed(["https://" + host + "/report-one"])),
    )
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        batch.run(slug)
    assert not delivery.load_state(slug)


def test_backlog_drains_without_early_conditional_cache(sandbox, monkeypatch):
    slug = "aqua_research"
    base, host = configured(monkeypatch, slug, maximum=1)
    client = FakeClient(
        base,
        feed(["https://" + host + "/report-one", "https://" + host + "/report-two"]),
    )
    monkeypatch.setattr(batch, "Client", lambda: client)
    batch.run(slug)
    assert delivery.load_state(slug)["backlog"] is True
    batch.run(slug)
    assert len(sandbox) == 2 and not delivery.load_state(slug)["backlog"]
    assert all(not kw.get("headers") for url, kw in client.calls if url == base)


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/post",
        "https://good.test:8443/a",
        "https://user:pass@good.test/a",
        "file:///etc/passwd",
    ],
)
def test_publisher_network_boundary(url):
    with pytest.raises(ValueError, match="outside"):
        batch.publisher_url(url, ["good.test"])


def test_signed_or_filename_queries_are_preserved():
    url = "https://good.test/document?pcsa-2026-1.pdf&x=a%20b&utm_medium=feed"
    assert (
        batch.publisher_url(url, ["good.test"])
        == "https://good.test/document?pcsa-2026-1.pdf&x=a%20b"
    )


def test_csaf_keeps_affected_products_and_remediations():
    doc = {
        "document": {
            "title": "PLC vulnerability",
            "tracking": {"initial_release_date": "2026-12-01T00:00:00Z"},
        },
        "product_tree": {
            "full_product_names": [{"product_id": "PLC-1", "name": "PLC 1"}]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-12345",
                "remediations": [
                    {"category": "vendor_fix", "details": "Upgrade firmware"}
                ],
            }
        ],
    }
    title, published, body = batch.csaf_record(json.dumps(doc))
    assert title == "PLC vulnerability" and published.startswith("2026-12-01")
    assert "Upgrade firmware" in body and "PLC-1" in body


def test_pdf_and_html_errors_do_not_become_summary_fallbacks():
    with pytest.raises(ValueError, match="PDF"):
        batch.pdf_text(b"<html>Access denied</html>")
    from bs4 import BeautifulSoup

    with pytest.raises(ValueError, match="container"):
        batch.article_text(
            BeautifulSoup(
                "<html><nav>Menu</nav><p>Access denied</p></html>", "html.parser"
            ),
            ["article"],
        )


def test_wago_empty_placeholder_is_explicitly_skipped():
    raw = feed(["https://good.test/report-one"]).replace(
        b"</channel>", b"<item><title/><link/><guid>empty</guid></item></channel>"
    )
    cfg = {
        "allowed_hosts": ["good.test"],
        "link_pattern": "/report-",
        "skip_empty_placeholders": True,
    }
    assert len(batch.feed_entries(raw, "https://good.test/rss", cfg)) == 1
    with pytest.raises(ValueError, match="title"):
        batch.feed_entries(
            raw, "https://good.test/rss", {**cfg, "skip_empty_placeholders": False}
        )


def test_codesys_public_cms_prefers_official_csaf(monkeypatch):
    m, _, version = load_manifest_for_slug("codesys_security")
    m = copy.deepcopy(m)
    m["source"]["index_url"] = "https://api-www.codesys.com/index.json"
    monkeypatch.setattr(
        batch, "load_manifest_for_slug", lambda _: (m, "codesys-test", version)
    )
    csaf = {
        "document": {
            "title": "PLC runtime flaw",
            "tracking": {"initial_release_date": "2026-11-30T00:00:00Z"},
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-12345",
                "notes": [{"text": "Original technical details and remediation. " * 6}],
            }
        ],
    }
    rows = {
        "content": [
            {
                "files": [
                    {
                        "advisory-num": "2026-19",
                        "advisory-link": "/old.pdf",
                        "csaf-link": "https://codesys.csaf-tp.certvde.com/2026/advisory.json",
                        "file-name": "PLC runtime flaw",
                        "access_label": "public",
                    }
                ]
            }
        ]
    }

    class CMS:
        def get(self, url, hosts, **kwargs):
            body = rows if url.endswith("index.json") else csaf
            return json.dumps(body).encode(), url, {}, 200

    result = batch.collect("codesys_security", client=CMS())
    assert result["eligible"] == 1
    record = result["items"][0]
    assert record["source"]["external_id"] == "2026-19"
    assert record["extra"]["content_scope"] == "official_csaf_document"
    assert record["content"]["published_at"].startswith("2026-11-30")


def test_aem_index_pagination_uses_publication_not_modification_date(monkeypatch):
    m, _, version = load_manifest_for_slug("recordedfuture_research")
    m = copy.deepcopy(m)
    monkeypatch.setattr(
        batch, "load_manifest_for_slug", lambda _: (m, "aem-test", version)
    )
    row = {
        "resourceType": "research",
        "path": "/research/original-report",
        "title": "Original report",
        "publishedDate": "2026-11-01",
        "lastModified": "1796000000",
    }

    class AEM:
        def get(self, url, hosts, **kwargs):
            if "query-index.json" in url:
                data = (
                    [dict(row, path="/research/another-report")]
                    if "offset=" in url
                    else [row]
                )
                return json.dumps({"total": 2, "data": data}).encode(), url, {}, 200
            return (
                (
                    "<main><h1>Original report</h1><p>"
                    + "Original analysis. " * 20
                    + "</p></main>"
                ).encode(),
                url,
                {},
                200,
            )

    result = batch.collect("recordedfuture_research", client=AEM(), limit=1)
    assert result["eligible"] == 2 and result["backlog"] is True
    assert result["items"][0]["content"]["published_at"].startswith("2026-11-01")
