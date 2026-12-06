"""Guest APIs, authoritative dates and acknowledgement boundaries."""

import copy
import json
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import expansion_batch_a_international_api as api
from shared.manifest import load_manifest_for_slug


class Pages:
    def __init__(self, mapping):
        self.mapping, self.calls = mapping, []

    def get(self, url, hosts, **kwargs):
        api.publisher_url(url, hosts)
        self.calls.append((url, kwargs))
        for pattern, value in self.mapping.items():
            if pattern in url:
                payload = (
                    value if isinstance(value, bytes) else json.dumps(value).encode()
                )
                return payload, url, {}, 200
        raise AssertionError("Unexpected public request: " + url)


def nutanix_rows():
    return {
        "id": "securityAdvisories",
        "content": {
            "body": [
                {
                    "advisoryNumber": "0068",
                    "title": "Security Advisory #0068",
                    "date": "Dec 05, 2026",
                    "summary": "CVE-2026-12345 original findings",
                    "href": "https://download.nutanix.com/alerts/68.pdf",
                },
                {
                    "advisoryNumber": "0067",
                    "title": "Security Advisory #0067",
                    "date": "Dec 01, 2026",
                    "summary": "Another vendor report about CVE-2026-12345",
                    "href": "https://download.nutanix.com/alerts/67.pdf",
                },
            ]
        },
    }


def test_guest_catalog_ingests_pdf_with_vendor_publication_date(monkeypatch):
    pages = Pages({"securityAdvisories": nutanix_rows(), ".pdf": b"%PDF public text"})
    monkeypatch.setattr(
        api, "pdf_text", lambda _: "Original affected versions and fixes. " * 6
    )
    result = api.collect("nutanix_security", client=pages, limit=1)
    record = result["items"][0]
    assert result["eligible"] == 2 and result["backlog"] is True
    assert record["source"]["external_id"] == "0068"
    assert record["content"]["published_at"].startswith("2026-12-05")
    assert record["extra"]["content_scope"] == "official_pdf_document"


def test_manageengine_requires_creator_criteria_and_keeps_external_reference():
    m, _, _ = load_manifest_for_slug("manageengine_security")
    row = {
        "ID": "31820001",
        "CVE_ID": "CVE-2026-12345",
        "ADVISORY": "Privilege escalation",
        "Summary": "Original vendor security advisory and fix information.",
        "CVE_Details_Link": {"url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"},
        "Added_Time": "04-Dec-2026 17:19:53",
        "Fixed": "03-Dec-2026",
    }
    pages = Pages({"publiccve": {"code": 3000, "data": [row]}})
    rows = api.discover_manageengine(pages, m)
    assert "criteria=" in pages.calls[0][0]
    assert "securitycontact.manageengine.com/publiccve?" in rows[0]["url"]
    assert "nvd.nist.gov" in rows[0]["body"]
    assert rows[0]["published_at"].startswith("2026-12-04")


def test_empty_manageengine_catalog_is_failure():
    m, _, _ = load_manifest_for_slug("manageengine_security")
    with pytest.raises(ValueError, match="empty"):
        api.discover_manageengine(Pages({"publiccve": {"code": 3000, "data": []}}), m)


def ui_feed(views=1):
    return {
        "items": [
            {
                "id": "id-one",
                "slug": "Security-Advisory-Bulletin-073",
                "title": "Security Advisory Bulletin",
                "betas": [],
                "alphas": [],
                "release": {
                    "isSecurity": True,
                    "status": "PUBLISHED",
                    "version": "073",
                },
                "stats": {
                    "createdAt": "2026-11-19T00:00:00Z",
                    "lastActivityAt": "2026-11-19T00:00:00Z",
                    "views": views,
                },
            }
        ],
        "nextCursor": None,
    }


def test_ui_discovery_revision_ignores_view_counts():
    m, _, _ = load_manifest_for_slug("ubiquiti_security")
    one = api.discover_ubiquiti(Pages({"feed/threads": ui_feed(1)}), m)
    two = api.discover_ubiquiti(Pages({"feed/threads": ui_feed(200)}), m)
    assert one[0]["revision"] == two[0]["revision"]


def test_ui_public_graphql_is_readonly_and_preserves_all_advisory_sections():
    m, _, _ = load_manifest_for_slug("ubiquiti_security")
    row = {
        "id": "id-one",
        "status": "PUBLISHED",
        "betas": [],
        "alphas": [],
        "createdAt": "2026-11-19T00:00:00Z",
        "importantNotes": [
            {
                "type": "TEXT",
                "content": "<p>Published: November 18, 2026</p><p>"
                + "Affected versions and mitigation for CVE-2026-12345. " * 6
                + "</p>",
            }
        ],
        "instructions": [
            {"type": "TEXT", "content": "<p>Install patched firmware.</p>"}
        ],
    }
    pages = Pages({"community.svc.ui.com": {"data": {"release": row}}})
    text, published = api.ubiquiti_detail(pages, {"id": "id-one"}, m["collection"])
    assert "Install patched firmware." in text and "CVE-2026-12345" in text
    assert published.startswith("2026-11-18")
    _url, kwargs = pages.calls[0]
    assert (
        "mutation" not in api.UI_QUERY and "query SecLensPublicRelease" in api.UI_QUERY
    )
    assert kwargs["headers"]["Content-Type"] == "application/json"


def test_restricted_ui_release_is_not_public_advisory():
    m, _, _ = load_manifest_for_slug("ubiquiti_security")
    feed = ui_feed()
    feed["items"][0]["betas"] = ["private"]
    with pytest.raises(ValueError, match="published"):
        api.discover_ubiquiti(Pages({"feed/threads": feed}), m)


def test_netskope_sitemap_lastmod_is_not_publication_date():
    m, _, _ = load_manifest_for_slug("netskope_security")
    xml = b"<urlset><url><loc>https://www.netskope.com/resources/netskope-resources/security-advisory-nskpsa-2026-001</loc><lastmod>2026-12-06</lastmod></url><url><loc>https://www.netskope.com/resources/marketing</loc></url></urlset>"
    rows = api.discover_netskope(Pages({"resources-sitemap": xml}), m)
    assert len(rows) == 1 and rows[0]["published_at"] is None


def test_partial_ack_does_not_advance_api_discovery(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    row = {
        "source": {"external_id": "one"},
        "content": {"body_text": "Original vendor advisory"},
        "extra": {},
    }
    result = {
        "items": [row],
        "revisions": {"one": "revision"},
        "manifest_hash": "test",
        "eligible": 1,
        "backlog": False,
    }
    monkeypatch.setattr(api, "collect", lambda *a, **k: result)
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        api.run("nutanix_security")
    assert not delivery.load_state("nutanix_security")


def test_backlog_drains_two_same_cve_vendor_reports(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    manifest, digest, version = load_manifest_for_slug("nutanix_security")
    manifest = copy.deepcopy(manifest)
    manifest["collection"]["max_entries"] = 1
    monkeypatch.setattr(
        api, "load_manifest_for_slug", lambda _: (manifest, digest, version)
    )
    pages = Pages({"securityAdvisories": nutanix_rows(), ".pdf": b"%PDF public text"})
    monkeypatch.setattr(api, "Client", lambda: pages)
    monkeypatch.setattr(
        api, "pdf_text", lambda _: "Original mitigation and affected versions. " * 6
    )
    posted = []

    def post(url, **kwargs):
        posted.extend(kwargs["json"])
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": len(kwargs["json"]), "duplicates": 0},
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    api.run("nutanix_security")
    assert delivery.load_state("nutanix_security")["backlog"] is True
    api.run("nutanix_security")
    assert len(posted) == 2 and not delivery.load_state("nutanix_security")["backlog"]


def test_netskope_visible_first_publication_wins_over_cms_date():
    url = "https://www.netskope.com/resources/netskope-resources/security-advisory-nskpsa-2026-001"
    sitemap = (
        "<urlset><url><loc>"
        + url
        + "</loc><lastmod>2026-11-20</lastmod></url></urlset>"
    ).encode()
    html = (
        '<meta property="article:published_time" content="2026-11-17T00:00:00Z">'
        '<h1>Security Advisory NSKPSA-2026-001</h1><div class="netskope-component--full-width-content">'
        "First Published: November 16, 2026 "
        + "Original security findings and mitigations. " * 8
        + "</div>"
    ).encode()
    pages = Pages({"resources-sitemap": sitemap, "/security-advisory-": html})
    result = api.collect("netskope_security", client=pages, limit=1)
    assert result["items"][0]["content"]["published_at"].startswith("2026-11-16")


def test_progress_catalog_discovery_uses_only_product_security_bulletins():
    m, _, _ = load_manifest_for_slug("progress_security")
    index = b"<sitemapindex><sitemap><loc>https://community.progress.com/s/sitemap-topicarticle-1.xml</loc></sitemap></sitemapindex>"
    body = b"<urlset><url><loc>https://community.progress.com/s/article/sitefinity-security-advisory-november-2026</loc><lastmod>2026-11-26</lastmod></url><url><loc>https://community.progress.com/s/article/how-to-set-a-css-policy</loc></url></urlset>"
    rows = api.discover_progress(
        Pages({"sitemap.xml": index, "sitemap-topicarticle": body}), m
    )
    assert len(rows) == 1 and rows[0]["published_at"] is None
    assert rows[0]["format"] == "progress_browser"
