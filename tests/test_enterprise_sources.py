import base64
import json

import pytest
from bs4 import BeautifulSoup

from shared import enterprise_sources as enterprise
from shared.official_pages import PublicClient


class Client:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        value = self.pages[url]
        return value if isinstance(value, str) else json.dumps(value)


@pytest.fixture
def teamviewer_catalog():
    index = "https://www.teamviewer.com/en/resources/trust-center/security-bulletins/"
    index_path = "/en/resources/trust-center/security-bulletins/"
    html = f"""
    <table><thead><tr><th>Unrelated table</th></tr></thead>
      <tbody><tr><td>Site navigation</td></tr></tbody></table>
    <table><thead><tr>
      <th>Bulletin ID</th><th>Date Published</th><th>Assigned CVE</th>
      <th>Title</th><th>CVSS</th><th>Priority</th><th>Affected Products</th><th>Last Update</th>
    </tr></thead><tbody>
      <tr><td><a href="{index_path}tv-2026-1001/"><span class="sr-only">
        TV-2026-1001 — Vendor security notice</span></a><span>TV-2026-1001</span></td>
        <td>Oct 7, 2026</td><td></td><td>Vendor security notice</td>
        <td></td><td>Informative</td><td></td><td></td></tr>
      <tr><td><a href="{index_path}1e-2025-2001/">1E bulletin</a><span>1E-2025-2001</span></td>
        <td>Mar 12, 2025</td><td>CVE-2025-10001, cve-2025-10002</td>
        <td>Security update for multiple components</td>
        <td>Up to 7.2 (High)</td><td>Moderate</td>
        <td><ul><li>1E Client</li><li>1E Tools</li></ul></td><td>Dec 1, 2026</td></tr>
    </tbody></table>
    """
    return index, html


def test_teamviewer_collects_bulletin_metadata(teamviewer_catalog):
    index, html = teamviewer_catalog
    client = Client({index: html})
    items = enterprise.collect("teamviewer_security", {}, client)

    assert client.calls == [(index, {})]
    assert [item["source"]["external_id"] for item in items] == [
        "1E-2025-2001",
        "TV-2026-1001",
    ]
    updated, informative = items
    assert updated["source"]["origin_url"] == index + "1e-2025-2001/"
    assert updated["source"]["manifest"]["slug"] == "teamviewer_security"
    assert updated["content"]["published_at"] == "2025-03-12T00:00:00+00:00"
    assert updated["extra"]["modified_at"] == "2026-12-01T00:00:00+00:00"
    assert updated["extra"]["content_scope"] == "official_bulletin_catalog_metadata"
    assert updated["extra"]["cves"] == ["CVE-2025-10001", "CVE-2025-10002"]
    assert set(updated["labels"]) >= {"cve:CVE-2025-10001", "cve:CVE-2025-10002"}
    assert updated["extra"]["cvss"] == "Up to 7.2 (High)"
    assert updated["severity"] == "high"
    assert updated["extra"]["vendor_priority"] == "Moderate"
    assert updated["extra"]["affected_products"] == ["1E Client", "1E Tools"]
    assert informative["severity"] is None
    assert informative["extra"]["cves"] == []
    assert informative["extra"]["modified_at"] is None


def test_teamviewer_rejects_missing_catalog_and_offsite_links(teamviewer_catalog):
    index, html = teamviewer_catalog
    with pytest.raises(ValueError, match="no matching public security records"):
        enterprise.collect(
            "teamviewer_security", {}, Client({index: "<main>Empty</main>"})
        )
    offsite = html.replace('href="/en/', 'href="https://example.com/en/', 1)
    with pytest.raises(ValueError, match="outside the configured publisher"):
        enterprise.collect("teamviewer_security", {}, Client({index: offsite}))


def test_salesforce_rejects_hidden_private_and_non_security_messages():
    public = {
        "id": 12,
        "subject": "Security Advisory",
        "body": "<p>Published security guidance with affected component and remediation.</p>",
        "publicView": True,
        "isVisible": True,
        "createdAt": "2026-10-01T00:00:00Z",
        "updatedAt": "2026-12-01T00:00:00Z",
    }
    rows = enterprise.salesforce(
        [
            public,
            {**public, "id": 13, "publicView": False},
            {**public, "id": 14, "isVisible": False},
            {
                **public,
                "id": 15,
                "subject": "Scheduled maintenance",
                "body": "Ordinary availability information.",
            },
        ]
    )
    assert len(rows) == 1
    assert rows[0]["published"] == public["createdAt"]
    assert rows[0]["modified"] == public["updatedAt"]
    assert rows[0]["url"].endswith("/12")


def test_apache_does_not_merge_unrelated_cves_or_invent_publication_dates():
    soup = BeautifulSoup(
        '<div id="project"><h2 id="CVE-2026-11111">First vulnerability</h2><p>Last updated: 2026-11-01T00:00:00Z</p><h3>Affected</h3><p>Branch 1 before 1.2.3; upgrade required.</p><h2 id="CVE-2026-22222">Second vulnerability</h2><p>Last updated: 2026-12-01T00:00:00Z</p><h3>Affected</h3><p>Branch 2 before 2.3.4; a separate vulnerability.</p></div>',
        "html.parser",
    )
    rows = enterprise.apache(soup, "https://security.apache.org/projects/example/")
    assert [r["id"] for r in rows] == ["CVE-2026-22222", "CVE-2026-11111"]
    assert "Branch 1" not in rows[0]["body"]
    assert "published" not in rows[0]


def test_salesforce_archive_keeps_summary_scope_and_canonical_message_id():
    body = '<article class="sfs-security-advisories-section__item"><div class="cell--date">October 2, 2025</div><div class="cell--subject"><a href="https://status.salesforce.com/generalmessages/20000224">Security Advisory: Social engineering</a></div><div>Official historical summary; customer details may require access.</div></article>'
    row = enterprise.salesforce_archive(body)[0]
    assert row["id"] == "20000224"
    assert row["scope"] == "official_archive_catalog_metadata"
    assert row["published"] == "October 2, 2025"
    with pytest.raises(ValueError):
        enterprise.salesforce_archive(
            body.replace("status.salesforce.com", "unrelated.example")
        )


def test_security_release_filter_reads_body_and_excludes_ordinary_releases():
    feed = """<rss version="2.0"><channel><title>Publisher</title><item><guid>v2</guid><title>v2.0</title><link>https://example.com/v2</link><description><![CDATA[<p>Fix CVE-2026-12345: affected versions before v2.0.</p>]]></description></item><item><guid>v1</guid><title>v1.9</title><link>https://example.com/v1</link><description>Performance changes and documentation updates.</description></item></channel></rss>"""
    rows = enterprise.security_feed(feed, "https://example.com/rss", {})
    assert [r["id"] for r in rows] == ["v2"]
    assert "CVE-2026-12345" in rows[0]["body"]


def test_raw_feed_fetch_preserves_case_sensitive_publication_date(monkeypatch):
    body = b'<rss version="2.0"><channel><item><guid>HCSEC-2026-12</guid><title>HCSEC-2026-12 Security advisory</title><link>https://example.com/advisory</link><pubDate>Tue, 01 Dec 2026 12:00:00 GMT</pubDate><description>Affected components and fixed versions are in this security advisory.</description></item></channel></rss>'

    class Response:
        content = body

        @staticmethod
        def raise_for_status():
            pass

    client = PublicClient({})
    monkeypatch.setattr(client.session, "request", lambda *a, **kw: Response())
    rows = enterprise.security_feed(
        client.get("https://example.com/feed", raw=True), "https://example.com/feed", {}
    )
    assert rows[0]["published"].startswith("2026-12-01T12:00:00")


def test_anolis_uses_only_published_security_errata_and_omits_workflow_staff():
    entry = {
        "id": 123,
        "advisory_id": "ANSA-2026:12",
        "is_publish": True,
        "synpopsis": "kernel security update",
        "description": "CVE-2026-12345: affected kernel versions require updating.",
        "solution": "yum update --advisory ANSA-2026:12",
        "update_user": "private-staff-identity",
        "product": [],
    }
    rows = enterprise.anolis(
        {
            "status": {"code": 200},
            "data": {
                "data": [
                    entry,
                    {**entry, "id": 124, "is_publish": False},
                    {**entry, "id": 125, "advisory_id": "ANBA-2026:13"},
                ]
            },
        }
    )
    assert len(rows) == 1
    assert "private-staff-identity" not in rows[0]["body"]
    assert "update_user" not in rows[0]["extra"]["advisory_data"]["data"]
    assert rows[0]["extra"]["advisory_data"]["data"]["solution"] == entry["solution"]
    assert "yum update" in rows[0]["body"]
    with pytest.raises(ValueError):
        enterprise.anolis({"status": {"code": 403}})


def test_opencloudos_accepts_csaf_vex_and_preserves_fixed_products():
    index = "https://security.opencloudos.tech/api/v1/vms/public-info/advisories"
    detail = (
        "https://security.opencloudos.tech/api/v1/vms/public-info/csaf/OCSA-2026:12"
    )
    client = Client(
        {
            index: {
                "code": 0,
                "data": [
                    {
                        "sa_id": "OCSA-2026:12",
                        "synopsis": "kernel security update",
                        "publish_date": "2026-12-01",
                        "update_date": "2026-12-02",
                    }
                ],
            },
            detail: {
                "document": {
                    "category": "csaf_vex",
                    "notes": [
                        {"text": "Official kernel vulnerability guidance with fixes."}
                    ],
                },
                "vulnerabilities": [
                    {
                        "cve": "CVE-2026-12345",
                        "product_status": {"fixed": ["fixed-kernel-package"]},
                    }
                ],
            },
        }
    )
    rows = enterprise.opencloudos(client, index, 20)
    assert "fixed-kernel-package" in rows[0]["body"]
    assert rows[0]["extra"]["advisory_data"]["data"]["vulnerabilities"][0]["cve"] == "CVE-2026-12345"
    assert rows[0]["published"] != rows[0]["modified"]
    assert client.calls[1][1]["cache_key"] == "2026-12-02"
    client.pages[index] = {"code": 401, "data": []}
    with pytest.raises(ValueError):
        enterprise.opencloudos(client, index, 20)


def test_servicenow_anonymous_portal_never_ingests_private_or_hidden_api_rows():
    index = "https://trust.servicenow.com/notifications"
    team = "a5e8e29f-fca6-4cb2-8b9d-3bcc29ac17ed"
    row = {
        "id": "public-advisory",
        "teamId": team,
        "published": True,
        "shouldDisplay": True,
        "accessLevel": "public",
        "type": "security_advisory",
        "title": "Public advisory",
        "description": "Official public security guidance and remediation for customer instances.",
        "publishedDate": "2026-12-01",
    }
    encoded = base64.b64encode(b"public-sdk-example").decode()
    script = (
        'x="public-bootstrap",y=atob("' + encoded + '");z=`Basic ${btoa(`${x}:${y}`)}`'
    )
    client = Client(
        {
            index: '<script src="/static/index-test.js"></script>',
            "https://trust.servicenow.com/static/index-test.js": script,
            "https://backend.trustcloud.ai/auth/public/login": {
                "teamId": team,
                "token": "anonymous-test-token",
            },
            "https://backend.trustcloud.ai/trustshare/notifications": [
                row,
                {**row, "id": "private", "accessLevel": "private"},
                {**row, "id": "hidden", "shouldDisplay": False},
                {**row, "id": "draft", "published": False},
            ],
        }
    )
    rows = enterprise.public_portal(client, index)
    assert [r["id"] for r in rows] == ["public-advisory"]
    assert "anonymous-test-token" not in json.dumps(rows)
    client.pages["https://backend.trustcloud.ai/auth/public/login"]["teamId"] = (
        "another-tenant"
    )
    with pytest.raises(ValueError, match="tenant"):
        enterprise.public_portal(client, index)


def test_zoom_uses_article_main_instead_of_navigation_main():
    index = "https://www.zoom.com/en/trust/security-bulletin/"
    detail = index + "ZSB-26024/"
    client = Client(
        {
            index: '<tbody><tr><td><a href="ZSB-26024/">ZSB-26024</a></td><td>Origin validation vulnerability</td><td>High</td><td>CVE-2026-12345</td><td>11/10/2026</td><td>12/01/2026</td></tr></tbody>',
            detail: '<main class="nav-main">Navigation only</main><main class="content-max-width"><h1>Origin validation vulnerability</h1><p>Clients before the fixed version are affected; upgrade to the patched client.</p></main>',
        }
    )
    rows = enterprise.html_rows("zoom", client, index, 20)
    assert "patched client" in rows[0]["body"]
    assert "Navigation only" not in rows[0]["body"]
