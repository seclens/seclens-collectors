import json

import pytest

from shared.publisher_sources import collect


class Client:
    def __init__(self, body):
        self.body = body
        self.calls = []

    def get(self, url, **options):
        self.calls.append((url, options))
        return self.body


def test_vates_sorts_recent_updates_and_keeps_periods_separate():
    first = {
        "id": "VSA-2026-062",
        "title": "Xen Orchestra security update",
        "published": "2026-11-10",
        "updated": "2026-12-02",
        "severity": "Important",
        "products": ["Xen Orchestra"],
        "cve": ["CVE-2026-133469"],
        "path": "/security-advisories/advisories/2026/vates-sa-2026-062",
    }
    newer = dict(first, id="VSA-2026-063", published="2026-12-01", updated=None)
    old_copy = dict(first, updated="2026-11-11", severity="Low")
    rows = collect(
        "vates_security",
        {},
        Client(json.dumps({"advisories": [old_copy, newer, first]})),
    )
    assert [r["source"]["external_id"] for r in rows] == [
        "VSA-2026-062",
        "VSA-2026-063",
    ]
    assert rows[0]["content"]["published_at"].startswith("2026-11-10")
    assert rows[0]["extra"]["modified_at"].startswith("2026-12-02")
    assert rows[0]["severity"] == "high"


def test_mitel_keeps_one_notice_for_multiple_cves():
    html = """<table><thead><tr><th></th><th>Advisory ID</th><th>CVE#</th>
    <th>Severity</th><th>Publish Date</th><th>Last Updated</th></tr></thead>
    <tbody><tr><td><a href="/support/advisories/notice">MiCollab security update</a></td>
    <td>MISA-2026-0012</td><td>CVE-2026-133303, CVE-2026-133323</td>
    <td>critical</td><td>2026-11-16</td><td>2026-11-24</td></tr></tbody></table>"""
    (row,) = collect("mitel_security", {}, Client(html))
    assert row["source"]["external_id"] == "MISA-2026-0012"
    assert row["extra"]["cves"] == ["CVE-2026-133303", "CVE-2026-133323"]
    with pytest.raises(ValueError, match="outside the configured publisher"):
        collect(
            "mitel_security",
            {},
            Client(
                html.replace(
                    "/support/advisories/notice", "https://example.org/advisory"
                )
            ),
        )


def test_acronis_keeps_public_fixed_versions_without_detail_or_reporter_data():
    client = Client(
        json.dumps(
            {
                "items": [
                    {
                        "id": "SEC-123",
                        "summary": "Security update for the backup plugin",
                        "cve": "CVE-2026-10001",
                        "published": "2026-12-02",
                        "severity": {"name": "high"},
                        "description": "Full technical description",
                        "credits": [{"text": "Reporter name"}],
                        "products": [
                            {
                                "name": "Backup plugin",
                                "patched": "1.2.3",
                                "platforms": ["Linux"],
                            }
                        ],
                    }
                ]
            }
        )
    )
    (row,) = collect("acronis_security", {}, client)
    assert len(client.calls) == 1
    assert row["extra"]["fixed_versions"] == [
        {"product": "Backup plugin", "version": "1.2.3", "platforms": ["Linux"]}
    ]
    assert row["source"]["origin_url"].endswith("/advisories/SEC-123")
    assert "1.2.3" in row["content"]["body_text"]
    assert "Full technical description" not in row["content"]["body_text"]


@pytest.mark.parametrize(
    ("slug", "host", "title", "summary", "category", "label"),
    [
        (
            "nable_security",
            "status.n-able.com",
            "N-central HF5 Release Notes",
            "Critical security update for N-central.",
            "N-central",
            "official-source",
        ),
        (
            "securityweek_incidents",
            "www.securityweek.com",
            "Incident reported",
            "A business published an incident notice.",
            "Data Breaches",
            "security-news",
        ),
        (
            "vulncheck_research",
            "www.vulncheck.com",
            "Research on security risks",
            "Observed exploitation activity in the wild.",
            "Research",
            "security-research",
        ),
    ],
)
def test_selected_feeds_keep_only_appropriate_publisher_metadata(
    slug, host, title, summary, category, label
):
    selected = f"""
    <item><guid>selected</guid><title>{title}</title><link>https://{host}/selected/</link>
    <category>{category}</category><description>{summary}</description>
    <pubDate>Mon, 07 Dec 2026 13:00:00 GMT</pubDate></item>"""
    ordinary = f"""
    <item><guid>ordinary</guid><title>N-central product development</title><link>https://{host}/ordinary/</link>
    <category>Product news</category><description>Ordinary feature updates and release news.</description></item>"""
    feed = f'<rss version="2.0"><channel>{selected}{ordinary}</channel></rss>'
    (row,) = collect(slug, {}, Client(feed))
    assert row["source"]["external_id"] == "selected"
    assert row["labels"] == [label]
    assert row["content"]["summary"] == summary
    assert row["content"]["published_at"] == "2026-12-07T13:00:00+00:00"
    assert row["extra"]["primary_source"] == (slug != "securityweek_incidents")
    assert collect(slug, {}, Client(feed.replace(selected, ""))) == []
    with pytest.raises(ValueError, match="feed contains no entries"):
        collect(slug, {}, Client("<rss><channel></channel></rss>"))
