import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from shared import weekly_sources as ws

ROOT = Path(__file__).resolve().parents[1]
NEW_SLUGS = (
    "bleepingcomputer_security",
    "therecord",
    "sans_isc_diaries",
    "zimbra_security_advisories",
    "ivanti_security_updates",
    "greynoise_blog",
    "oss_security",
    "secrss",
)


class FakeClient:
    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def get(self, url, hosts, **options):
        self.calls.append(url)
        for key, value in self.mapping.items():
            if key in url:
                return value
        raise AssertionError("Unexpected fetch: " + url)


def feed(items, *, feed_tag="item"):
    return (
        '<?xml version="1.0"?>'
        '<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>'
        + "".join(items)
        + "</channel></rss>"
    )


def rss_item(title, link, description="", date="", creator="", category=""):
    return (
        "<item>"
        f"<title>{title}</title><link>{link}</link><guid>{link}</guid>"
        f"<pubDate>{date}</pubDate>"
        + (f"<dc:creator>{creator}</dc:creator>" if creator else "")
        + (f"<category>{category}</category>" if category else "")
        + f"<description>{description}</description></item>"
    )


def test_new_collectors_have_complete_package():
    for slug in NEW_SLUGS:
        folder = ROOT / "collectors" / slug
        for name in (
            "collector.py",
            "manifest.json",
            "README.md",
            "config.example.yaml",
            "requirements.txt",
        ):
            assert (folder / name).is_file(), f"{slug} missing {name}"
        manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
        assert manifest["slug"] == slug
        assert manifest["entrypoint"] == "collector:main"
        assert manifest["ui"]["group_slug"]
        assert manifest["collection"]["allowed_hosts"]


def test_bleepingcomputer_drops_sponsored_and_non_security_items():
    body = feed(
        [
            rss_item(
                "Fake fixes in Codex GitHub Issues push malware",
                "https://www.bleepingcomputer.com/news/security/fake-fixes/",
                "Threat actors are replying to GitHub bug reports with fake fixes.",
                "Sat, 19 Dec 2026 10:26:32 -0500",
                creator="Ax Sharma",
                category="Security",
            ),
            rss_item(
                "Chatbots Are Your Frontline",
                "https://www.bleepingcomputer.com/news/security/chatbots/",
                "Anaconda explains why organizations need automated security testing.",
                "Fri, 18 Dec 2026 10:00:10 -0500",
                creator="Sponsored by Anaconda",
                category="Security",
            ),
            rss_item(
                "A deal on software",
                "https://www.bleepingcomputer.com/deals/2026/thing/",
                "Promotion page outside the security news section.",
                "Fri, 18 Dec 2026 09:00:00 -0500",
                creator="Staff",
                category="Deals",
            ),
        ]
    )
    client = FakeClient({"bleepingcomputer.com/feed": body})
    (record,) = ws.collect("bleepingcomputer_security", {}, client)
    assert record["content"]["title"].startswith("Fake fixes")
    assert record["content"]["published_at"].startswith("2026-12-19T15:26:32")
    assert record["extra"]["content_scope"] == "media_feed_summary"
    assert record["extra"]["author"] == "Ax Sharma"
    assert record["labels"] == ["security-news"]


def test_sans_isc_drops_stormcast_and_unescapes_entities():
    body = feed(
        [
            rss_item(
                "ISC Stormcast For Friday, December 18th, 2026 https://isc.sans.edu/podcastdetail/10224, (Fri, Dec 18th)",
                "https://isc.sans.edu/diary/rss/33640",
                "",
                "Fri, 18 Dec 2026 03:05:10 GMT",
            ),
            rss_item(
                "Probing for AI Tooling: MCP Scans and AI-Named SSH Logins &#x5b;Guest Diary&#x5d;, (Thu, Dec 17th)",
                "https://isc.sans.edu/diary/rss/33596",
                "This is a Guest Diary by Mishal Thomas, an ISC intern as part of the BACS program.",
                "Thu, 17 Dec 2026 11:41:08 GMT",
            ),
        ]
    )
    client = FakeClient({"isc.sans.edu/rssfeed.xml": body})
    (record,) = ws.collect("sans_isc_diaries", {}, client)
    assert "[Guest Diary]" in record["content"]["title"]
    assert "Stormcast" not in record["content"]["title"]
    assert "diary" in record["labels"]


def test_ivanti_keeps_only_security_bulletins():
    body = feed(
        [
            rss_item(
                "December 2026 Patch Tuesday",
                "https://www.ivanti.com/blog/december-2026-patch-tuesday",
                "Monthly security updates for Ivanti product families are listed here.",
                "Tue, 08 Dec 2026 22:13:41 Z",
            ),
            rss_item(
                "Quick Relief for QR Code Security",
                "https://www.ivanti.com/blog/qr-code-security",
                "QR codes help people move around the connected world.",
                "Thu, 26 Nov 2026 13:00:07 Z",
            ),
            rss_item(
                "November 2026 Patch Tuesday",
                "https://www.ivanti.com/blog/november-2026-patch-tuesday",
                "Security fixes released for November across supported versions.",
                "Tue, 10 Nov 2026 21:46:16 Z",
            ),
        ]
    )
    client = FakeClient({"ivanti.com/blog": body})
    records = ws.collect("ivanti_security_updates", {}, client)
    assert [r["content"]["title"] for r in records] == [
        "December 2026 Patch Tuesday",
        "November 2026 Patch Tuesday",
    ]


def test_greynoise_keeps_telemetry_posts_and_drops_announcements():
    body = feed(
        [
            rss_item(
                "ThreatWatch: NemesIIS (CVE-2026-142748) Tracker",
                "https://www.greynoise.io/blog/threatwatch-nemesiis-cve-2026-142748-tracker",
                "GreyNoise is tracking threat activity assessed to be related to CVE-2026-142748.",
                "Wed, 09 Dec 2026 00:00:00 GMT",
            ),
            rss_item(
                "GreyNoise Releases AI Threats Tracker",
                "https://www.greynoise.io/blog/ai-threats-tracker",
                "GreyNoise is tracking Internet attack activity with detectable signs of AI.",
                "Fri, 04 Dec 2026 00:00:00 GMT",
            ),
            rss_item(
                "Now Available: Intelligence Dashboard in the GreyNoise Platform",
                "https://www.greynoise.io/blog/intelligence-dashboard",
                "The new dashboard shows attack surface coverage in the platform.",
                "Tue, 21 Jul 2026 00:00:00 GMT",
            ),
        ]
    )
    client = FakeClient({"greynoise.io/blog/rss.xml": body})
    (record,) = ws.collect("greynoise_blog", {}, client)
    assert "NemesIIS" in record["content"]["title"]
    assert "cve:CVE-2026-142748" in record["labels"]


ZIMBRA_TABLE = """
<h1>Zimbra Security Advisories</h1>
<table>
<tr><th>Bug#</th><th>Summary</th><th>CVE-ID</th><th>CVSS Score</th>
<th>Zimbra Rating</th><th>Fix Release or Patch Version</th><th>Reporter</th></tr>
<tr><td>123</td><td>Fixed a local privilege escalation vulnerability by restricting sudo.</td>
<td><a href="https://nvd.nist.gov/vuln/detail/CVE-2026-93640">CVE-2026-93640</a></td>
<td>7.8</td><td>High</td><td>10.1.23</td><td>Jonah Burgess (Rapid7)</td></tr>
<tr><td></td><td>Fixed a command injection vulnerability in the zmauditswatch tool.</td>
<td>TBD</td><td>TBD</td><td>-</td><td>10.1.23</td><td>Anonymous</td></tr>
<tr><td></td><td>Older issue in 10.1.21.</td><td>CVE-2026-100000</td><td>TBD</td><td>-</td>
<td>10.1.21</td><td>Someone</td></tr>
<tr><td></td><td>Oldest issue in 10.1.19.</td><td>TBD</td><td>TBD</td><td>-</td>
<td>10.1.19</td><td>Someone</td></tr>
</table>
"""


def test_zimbra_parses_table_without_fabricating_dates():
    rows = ws.parse_zimbra_table(
        ZIMBRA_TABLE, "https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories", 2
    )
    assert [r["fix"] for r in rows] == ["10.1.23", "10.1.23", "10.1.21"]
    first = rows[0]
    assert first["cves"] == ["CVE-2026-93640"]
    assert first["cvss"] == "7.8"
    assert first["reporter"] == "Jonah Burgess (Rapid7)"
    assert first["identifier"].startswith("zimbra:10.1.23:")

    client = FakeClient({"wiki.zimbra.com": ZIMBRA_TABLE})
    records = ws.collect("zimbra_security_advisories", {}, client)
    assert len(records) == 4
    assert all(r["content"]["published_at"] is None for r in records)
    assert records[0]["severity"] == "High"
    assert records[1]["severity"] is None
    assert records[0]["extra"]["publication_date_available"] is False


def test_zimbra_rejects_changed_table_structure():
    with pytest.raises(ValueError, match="header"):
        ws.parse_zimbra_table(
            "<table><tr><th>Summary</th><th>CVE-ID</th><th>Fix Release</th></tr></table>",
            "https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories",
            2,
        )
    broken = ZIMBRA_TABLE.replace(
        "<td>Anonymous</td></tr>", "<td>Anonymous</td><td>extra</td></tr>"
    )
    with pytest.raises(ValueError, match="width"):
        ws.parse_zimbra_table(
            broken, "https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories", 2
        )


OSS_MONTH = """
<ul>
<li><a href="19/1">CVE-2026-140125: Apache Pinot: Row-level security bypass</a>
 (Xiang Fu &lt;xiangfu@...che.org&gt;)</li>
<li><a href="19/2">Weekly maintenance notice</a> (Ops)</li>
</ul>
"""

OSS_DETAIL = """<html><body><pre>
Message-ID: &lt;abc@apache.org&gt;
Date: Sat, 19 Dec 2026 00:18:33 +0000
From: Xiang Fu &lt;xiangfu@...che.org&gt;
To: oss-security@...ts.openwall.com
Subject: CVE-2026-140125: Apache Pinot: Row-level security bypass

Apache Pinot before 1.6.2 allows row-level security bypass in single-stage GAPFILL.
</pre></body></html>
"""


def test_oss_security_filters_month_index_and_reads_detail():
    messages = ws.parse_oss_month(
        OSS_MONTH, "https://www.openwall.com/lists/oss-security/2026/12/"
    )
    assert messages[0]["id"] == "/lists/oss-security/2026/12/19/1"
    assert messages[0]["author"].startswith("Xiang Fu")
    assert messages[0]["sort"] == (2026, 12, 19, 1)

    now = datetime.now(timezone.utc)
    month = f"{now.year:04d}/{now.month:02d}"
    month_url = f"https://www.openwall.com/lists/oss-security/{month}/"
    detail_url = month_url + "19/1"
    state = {}
    client = FakeClient(
        {
            "19/1": OSS_DETAIL,
            month_url: OSS_MONTH,
            "/lists/oss-security/": "<ul></ul>",
        }
    )
    # Only the CVE-labelled message is eligible; the notice is skipped.
    items = ws.collect("oss_security", state, client)
    assert [i["source"]["external_id"] for i in items] == [
        f"/lists/oss-security/{month}/19/1"
    ]
    assert items[0]["content"]["published_at"].startswith("2026-12-19T00:18:33")
    assert "row-level security bypass" in items[0]["content"]["body_text"]

    # Already delivered records are not re-fetched.
    from datetime import timedelta

    previous = (now.replace(day=1) - timedelta(days=1))
    previous_url = f"https://www.openwall.com/lists/oss-security/{previous.year:04d}/{previous.month:02d}/"
    state["records"] = {f"/lists/oss-security/{month}/19/1": "fp"}
    client2 = FakeClient({month_url: OSS_MONTH, previous_url: "<ul></ul>"})
    assert ws.collect("oss_security", state, client2) == []


SECRSS_LIST = """
<ul id="article-list">
<li class="list-item"><h2 class="title"><a href="https://www.secrss.com/articles/96706" title="近两周数十家政企遭AI攻击">
近两周数十家政企遭AI攻击</a></h2>
<div class="meta"><span class="tag"><a>网络攻击</a></span>
<span class="author"><a>安全内参</a></span><span class="time">2026-12-18</span></div>
<p class="intro">澳大利亚网络安全事件激增，近两周至少有30家政企机构遭到网络攻击。</p></li>
<li class="list-item"><h2 class="title"><a href="https://www.secrss.com/articles/16751" title="安全内参长期招募">安全内参长期招募</a></h2>
<div class="meta"><span class="time">2021-01-05</span></div>
<p class="intro">招募启事</p></li>
</ul>
"""

SECRSS_ARTICLE = """
<article><h1>近两周数十家政企遭AI攻击</h1>
<div class="info">2026-12-18</div>
<div class="article-body"><p>澳大利亚网络安全事件激增，近两周至少有30家政企机构遭到网络攻击，
AI或为重要工具，澳总理因此决定紧急召集国家内阁会议，商讨应对之策。前情回顾：欧盟 CERT 紧急预警，
圣诞假期政府将遭遇大规模 AI 攻击；微软 IIS 漏洞引发 AI 攻击自动化扩散。</p></div>
</article>
"""


def test_secrss_reads_list_and_article_body():
    entries = ws.parse_secrss_list(SECRSS_LIST, "https://www.secrss.com/")
    assert entries[0]["id"] == "/articles/96706"
    assert entries[0]["title"] == "近两周数十家政企遭AI攻击"
    assert entries[0]["date"] == "2026-12-18"
    assert entries[0]["tag"] == "网络攻击"

    client = FakeClient(
        {
            "/articles/96706": SECRSS_ARTICLE,
            "secrss.com/": SECRSS_LIST,
        }
    )
    (record,) = ws.collect("secrss", {}, client)
    assert record["content"]["language"] == "zh"
    assert "澳大利亚网络安全事件激增" in record["content"]["body_text"]
    assert record["content"]["published_at"].startswith("2026-12-17T16:00:00")
    assert record["extra"]["primary_source"] is False
    assert record["extra"]["tag"] == "网络攻击"


def test_feed_entries_reject_bad_links():
    with pytest.raises(ValueError, match="Invalid feed entry link"):
        ws.feed_entries(
            feed([rss_item("t", "javascript:alert(1)", "x", "")]),
            "https://example.com/feed",
        )


def test_client_rejects_urls_outside_allowed_hosts():
    client = ws.Client({})
    with pytest.raises(ValueError, match="outside the configured publisher"):
        client.get("https://evil.example/feed", ["www.example.com"])
