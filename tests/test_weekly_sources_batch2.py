import json
from pathlib import Path

from shared import weekly_sources_batch2 as b2

ROOT = Path(__file__).resolve().parents[1]
NEW_SLUGS = (
    "darkwebinformer",
    "hibp_breaches",
    "ransomlook",
    "zerotier_security",
    "tailscale_security",
    "rustdesk_releases",
    "oray_security",
    "anydesk_security",
    "huorong_virus_report",
    "securityaffairs",
    "cyberscoop",
    "thedfirreport",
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


def feed(items):
    return (
        '<?xml version="1.0"?>'
        '<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>'
        + "".join(items)
        + "</channel></rss>"
    )


def rss_item(title, link, description="", date="", guid=""):
    return (
        "<item>"
        f"<title>{title}</title><link>{link}</link>"
        + (f"<guid>{guid}</guid>" if guid else "")
        + f"<pubDate>{date}</pubDate>"
        + f"<description><![CDATA[{description}]]></description></item>"
    )


def test_batch2_collectors_have_complete_package():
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


def test_darkwebinformer_marks_unverified_claims():
    body = feed(
        [
            rss_item(
                "MongoDB Ops Manager Flaw CVE-2026-155101 Allows Takeover",
                "https://darkwebinformer.com/mongodb-ops-manager-flaw/",
                "Threat actors claim to be selling access to MongoDB Ops Manager servers.",
                "Wed, 23 Dec 2026 18:10:16 +0000",
            )
        ]
    )
    client = FakeClient({"darkwebinformer.com/rss/": body})
    (item,) = b2.collect("darkwebinformer", {}, client)
    assert "unverified-claim" in item["labels"]
    assert item["extra"]["unverified"] is True
    assert item["extra"]["content_scope"] == "unverified_claim_feed_summary"
    assert "cve:CVE-2026-155101" in item["labels"]


def test_hibp_parses_breached_account_count():
    body = feed(
        [
            rss_item(
                "Stanley Black &amp; Decker - 4,571,203 breached accounts",
                "https://haveibeenpwned.com/Breach/StanleyBlackAndDecker",
                "In December 2026, the Redwire extortion group claimed to have breached "
                "tool manufacturer Stanley Black &amp; Decker.",
                "Wed, 23 Dec 2026 18:38:13 Z",
                guid="StanleyBlackAndDecker",
            )
        ]
    )
    client = FakeClient({"haveibeenpwned.com/feed/breaches/": body})
    (item,) = b2.collect("hibp_breaches", {}, client)
    assert item["extra"]["breached_accounts"] == 4571203
    assert item["extra"]["breach_name"] == "Stanley Black & Decker"
    assert "verified-breach" in item["labels"]


def test_ransomlook_splits_victim_and_group_with_fallback_body():
    body = feed(
        [
            rss_item(
                "FIBONA GmbH By payload",
                "https://www.ransomlook.io//group/payload",
                "FIBONA GmbH is a German family-owned company based in Wiesbaden focused on real estate.",
                "Sat, 26 Dec 2026 23:23:08 GMT",
                guid="aaaa",
            ),
            rss_item(
                "ORIX Asia Capital Limited By team13",
                "https://www.ransomlook.io//group/team13",
                "",
                "Sat, 26 Dec 2026 22:00:00 GMT",
                guid="bbbb",
            ),
        ]
    )
    client = FakeClient({"ransomlook.io/rss.xml": body})
    first, second = b2.collect("ransomlook", {}, client)
    assert first["extra"]["victim"] == "FIBONA GmbH"
    assert first["extra"]["group"] == "payload"
    assert first["source"]["origin_url"] == "https://www.ransomlook.io/group/payload"
    assert second["extra"]["victim"] == "ORIX Asia Capital Limited"
    assert "feed description not provided" in second["content"]["body_text"]


def test_zerotier_uses_release_notes_and_falls_back_when_empty():
    body = (
        '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">'
        "<entry><id>tag:github.com,2008:Repository/9647856/1.16.2</id>"
        "<link rel='alternate' type='text/html' href='https://github.com/zerotier/ZeroTierOne/releases/tag/1.16.2'/>"
        "<title>ZeroTier One 1.16.2</title><updated>2026-05-28T20:21:10Z</updated>"
        "<content type='html'>&lt;ul&gt;&lt;li&gt;Fixed line endings for the Windows ARM x64 installer and updated controller schema.&lt;/li&gt;&lt;/ul&gt;</content>"
        "</entry>"
        "<entry><id>tag:github.com,2008:Repository/9647856/1.16.0</id>"
        "<link rel='alternate' type='text/html' href='https://github.com/zerotier/ZeroTierOne/releases/tag/1.16.0'/>"
        "<title>ZeroTier One 1.16.0</title><updated>2026-03-01T00:00:00Z</updated>"
        "<content type='html'></content></entry></feed>"
    )
    client = FakeClient({"ZeroTierOne/releases.atom": body})
    first, second = b2.collect("zerotier_security", {}, client)
    assert "Fixed line endings" in first["content"]["body_text"]
    assert first["extra"]["repository"] == "zerotier/ZeroTierOne"
    assert "release notes not provided" in second["content"]["body_text"]


def test_tailscale_adds_description_sentence_to_bulletin_id():
    body = (
        '<?xml version="1.0"?><rss version="2.0"><channel>'
        '<item><title>TS-2026-019</title>'
        "<link>https://tailscale.com/security-bulletins/#ts-2026-019</link>"
        "<pubDate>Wed, 02 Dec 2026 00:00:00 GMT</pubDate>"
        "<description><![CDATA[<p><strong><em>Description</em></strong>: The Tailscale Kubernetes "
        "operator's API server proxy trusted a forged source address from a local process. "
        "</p><h4>What happened?</h4><p>Details.</p>]]></description></item>"
        "</channel></rss>"
    )
    client = FakeClient({"security-bulletins/index.xml": body})
    (item,) = b2.collect("tailscale_security", {}, client)
    assert item["content"]["title"].startswith("Tailscale TS-2026-019: The Tailscale Kubernetes")
    assert item["extra"]["advisory_id"] == "TS-2026-019"


def test_rustdesk_skips_nightly_release():
    body = (
        '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">'
        "<entry><id>tag:repo/nightly</id>"
        "<link rel='alternate' href='https://github.com/rustdesk/rustdesk/releases/tag/nightly'/>"
        "<title>nightly</title><updated>2026-12-27T01:50:04Z</updated>"
        "<content type='html'>Nightly build with the latest changes and fixes from master.</content></entry>"
        "<entry><id>tag:repo/1.5.5</id>"
        "<link rel='alternate' href='https://github.com/rustdesk/rustdesk/releases/tag/1.5.5'/>"
        "<title>1.5.5</title><updated>2026-12-09T01:10:08Z</updated>"
        "<content type='html'>Release notes for the 1.5.5 stable build with fixes.</content></entry></feed>"
    )
    client = FakeClient({"rustdesk/releases.atom": body})
    (item,) = b2.collect("rustdesk_releases", {}, client)
    assert item["content"]["title"] == "RustDesk 1.5.5"
    assert item["extra"]["repository"] == "rustdesk/rustdesk"


def test_cyberscoop_filters_sister_sites():
    body = feed(
        [
            rss_item(
                "Exposed servers reveal AI agents",
                "https://cyberscoop.com/exposed-servers/",
                "Researchers uncovered a record of five hacking campaigns targeting US agencies.",
                "Thu, 24 Dec 2026 18:55:23 +0000",
            ),
            rss_item(
                "Pentagon unveils new cyber strategy",
                "https://defensescoop.com/2026/12/24/cyber-strategy/",
                "The long-awaited document was signed off by the Secretary of Defense.",
                "Thu, 24 Dec 2026 17:36:29 +0000",
            ),
        ]
    )
    client = FakeClient({"cyberscoop.com/feed/": body})
    (item,) = b2.collect("cyberscoop", {}, client)
    assert item["source"]["origin_url"] == "https://cyberscoop.com/exposed-servers/"
    assert "policy" in item["labels"]


ORAY_LIST = """
<div class="list">
<a href="/index.php?m=&c=page&a=view&id=71">【2026年第9期 安全通告】贝锐蒲公英控制台接口存在校验缺陷漏洞</a>
<a href="/index.php?m=&c=page&a=view&id=70">关于 11 月白帽奖励发放延期的公告</a>
<a href="/index.php?m=&c=page&a=view&id=69">【2026年第8期 安全通告】花生壳存在SSRF漏洞</a>
</div>
"""

ORAY_DETAIL = """
<html><body>
<div class="article_header">【2026年第9期 安全通告】贝锐蒲公英控制台接口存在校验缺陷漏洞
发布日期： 2026/12/25</div>
<div class="article_body"><p>漏洞概述：部分接口未做好完整的身份校验与权限控制，
攻击者在特定条件下可能绕过身份校验获取敏感信息。</p><p>漏洞已修复。</p></div>
</body></html>
"""


def test_oray_keeps_only_security_notices_and_reads_detail():
    entries = b2.parse_oray_list(ORAY_LIST, "https://security.oray.com/")
    assert [e["id"] for e in entries] == ["oray-71", "oray-69"]
    body, published = b2.parse_oray_detail(ORAY_DETAIL)
    assert "身份校验" in body
    assert published.startswith("2026-12-25T00:00:00+08:00")

    client = FakeClient(
        {
            "a=view&id=71": ORAY_DETAIL,
            "a=view&id=69": ORAY_DETAIL.replace("第9期", "第8期"),
            "c=page&a=index": ORAY_LIST,
        }
    )
    items = b2.collect("oray_security", {}, client)
    assert [i["source"]["external_id"] for i in items] == ["oray-71", "oray-69"]


HUORONG_LIST = """
<ul><li class="wow">
<a href="/document/tech/vir_report/2125">
  <div class="hnbt_time"><p>2026-12-25</p></div>
  <div class="std_title4">“好心”回复藏“祸心”：GitHub“清理缓存”命令别乱复制</div>
  <div class="hnbt_parga"><p>攻击者伪装成普通用户诱导执行恶意 PowerShell 命令并植入窃密木马。</p></div>
</a></li></ul>
"""

HUORONG_DETAIL = """
<html><body><div class="casedet_wrap_bt_text">
<p>近日，有用户向火绒安全实验室反馈：在 GitHub 项目 Issue 讨论区复制了一条看似清理缓存的
PowerShell 命令，随后电脑被植入名为 upd.exe 的窃密木马，具备截屏、盗取浏览器密码与聊天记录的能力。</p>
</div></body></html>
"""


def test_huorong_reads_list_and_article_body():
    entries = b2.parse_huorong_list(HUORONG_LIST, "https://www.huorong.cn/document/tech/vir_report")
    assert entries[0]["id"] == "huorong-2125"
    assert entries[0]["date"] == "2026-12-25"
    assert "upd.exe" in b2.parse_huorong_detail(HUORONG_DETAIL)

    client = FakeClient(
        {
            "/document/tech/vir_report/2125": HUORONG_DETAIL,
            "huorong.cn/document/tech/vir_report": HUORONG_LIST,
        }
    )
    (item,) = b2.collect("huorong_virus_report", {}, client)
    assert item["content"]["language"] == "zh"
    assert item["content"]["published_at"].startswith("2026-12-24T16:00:00")
    assert "upd.exe" in item["content"]["body_text"]


ANYDESK_ROWS = [
    {
        "title": "AnyDesk Security Advisory",
        "text": "AnyDesk Security AdvisorySecurity· Published Fri, Nov 20, 2026"
        "AnyDesk has published two security advisories for Java4Shell and NGINX2Root: "
        "Please visit the below link: https://trust.anydesk.com/faq#security-advisories"
        "Opens in new tab Thank you, AnyDesk Security TeamRead moreRead more about AnyDesk Security Advisory",
        "links": ["https://trust.anydesk.com/faq#security-advisories"],
    },
    {
        "title": "Subscribe to AnyDesk Security Advisories",
        "text": "Subscribe to AnyDesk Security AdvisoriesSecurity· Published Thu, Nov 19, 2026"
        "Please subscribe to receive AnyDesk Security Advisories.",
        "links": [],
    },
]


def test_anydesk_parses_rendered_rows_and_skips_subscribe_notice():
    entries = b2.parse_anydesk_rows(ANYDESK_ROWS)
    (entry,) = entries
    assert entry["title"] == "AnyDesk Security Advisory"
    assert entry["published"].startswith("2026-11-20T00:00:00")
    assert "Java4Shell and NGINX2Root" in entry["body"]
    assert entry["links"] == ["https://trust.anydesk.com/faq#security-advisories"]
