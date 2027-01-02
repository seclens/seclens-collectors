import json
from pathlib import Path

from shared import weekly_sources_batch3 as b3

ROOT = Path(__file__).resolve().parents[1]
NEW_SLUGS = (
    "volexity_blog", "sekoia_blog", "dragos_blog", "censys_blog",
    "bitdefender_research", "groupib_blog", "intel471_blog", "silentpush_blog",
    "bitsight_blog", "aikido_blog", "endorlabs_blog", "anyrun_blog",
    "portswigger_research", "cloudsecurityalliance_blog", "ox_security_blog",
    "embracethered_blog", "qualys_threat_research", "cisa_newsroom",
    "cisa_ics_advisories", "msisac_advisories", "europol_newsroom", "waterisac",
    "ai_incident_database", "vulone_blog", "the_register_security",
    "krebs_on_security", "dark_reading", "arstechnica_security",
    "cybersecurity_dive", "industrial_cyber", "risky_business_news",
    "databreaches_net", "troy_hunt", "full_disclosure", "anquanke", "kanxue",
    "dwcon", "aqniu", "hackernews_cn", "secwiki", "murphysec_blog", "boannews",
    "virustotal_blog",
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


def test_batch3_collectors_have_complete_package():
    assert len(NEW_SLUGS) == 43
    for slug in NEW_SLUGS:
        folder = ROOT / "collectors" / slug
        for name in ("collector.py", "manifest.json", "README.md", "config.example.yaml", "requirements.txt"):
            assert (folder / name).is_file(), f"{slug} missing {name}"
        manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
        assert manifest["slug"] == slug
        assert manifest["entrypoint"] == "collector:main"
        assert manifest["ui"]["group_slug"]
        assert manifest["collection"]["allowed_hosts"]


def _feed(items):
    return (
        '<?xml version="1.0"?><rss version="2.0"><channel>'
        + "".join(items) + "</channel></rss>"
    )


def _item(title, link, description="", date="", guid=""):
    return (
        "<item>"
        f"<title>{title}</title><link>{link}</link>"
        + (f"<guid>{guid}</guid>" if guid else "")
        + f"<pubDate>{date}</pubDate>"
        + f"<description>{description}</description></item>"
    )


def test_generic_feed_applies_url_rewrite_and_exclude():
    body = _feed(
        [
            _item(
                "Anthropic 称开源维护者已修复漏洞",
                "http://0.0.0.0:8080/post/65072",
                "研究人员称开源维护者修复了其扫描器发现的 21,337 个漏洞，并同步公开了修复方式。",
                "Thu, 24 Dec 2026 10:51:00 +0800",
            ),
            _item(
                "招募：渠道合作伙伴",
                "http://0.0.0.0:8080/post/65073",
                "这是一条招聘/渠道广告，应被 exclude_title 过滤掉。",
                "Fri, 25 Dec 2026 10:51:00 +0800",
            ),
        ]
    )
    client = FakeClient({"hackernews.cc/feed": body})
    items = b3.collect("hackernews_cn", {}, client)
    assert len(items) == 1
    assert items[0]["source"]["origin_url"] == "https://hackernews.cc/post/65072"


def test_generic_feed_skips_entries_without_title_and_fills_short_body():
    body = _feed(
        [
            "<item><title></title><link>https://example.com/a</link><description>x</description><pubDate>Thu, 24 Dec 2026 10:51:00 +0000</pubDate></item>",
            _item("Short", "https://example.com/b", "", "Thu, 24 Dec 2026 10:51:00 +0000"),
        ]
    )
    client = FakeClient({"krebsonsecurity.com/feed": body})
    (item,) = b3.collect("krebs_on_security", {}, client)
    assert item["content"]["title"] == "Short"
    assert "原文链接" in item["content"]["body_text"]


def test_dragos_list_and_detail():
    html = """
    <div><a href="https://www.dragos.com/blog/turntag-ics-malware-struvite">TURNTAG ICS Malware: What Dragos Recommends</a></div>
    <div><a href="https://www.dragos.com/blog/introducing-dragos-emberai">What If Every Analyst Had 10 Years?</a></div>
    <div><a href="https://www.dragos.com/cybersecurity-platform/">Platform</a></div>
    """
    entries = b3.dragos_list(html, "https://www.dragos.com/blog")
    assert [e["id"] for e in entries] == [
        "dragos-turntag-ics-malware-struvite",
        "dragos-introducing-dragos-emberai",
    ]
    detail = """
    <html><head><meta property="article:published_time" content="2026-12-09T13:00:00"/></head>
    <body><div class="RichTextArticleBody"><p>TURNTAG is the 10th known ICS malware and has impacted 300+ Rockwell controllers in the water sector.</p></div></body></html>
    """
    body, published = b3.dragos_detail(detail, entries[0])
    assert "300+ Rockwell" in body
    assert published.startswith("2026-12-09T13:00:00")


def test_anquanke_list_sorts_newest_and_detail_parses_date():
    html = """
    <a href="/post/id/260182">旧的技术文章：Chrome V8 源码解析</a>
    <a href="/post/id/316768">AI黑客横扫新加坡：机场、医院、银行失守</a>
    """
    entries = b3.anquanke_list(html, "https://www.anquanke.com/")
    assert entries[0]["id"] == "anquanke-316768"
    detail = """
    <html><body><div>2026-12-31 11:57</div>
    <div class="content"><p>12 月 30 日，彭博社把新加坡这波连环泄露串到了一起：樟宜机场约 170 万名旅客信息泄露。</p></div>
    </body></html>
    """
    body, published = b3.anquanke_detail(detail, entries[0])
    assert "樟宜机场" in body
    assert published.startswith("2026-12-31T03:57:00")


def test_dwcon_list_sorts_and_parses_both_date_formats():
    html = '<a href="/post/5109">旧文章</a><a href="/post/5174">《人工智能法（草案）》来了，哪些数字安全赛道将迎来新机遇？</a>'
    entries = b3.dwcon_list(html, "https://www.dwcon.cn/")
    assert entries[0]["id"] == "dwcon-5174"
    detail_a = "<div class='detail'>" + "正文内容" * 30 + "</div><div>2026年12月31日</div>"
    _, pub_a = b3.dwcon_detail(detail_a, entries[0])
    assert pub_a.startswith("2026-12-31T00:00:00+08:00")
    detail_b = "<div class='detail'>" + "正文内容" * 30 + "</div><div>2026/12/30</div>"
    _, pub_b = b3.dwcon_detail(detail_b, entries[0])
    assert pub_b.startswith("2026-12-30T00:00:00+08:00")


def test_kanxue_list_reads_title_attribute_and_date():
    html = """
    <div class="media-body">
      <a href="http://bbs.kanxue.com/thread-294107.htm?style=1" class="article_url article_card" title="CVE-2020-6418利用链"></a>
      <div>本文首发于个人博客 2020 的第一个 v8 在野 0-day 利用链分析 作者: shark_pro 2026-12-31 17:22</div>
    </div>
    """
    (entry,) = b3.kanxue_list(html, "https://www.kanxue.com/")
    assert entry["id"] == "kanxue-294107"
    assert entry["title"] == "CVE-2020-6418利用链"
    assert entry["published"].startswith("2026-12-31T09:22:00")
    assert "v8" in entry["body"]


def test_aqniu_uses_json_api_and_sorts_latest(monkeypatch):
    class Resp:
        def raise_for_status(self):
            pass
        def json(self):
            return {"code": 200, "data": {"articles": [
                {"id": "1", "title": "2026年11月月报综述", "releaseTime": "2026-12-01",
                 "content": "月报正文" * 30, "authorName": "牛哥", "columnName": "月报年报"},
                {"id": "2", "title": "最新文章：AI 与后量子", "releaseTime": "2027-01-02",
                 "content": "最新正文" * 30, "authorName": "牛哥", "columnName": "市场动态"},
            ]}}
    monkeypatch.setattr(b3.requests, "post", lambda *a, **k: Resp())
    items = b3.collect("aqniu", {})
    assert items[0]["content"]["title"].startswith("最新文章")
    assert items[0]["source"]["external_id"] == "aqniu-2"


def test_secwiki_and_murphysec_lists():
    secwiki = """
    <a href="https://mp.weixin.qq.com/s/abc">Artex二开系列：反蜜罐的一些思考</a>
    <a href="https://github.com/x/y">netflow: 生产级企业全流量分析平台</a>
    <a href="https://www.sec-wiki.com/">首页</a>
    """
    entries = b3.secwiki_list(secwiki, "https://www.sec-wiki.com/")
    assert len(entries) == 2
    assert "聚合收录" in entries[0]["body"]
    murphy = """
    <a href="https://zhi.oscs1024.com/44061.html">数千万元被盗转，AI时代企业的软件风险怎么管？</a>
    <a href="https://zhi.oscs1024.com/5736.html">置顶 curl高危漏洞CVE-2023-38545即将公开</a>
    """
    entries = b3.murphysec_list(murphy, "https://www.murphysec.com/blog")
    assert entries[0]["id"] == "murphy-44061"
    detail = """
    <html><head><script type="application/ld+json">{"datePublished":"2026-12-30T19:03:33"}</script></head>
    <body><div class="entry-content"><p>这是墨知社区关于软件供应链安全的正文内容，涉及企业软件风险治理。</p></div></body></html>
    """
    body, pub = b3.murphysec_detail(detail, entries[0])
    assert "软件供应链" in body
    assert pub.startswith("2026-12-30T19:03:33")
