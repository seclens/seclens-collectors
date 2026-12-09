"""Offline tests for the CNETSEC (东方安全) security news collector.

Fixtures reproduce the publisher's page structure without storing article bodies.
"""

from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from collectors.cnetsec_news import collector
from collectors.cnetsec_news.collector import (
    BASE,
    NEWS,
    NEXT_PAGE,
    SLUG,
    UTC,
    NewsClient,
    article_id,
    collect,
    parse_detail,
    parse_listing,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cnetsec_news"
NOW = datetime(2026, 11, 28, 12, tzinfo=UTC)
START = NOW - timedelta(days=7)
LISTING_IDS = [
    "44130",
    "44128",
    "44126",
    "44125",
    "44123",
    "44122",
    "44120",
    "44118",
    "44116",
    "44112",
]


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


class FixtureClient:
    """Replays minimal page fixtures and rejects unexpected URLs."""

    def __init__(self) -> None:
        self.urls: list[str] = []
        self.pages = {NEWS: "list.html", NEXT_PAGE: "list-1_2.html"}

    def get(self, url: str) -> bytes:
        self.urls.append(url)
        if url in self.pages:
            return fixture(self.pages[url])
        if url.startswith(BASE + "/article/") and url.endswith(".html"):
            name = "article-" + url.rsplit("/", 1)[1]
            if (FIXTURES / name).exists():
                return fixture(name)
        raise AssertionError(f"unrecorded URL {url}")


def article(title: str, published: str, body: str, meta: str = "") -> bytes:
    return f"""<!doctype html><meta charset="utf-8">
        <meta name="description" content="{meta}" />
        <h2>{title}</h2><div class="article_info">责编： gltian ｜{published}</div>
        <div class="article">{body}</div>
        <div>上一篇：<a href="/article/1.html">older</a></div>
        <div>最新文章</div>""".encode()


class ListingTests(unittest.TestCase):
    def test_listing_keeps_ten_articles_and_a_next_page(self):
        entries, has_next = parse_listing(fixture("list.html"))
        self.assertEqual(list(entries), LISTING_IDS)
        self.assertTrue(has_next)
        self.assertEqual(entries["44123"], "《中国网络安全产业分析报告（2026年）》发布")

    def test_second_page_is_read_once(self):
        entries, has_next = parse_listing(fixture("list-1_2.html"))
        self.assertEqual(list(entries)[:3], ["44110", "44108", "44107"])
        self.assertEqual(len(entries), 10)
        # Page two links onwards to /list/1_3.html; that is never followed.
        self.assertFalse(has_next)

    def test_hot_articles_and_other_sections_are_not_collected(self):
        entries, _ = parse_listing(fixture("list.html"))
        # "热门文章" links (dfaq_wordpress/?p=...) sit after the list block.
        self.assertNotIn("6618", entries)
        self.assertTrue(all(entry.isdigit() for entry in entries))

    def test_unexpected_markup_fails_instead_of_reporting_empty(self):
        with self.assertRaisesRegex(ValueError, "heading"):
            parse_listing(b"<html><body><p>captcha</p></body></html>")

    def test_article_identity_is_the_numeric_site_id(self):
        for url in (
            BASE + "/article/44123.html",
            "https://www.cnetsec.com/dfaq_wordpress/?p=44123",
        ):
            with self.subTest(url=url):
                self.assertEqual(article_id(url), "44123")
        for url in (
            "http://www.cnetsec.com/article/44123.html",
            BASE + "/tech/44123.html",
            "https://example.test/article/44123.html",
        ):
            with self.subTest(url=url):
                self.assertIsNone(article_id(url))


class DetailTests(unittest.TestCase):
    def test_articles_expose_title_date_byline_and_origin(self):
        entries, _ = parse_listing(fixture("list.html"))
        expected = {
            "44123": ("CCIA网安产业联盟", "2026-11-27T08:57:58+00:00"),
            "44122": ("CNVD漏洞平台", "2026-11-26T07:06:28+00:00"),
            "44120": ("公安信安标委", "2026-11-26T06:53:23+00:00"),
            "44116": ("工信微报", "2026-11-26T06:44:29+00:00"),
            "44112": (None, "2026-11-25T08:01:38+00:00"),
        }
        for identifier, (publisher, published) in expected.items():
            with self.subTest(identifier=identifier):
                content, extra = parse_detail(
                    fixture(f"article-{identifier}.html"),
                    BASE + f"/article/{identifier}.html",
                    entries[identifier],
                    START,
                    NOW,
                )
                self.assertEqual(content["title"], entries[identifier])
                self.assertEqual(content["published_at"], published)
                self.assertEqual(content["language"], "zh")
                self.assertEqual(extra.get("editor"), "gltian")
                self.assertEqual(extra.get("original_publisher"), publisher)
                self.assertEqual(
                    set(content), {"title", "summary", "published_at", "language"}
                )
                self.assertEqual(content["summary"], content["title"])

    def test_summary_uses_title_when_description_repeats_body(self):
        title = "某行业标准发布"
        page = article(
            title,
            "2026-11-27 10:00:00",
            "<p>标准发布。原文公布了征求意见的安排。</p>",
            meta="标准发布。",
        )
        content, _ = parse_detail(page, BASE + "/article/3.html", title, START, NOW)
        self.assertEqual(content["summary"], title)

    def test_seven_day_window_is_inclusive_and_exact(self):
        title = "某行业标准发布"
        inside = article(title, "2026-11-21 20:00:00", "<p>标准发布。</p>")
        outside = article(title, "2026-11-21 19:59:59", "<p>标准发布。</p>")
        self.assertIsNotNone(
            parse_detail(inside, BASE + "/article/2.html", title, START, NOW)
        )
        self.assertIsNone(
            parse_detail(outside, BASE + "/article/2.html", title, START, NOW)
        )

    def test_missing_date_or_foreign_title_raises(self):
        title = "某行业标准发布"
        for page, message in (
            (article(title, "2026-13-01", "<p>x</p>"), "publication date"),
            (
                article("另一个标题", "2026-11-27 10:00:00", "<p>x</p>"),
                "does not match",
            ),
            (b"<html><body>blocked</body></html>", "metadata missing"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(ValueError, message),
            ):
                parse_detail(page, BASE + "/article/2.html", title, START, NOW)


class ScopeTests(unittest.TestCase):
    """The red line: nothing that helps reproduce or weaponise a flaw."""

    def test_attack_reproduction_titles_are_rejected_before_any_detail_fetch(self):
        rejected = {
            "44130": "大模型成员推理攻击风险分析与防护体系建设浅析",
            "44128": "网络安全Agent能力评估测试（Sec-ACE）",
            "44126": "一库一平台数据安全ERP落地实践",
            "44125": "OpenAI、Anthropic联手官宣：内部AI模型分别发现互联网密码学弱点",
            "44118": "国家级护网：英国全国排查冷藏系统，紧急断网数千台冰箱",
        }
        client = FixtureClient()
        items, counts = collect(client, {}, NOW)
        self.assertEqual(counts["excluded"], 15)
        collected = {item["source"]["external_id"] for item in items}
        self.assertFalse(collected & set(rejected))
        # Rejected titles never trigger a detail request.
        self.assertFalse(
            [url for url in client.urls if any(key in url for key in rejected)]
        )
        for title in (
            "某漏洞复现过程详解",
            "CVE-2026-1234 PoC 与利用链分析",
            "某网关漏洞利用方法公开",
            "附 payload 与利用脚本的样本分析",
            "某平台攻击实战：从入口到内网",
        ):
            with self.subTest(title=title):
                self.assertTrue(collector.EXCLUDED.search(title))

    def test_risk_advisory_is_dropped_for_exploitation_markers(self):
        entries, _ = parse_listing(fixture("list-1_2.html"))
        title = entries["44100"]
        self.assertIn("安全风险通告", title)
        self.assertTrue(collector.ALLOWED_TITLE.search(title))
        self.assertIsNone(
            parse_detail(
                fixture("article-44100.html"),
                BASE + "/article/44100.html",
                title,
                START,
                NOW,
            )
        )

    def test_advisory_needs_a_defensive_fix_statement(self):
        title = "某产品安全公告"
        self.assertIsNone(
            parse_detail(
                article(title, "2026-11-27 10:00:00", "<p>厂商正在调查。</p>"),
                BASE + "/article/3.html",
                title,
                START,
                NOW,
            )
        )
        self.assertIsNotNone(
            parse_detail(
                article(title, "2026-11-27 10:00:00", "<p>厂商已发布安全补丁。</p>"),
                BASE + "/article/3.html",
                title,
                START,
                NOW,
            )
        )


class CollectionTests(unittest.TestCase):
    def test_first_round_lists_only_in_window_defensive_items(self):
        items, counts = collect(FixtureClient(), {}, NOW)
        self.assertEqual(counts, {"pages": 2, "listed": 20, "seen": 0, "excluded": 15})
        self.assertEqual(
            [item["source"]["external_id"] for item in items],
            ["44123", "44122", "44120", "44116", "44112"],
        )
        for item in items:
            with self.subTest(identifier=item["source"]["external_id"]):
                published = datetime.fromisoformat(item["content"]["published_at"])
                self.assertTrue(START <= published <= NOW)
                self.assertEqual(item["source"]["source_slug"], SLUG)
                self.assertEqual(
                    item["source"]["origin_url"],
                    BASE + f"/article/{item['source']['external_id']}.html",
                )
                self.assertEqual(item["extra"]["feed_provider"], "东方安全")
                self.assertEqual(item["topics"], ["security-news"])
                self.assertNotIn("raw", item)
                self.assertEqual(
                    set(item["content"]),
                    {"title", "summary", "published_at", "language"},
                )
                for key in ("title", "published_at", "language"):
                    self.assertTrue(item["content"][key])

    def test_second_round_adds_nothing_and_skips_detail_requests(self):
        first, _ = collect(FixtureClient(), {}, NOW)
        identifiers = {item["source"]["external_id"] for item in first}
        state = {"records": dict.fromkeys(identifiers, "server-acknowledged")}
        client = FixtureClient()
        second, counts = collect(client, state, NOW)
        self.assertEqual(second, [])
        self.assertEqual(counts["seen"], 5)
        # Delivered articles cost no request; only the still-undelivered
        # advisory above is re-examined.
        self.assertEqual(client.urls, [NEWS, NEXT_PAGE, BASE + "/article/44100.html"])

    def test_same_article_by_two_url_forms_is_one_record(self):
        entries, _ = parse_listing(
            b"""<div>\xe6\x9c\x80\xe6\x96\xb0\xe5\xae\x89\xe5\x85\xa8\xe8\xa6\x81\xe9\x97\xbb</div>
            <ul>
            <li><a href="/article/44123.html">\xe6\x9f\x90\xe6\x8a\xa5\xe5\x91\x8a\xe5\x8f\x91\xe5\xb8\x83</a></li>
            <li><a href="/dfaq_wordpress/?p=44123">\xe9\x87\x8d\xe5\xa4\x8d\xe6\x9d\xa1\xe7\x9b\xae</a></li>
            </ul><a href="/list/1_2.html">\xe4\xb8\x8b\xe4\xb8\x80\xe9\xa1\xb5</a>
            <div>\xe7\x83\xad\xe9\x97\xa8\xe6\x96\x87\xe7\xab\xa0</div>"""
        )
        self.assertEqual(entries, {"44123": "某报告发布"})

    def test_robots_and_foreign_redirects_are_refused(self):
        with patch.object(NewsClient, "request") as request:
            request.return_value = (200, "", b"User-agent: *\nDisallow: /news/")
            client = NewsClient(Mock())
            with self.assertRaisesRegex(ValueError, "permitted crawling scope"):
                client.get(NEWS)
        with patch.object(NewsClient, "request") as request:
            request.side_effect = [
                (404, "", b""),
                (302, "https://other.example/article/44123.html", b""),
            ]
            client = NewsClient(Mock())
            with self.assertRaisesRegex(ValueError, "page status 302"):
                client.get(BASE + "/article/44123.html")

    def test_unexpected_listing_shape_exits_non_zero(self):
        with patch.object(collector, "NewsClient") as client:
            client.return_value.get.return_value = b"<html>captcha</html>"
            with (
                patch.object(sys, "argv", ["collector.py"]),
                self.assertRaises(SystemExit) as raised,
            ):
                collector.main()
        self.assertNotEqual(raised.exception.code, 0)

    def test_dry_run_parses_without_delivering(self):
        manifest = (
            {"source": {"publisher": "东方安全"}, "topics": ["security-news"]},
            "digest",
            "1.0.0",
        )

        class FrozenDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return NOW.astimezone(tz) if tz else NOW

        output = io.StringIO()
        with (
            patch.object(collector, "datetime", FrozenDatetime),
            patch.object(collector, "NewsClient", return_value=FixtureClient()),
            patch.object(collector, "load_manifest_for_slug", return_value=manifest),
            patch.object(collector, "load_state") as load_state,
            patch.object(collector, "push_incremental") as push,
            patch.object(sys, "argv", ["collector.py", "--dry-run"]),
            redirect_stdout(output),
        ):
            collector.main()
        push.assert_not_called()
        load_state.assert_not_called()
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["counts"]["pages"], 2)
        self.assertEqual(len(payload["items"]), 5)


if __name__ == "__main__":
    unittest.main()
