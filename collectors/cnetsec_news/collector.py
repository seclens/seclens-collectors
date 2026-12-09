"""Collect metadata for selected items in CNETSEC's public news section."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import unicodedata
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup, NavigableString, Tag

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from shared.delivery import load_state, push_incremental
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import parse_datetime

SLUG = "cnetsec_news"
UTC = timezone(timedelta(0))
BASE = "https://www.cnetsec.com"
NEWS = BASE + "/news/"
NEXT_PAGE = BASE + "/list/1_2.html"
ROBOTS = BASE + "/robots.txt"
USER_AGENT = "SecLensCollector/2.5 (cnetsec_news)"
ARTICLE_PATH = re.compile(r"/article/([1-9][0-9]{0,15})\.html")
PUBLISHED = re.compile(
    r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}(?: [0-9]{2}:[0-9]{2}(?::[0-9]{2})?)?\b"
)
EXCLUDED = re.compile(
    r"复现|复現|利用方法|利用步骤|利用细节|漏洞利用链|利用代码|利用程式|"
    r"攻击(?:教程|步骤|实战|工具|脚本|手法|方法)|渗透实战|技术解析|产品测评|"
    r"恶意样本|样本下载|利用载荷|概念验证|武器化|"
    r"\b(?:poc|proof[ -]of[ -]concept|exploit(?:\s+(?:code|chain|tutorial))?|"
    r"payload|malware sample|exploit-db)\b",
    re.IGNORECASE,
)
ALLOWED_TITLE = re.compile(
    r"(?:政策|法规|条例|办法|规范|实施方案|行动计划|管理规定|指导意见|"
    r"标准|实践指南|技术指引).{0,35}(?:发布|印发|公布|施行|征求意见)|"
    r"(?:发布|印发|公布|征求意见).{0,35}(?:政策|法规|条例|办法|规范|"
    r"实施方案|行动计划|管理规定|指导意见|标准|实践指南|技术指引)|"
    r"(?:研究|调研|评估|分析|态势|趋势|产业|年度|白皮书).{0,25}报告(?:.{0,10}发布)?|"
    r"(?:发布|公布).{0,40}(?:报告|白皮书)|"
    r"安全补丁|安全更新|安全修复|(?:发布|推出|提供).{0,25}(?:补丁|修复版)|"
    r"修复.{0,25}漏洞|安全(?:公告|风险通告)"
)
MITIGATION = re.compile(
    r"补丁|缓解措施|防护措施|修复版本|安全更新|升级至|更新至|"
    r"修复.{0,20}漏洞|建议.{0,30}(?:升级|更新|修复)|(?:漏洞|问题).{0,25}已修复"
)
BYLINE = re.compile(r"(作者|编辑|责编|撰文)\s*[:：]\s*([^|｜,，。；;\n]{1,80})")
SOURCE = re.compile(
    r"^(?:声明\s*[:：]\s*本文(?:转)?(?:来自|转载自|源自)|"
    r"本文转载自|(?:原出处|原文来源|文章来源|来源)\s*[:：])"
    r"\s*([^,，。；;|｜\n]{1,120})(?=[,，。；;|｜\n]|$)"
)
ORIGINAL_LINK = re.compile(r"^(?:阅读原文|原文(?:链接|地址)?|原出处)\s*[:：]?$")
RELEVANT_TITLE = re.compile(r"安全|漏洞|补丁|数据治理|通信网|隐私|个人信息|欺诈|合规")
UNRELATED_TITLE = re.compile(r"财报|财务报告|盈利报告|业绩报告|峰会|沙龙|盛大启幕")
DETAIL_END = re.compile(r"^(?:上一篇|下一篇|相关文章|最新文章)(?:\s*[:：]|$)")


def normalized(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).split())


def same_site(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.netloc == "www.cnetsec.com"


def article_id(url: str) -> str | None:
    if not same_site(url):
        return None
    parts = urlsplit(url)
    if match := ARTICLE_PATH.fullmatch(parts.path):
        return match[1]
    if parts.path == "/dfaq_wordpress/" and (
        match := re.fullmatch(r"p=([1-9][0-9]{0,15})", parts.query)
    ):
        return match[1]
    return None


def parse_listing(html: bytes) -> tuple[dict[str, str], bool]:
    soup = BeautifulSoup(html, "html.parser")
    heading = soup.find(string=lambda s: normalized(s) == "最新安全要闻")
    if heading is None:
        raise ValueError("CNETSEC news heading missing")
    entries = {}
    next_page = False
    for node in heading.next_elements:
        if isinstance(node, NavigableString) and normalized(node) == "热门文章":
            break
        if not isinstance(node, Tag) or node.name != "a" or not node.get("href"):
            continue
        title = node.get_text(" ", strip=True)
        href = urljoin(NEWS, node["href"])
        if normalized(title) == "下一页":
            next_page = href == NEXT_PAGE
            break
        identifier = article_id(href)
        if identifier and title and len(entries) < 10:
            entries.setdefault(identifier, title)
    else:
        raise ValueError("CNETSEC news list boundary missing")
    if not entries:
        raise ValueError("CNETSEC news list did not contain article IDs")
    return entries, next_page


def original_link(anchor: Tag, article_url: str) -> str | None:
    link = urljoin(article_url, anchor["href"])
    parts = urlsplit(link)
    if (
        parts.scheme in {"http", "https"}
        and parts.hostname
        and parts.username is None
        and parts.password is None
        and not re.search(r"[\s\\]", link)
        and len(link) <= 1024
        and not EXCLUDED.search(link)
    ):
        return link
    return None


def parse_detail(
    html: bytes, article_url: str, title: str, start: datetime, end: datetime
) -> tuple[dict, dict] | None:
    soup = BeautifulSoup(html, "html.parser")
    info = soup.select_one(".article_info")
    if info is None or not info.get_text(strip=True):
        raise ValueError("CNETSEC article metadata missing")
    heading = info.find_previous(["h1", "h2"])
    if heading is None or normalized(heading.get_text(" ", strip=True)) != normalized(
        title
    ):
        raise ValueError("CNETSEC article title does not match its news listing")
    meta = info.get_text(" ", strip=True)
    match = PUBLISHED.search(meta)
    published = parse_datetime(match[0], default_tz="Asia/Shanghai") if match else None
    if not published:
        raise ValueError("CNETSEC article publication date missing or invalid")
    if not start <= datetime.fromisoformat(published) <= end:
        return None

    # Inspect the article in memory for scope and attribution, up to its own
    # navigation boundary. No article text or links to its embedded assets are stored.
    article_nodes = []
    for node in list(info.descendants)[-1].next_elements:
        if isinstance(node, NavigableString) and DETAIL_END.search(normalized(node)):
            break
        article_nodes.append(node)
    else:
        raise ValueError("CNETSEC article navigation boundary missing")

    text = normalized(
        " ".join(
            str(node)
            for node in article_nodes
            if isinstance(node, NavigableString)
            and node.parent.name not in {"style", "script"}
        )
    )
    if (
        not text
        or EXCLUDED.search(text)
        or any(
            isinstance(node, Tag)
            and (
                node.name in {"pre", "code", "iframe"}
                or (node.name == "a" and EXCLUDED.search(node.get("href", "")))
            )
            for node in article_nodes
        )
    ):
        return None
    if re.search(r"安全(?:公告|风险通告)", normalized(title)) and not MITIGATION.search(
        normalized(title) + " " + text
    ):
        return None

    extra = {}
    for role, name in BYLINE.findall(meta):
        name = PUBLISHED.split(name, maxsplit=1)[0].strip()
        if (
            name
            and not re.search(r"[@<>]", name)
            and not EXCLUDED.search(normalized(name))
        ):
            extra["author" if role in {"作者", "撰文"} else "editor"] = name
    declared_source = None
    linked_source = None
    for node in [info, *article_nodes]:
        if not isinstance(node, Tag) or node.name not in {
            "p",
            "h3",
            "h4",
            "h5",
            "h6",
            "span",
            "div",
        }:
            continue
        value = node.get_text("\n", strip=True)
        if node is info or node.find(["p", "div", "h3", "h4", "h5", "h6"]) is None:
            flattened = " ".join(value.split())
            if match := SOURCE.match(flattened):
                source = match[1].strip()
                if (
                    source
                    and not re.search(r"[@<>]", source)
                    and not EXCLUDED.search(normalized(source))
                ):
                    declared_source = source
                    for anchor in node.find_all("a", href=True):
                        if normalized(anchor.get_text(strip=True)) == normalized(
                            source
                        ):
                            linked_source = original_link(anchor, article_url)
                            break
    if declared_source:
        extra["original_publisher"] = declared_source
    declared_links = {
        original_link(node, article_url)
        for node in article_nodes
        if isinstance(node, Tag)
        and node.name == "a"
        and node.get("href")
        and ORIGINAL_LINK.fullmatch(normalized(node.get_text(" ", strip=True)))
    } - {None}
    if linked_source:
        declared_links.add(linked_source)
    if len(declared_links) == 1:
        extra["original_url"] = declared_links.pop()

    return {
        "title": title,
        "summary": title,
        "published_at": published,
        "language": "zh",
    }, extra


class NewsClient:
    def __init__(self, session: requests.Session):
        self.session = session
        self.robots = RobotFileParser(ROBOTS)
        self.interval = 2.0
        self.last_request = None
        status, _, body = self.request(ROBOTS, 512_000)
        if status == 200:
            rules = body.decode("utf-8-sig")
            if rules.lstrip().startswith("<"):
                raise ValueError("CNETSEC robots.txt returned HTML")
            self.robots.parse(rules.splitlines())
            rate = self.robots.request_rate(USER_AGENT)
            self.interval = max(
                self.interval,
                self.robots.crawl_delay(USER_AGENT) or 0,
                rate.seconds / rate.requests if rate and rate.requests else 0,
            )
        elif status in {404, 410}:
            self.robots.parse([])
        else:
            raise ValueError(f"Unexpected CNETSEC robots.txt status {status}")
        if self.interval > 60:
            raise ValueError(
                "CNETSEC crawl delay exceeds the collector execution budget"
            )

    def request(self, url: str, limit: int) -> tuple[int, str, bytes]:
        if self.last_request is not None:
            time.sleep(max(0, self.interval - (time.monotonic() - self.last_request)))
        self.last_request = time.monotonic()
        with self.session.get(
            url,
            headers={"User-Agent": USER_AGENT},
            timeout=(5, 12),
            stream=True,
            allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                return response.status_code, response.headers.get("Location", ""), b""
            body = bytearray()
            for chunk in response.iter_content(65536):
                body.extend(chunk)
                if len(body) > limit:
                    raise ValueError("CNETSEC response exceeds size limit")
            return response.status_code, "", bytes(body)

    def get(self, url: str) -> bytes:
        if not same_site(url) or not self.robots.can_fetch(USER_AGENT, url):
            raise ValueError("CNETSEC URL is outside permitted crawling scope")
        status, location, body = self.request(url, 2_000_000)
        if (
            location
            and status in {301, 302, 303, 307, 308}
            and (identifier := article_id(url))
        ):
            target = urljoin(url, location)
            if article_id(target) == identifier and self.robots.can_fetch(
                USER_AGENT, target
            ):
                status, _, body = self.request(target, 2_000_000)
        if status != 200:
            raise ValueError(f"Unexpected CNETSEC page status {status}")
        return body


def collect(client: NewsClient, state: dict, now: datetime) -> tuple[list[dict], dict]:
    manifest, digest, version = load_manifest_for_slug(SLUG)
    if not manifest:
        raise ValueError("Missing CNETSEC manifest")
    entries, next_page = parse_listing(client.get(NEWS))
    pages = 1
    if next_page:
        following, _ = parse_listing(client.get(NEXT_PAGE))
        entries = following | entries
        pages += 1

    seen = state.get("records", {})
    counts = {"pages": pages, "listed": len(entries), "seen": 0, "excluded": 0}
    items = []
    for identifier, title in entries.items():
        if identifier in seen:
            counts["seen"] += 1
            continue
        clean_title = normalized(title)
        if (
            len(title) > 500
            or not RELEVANT_TITLE.search(clean_title)
            or not ALLOWED_TITLE.search(clean_title)
            or UNRELATED_TITLE.search(clean_title)
            or EXCLUDED.search(clean_title)
        ):
            counts["excluded"] += 1
            continue
        url = BASE + f"/article/{identifier}.html"
        metadata = parse_detail(
            client.get(url), url, title, now - timedelta(days=7), now
        )
        if metadata is None:
            counts["excluded"] += 1
            continue
        content, extra = metadata
        items.append(
            {
                "source": {
                    "source_slug": SLUG,
                    "external_id": identifier,
                    "origin_url": url,
                    "manifest": manifest,
                    "manifest_hash": digest,
                    "manifest_version": version,
                },
                "content": content,
                "extra": {"feed_provider": manifest["source"]["publisher"], **extra},
                "topics": manifest["topics"],
            }
        )
    return items, counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch public news and print eligible metadata.",
    )
    args = parser.parse_args()
    state = {} if args.dry_run else load_state(SLUG)
    with requests.Session() as session:
        try:
            items, counts = collect(NewsClient(session), state, datetime.now(UTC))
        except requests.RequestException as exc:
            raise SystemExit(f"CNETSEC request failed ({type(exc).__name__})") from None
        except ValueError as exc:
            # An unexpected page shape (block page, captcha, markup change) is a
            # failure, never a successful empty update.
            raise SystemExit(f"CNETSEC collection failed: {exc}") from None

    if args.dry_run:
        print(
            json.dumps({"counts": counts, "items": items}, ensure_ascii=False, indent=2)
        )
    else:
        result = (
            push_incremental(SLUG, items, state=state)
            if items
            else {
                "accepted": 0,
                "duplicates": 0,
                "unchanged": 0,
            }
        )
        print(json.dumps({**counts, **result}, ensure_ascii=False))


if __name__ == "__main__":
    main()
