"""Sources approved on 2027-01-02 from the hotspot-trace proposal batch.

Most sources are public RSS/Atom feeds handled by one declarative adapter;
the remaining sites are HTML/JSON APIs with per-site parsers. Every item keeps
the publisher-provided text or page body and never invents publication dates.
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import parse_datetime
from shared.weekly_sources import Client, clean, feed_entries, record, validate_url

LOG = logging.getLogger(__name__)
UTC = timezone.utc  # noqa: UP017
SHANGHAI = timezone(timedelta(hours=8))


# ---------------------------------------------------------------------------
# Generic RSS/Atom feed source
# ---------------------------------------------------------------------------


def collect_feed_source(slug, manifest, state, client):
    source = manifest["source"]
    cfg = manifest["collection"]
    feed_url = source["feed_url"]
    text = client.get(
        feed_url,
        cfg["allowed_hosts"],
        limit=int(cfg.get("max_bytes", 8_000_000)),
    )
    entries = feed_entries(text, feed_url, skip_missing_title=True)
    if not entries:
        raise ValueError("Publisher feed unexpectedly contains no entries")
    include = re.compile(cfg["include_title"]) if cfg.get("include_title") else None
    exclude = re.compile(cfg["exclude_title"]) if cfg.get("exclude_title") else None
    selected = []
    for entry in entries:
        if include and not include.search(entry["title"]):
            continue
        if exclude and exclude.search(entry["title"]):
            continue
        selected.append(entry)
    items = []
    labels = cfg.get("labels") or ["security-news"]
    scope = cfg.get("content_scope") or "publisher_feed_summary"
    horizon = datetime.now(UTC) + timedelta(days=2)
    for entry in selected:
        # Skip future-dated announcements (event/webinar ads); the ingest API
        # rejects future publication timestamps as invalid.
        published_iso = entry["published_at"]
        if published_iso:
            try:
                if datetime.fromisoformat(published_iso) > horizon:
                    LOG.info("%s: skip future-dated entry %s", slug, entry["title"][:80])
                    continue
            except ValueError:
                pass
        if len(items) >= int(cfg.get("max_entries", 15)):
            break
        url = entry["url"]
        for old, new in cfg.get("url_rewrite") or []:
            url = url.replace(old, new)
        body = entry["summary"]
        if len(body) < 40:
            body = (
                f"{entry['title']}（发布方未提供摘要，仅保留标题与原文链接：{url}；"
                "该条目没有可抓取的正文。）"
            )
        item = record(
            slug,
            manifest,
            identifier=entry["id"],
            url=url,
            title=entry["title"][:500],
            body=body,
            published=entry["published_at"],
            labels=list(labels),
            scope=scope,
            extra={
                "publisher": source.get("publisher"),
                "author": entry["author"] or None,
                "categories": entry["categories"],
                "primary_source": bool(cfg.get("primary_source", True)),
                "publication_date_available": bool(entry["published_at"]),
            },
        )
        items.append(item)
    return items


# ---------------------------------------------------------------------------
# Generic HTML list + detail driven sources
# ---------------------------------------------------------------------------


def _collect_html_source(
    slug, manifest, state, client, list_parser, detail_parser
):
    cfg = manifest["collection"]
    index_url = manifest["source"]["index_url"]
    hosts = cfg["allowed_hosts"]
    entries = list_parser(client.get(index_url, hosts), index_url)
    if not entries:
        raise ValueError("Publisher index contains no matching entries")
    include = re.compile(cfg["include_title"]) if cfg.get("include_title") else None
    exclude = re.compile(cfg["exclude_title"]) if cfg.get("exclude_title") else None
    filtered = []
    for entry in entries:
        if include and not include.search(entry["title"]):
            continue
        if exclude and exclude.search(entry["title"]):
            continue
        filtered.append(entry)
    delivered = state.get("records", {})
    selected = [
        entry for entry in filtered if entry["id"] not in delivered
    ][: int(cfg.get("max_entries", 10))]
    items = []
    labels = cfg.get("labels") or ["security-news"]
    scope = cfg.get("content_scope") or "page_body"
    failed = 0
    for entry in selected:
        body = entry.get("body")
        published = entry.get("published")
        try:
            if body is None and detail_parser is not None:
                detail = client.get(
                    entry["url"], hosts, cache_id=slug + "-detail", max_age=604800
                )
                body, published = detail_parser(detail, entry)
        except Exception as exc:  # noqa: BLE001 - skip unreadable/dead entries
            failed += 1
            LOG.warning("%s: skip unreadable entry %s (%s)", slug, entry["url"], exc)
            continue
        if not body or len(clean(body)) < 40:
            failed += 1
            LOG.warning("%s: skip short entry %s", slug, entry["url"])
            continue
        item = record(
            slug,
            manifest,
            identifier=entry["id"],
            url=entry["url"],
            title=entry["title"][:500],
            body=body,
            published=published,
            labels=list(labels),
            scope=scope,
            extra={
                "publisher": manifest["source"].get("publisher"),
                "primary_source": True,
                "publication_date_available": bool(published),
            },
        )
        items.append(item)
    if not items and selected:
        raise ValueError(
            f"Publisher returned no readable entries ({failed} candidates failed)"
        )
    return items


# --- Dragos ---------------------------------------------------------------


def dragos_list(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    seen, out = set(), []
    for anchor in soup.find_all("a", href=True):
        url = urljoin(base_url, anchor["href"])
        parts = urlsplit(url)
        if parts.hostname not in {"www.dragos.com", "dragos.com"}:
            continue
        if not re.fullmatch(r"/blog/[a-z0-9-]+", parts.path):
            continue
        title = clean(anchor.get_text(" "))
        if len(title) < 8:
            continue
        if url in seen:
            continue
        seen.add(url)
        out.append({"id": "dragos-" + parts.path.rsplit("/", 1)[-1], "url": url, "title": title})
    return out


def dragos_detail(html, entry):
    soup = BeautifulSoup(html, "html.parser")
    node = soup.select_one(".RichTextArticleBody") or soup.select_one(".Page-articleBody")
    if node is None:
        raise ValueError("Dragos article body not found")
    for child in node.select("script, style"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    published = None
    meta = soup.find("meta", attrs={"property": "article:published_time"})
    if meta and meta.get("content"):
        published = parse_datetime(meta["content"])
    if not published:
        match = re.search(r'datePublished"\s*:\s*"([^"]+)"', html)
        if match:
            published = parse_datetime(match.group(1))
    return body, published


# --- 安全客 / Anquanke ------------------------------------------------------


def anquanke_list(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    seen, out = set(), []
    for anchor in soup.find_all("a", href=True):
        match = re.fullmatch(r"/post/id/(\d+)", anchor["href"])
        if not match:
            continue
        title = clean(anchor.get_text(" "))
        if len(title) < 8 or match.group(1) in seen:
            continue
        seen.add(match.group(1))
        out.append(
            {
                "id": "anquanke-" + match.group(1),
                "url": "https://www.anquanke.com/post/id/" + match.group(1),
                "title": title,
            }
        )
    out.sort(key=lambda item: int(item["id"].split("-")[-1]), reverse=True)
    return out


def anquanke_detail(html, entry):
    soup = BeautifulSoup(html, "html.parser")
    node = soup.select_one("div.content")
    if node is None:
        raise ValueError("Anquanke article body not found")
    for child in node.select("script, style, .article-tags, .recommend"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    published = None
    match = re.search(r"(20\d{2}-\d{2}-\d{2} \d{2}:\d{2})", html)
    if match:
        published = parse_datetime(match.group(1), default_tz="Asia/Shanghai")
    return body, published


# --- 数世咨询 / dwcon -------------------------------------------------------


def dwcon_list(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    seen, out = set(), []
    for anchor in soup.find_all("a", href=True):
        match = re.fullmatch(r"/post/(\d+)", anchor["href"])
        if not match:
            continue
        title = clean(anchor.get_text(" "))
        if len(title) < 6 or match.group(1) in seen:
            continue
        seen.add(match.group(1))
        out.append(
            {
                "id": "dwcon-" + match.group(1),
                "url": urljoin(base_url, anchor["href"]),
                "title": title,
            }
        )
    out.sort(key=lambda item: int(item["id"].split("-")[-1]), reverse=True)
    return out


def dwcon_detail(html, entry):
    soup = BeautifulSoup(html, "html.parser")
    node = soup.select_one(".detail")
    if node is None:
        raise ValueError("Dwcon article body not found")
    for child in node.select("script, style"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    published = None
    match = re.search(r"(20\d{2})年(\d{1,2})月(\d{1,2})日", html)
    if match:
        published = (
            datetime(int(match.group(1)), int(match.group(2)), int(match.group(3)), tzinfo=SHANGHAI)
            .isoformat()
        )
    else:
        match = re.search(r"(20\d{2})/(\d{1,2})/(\d{1,2})", html)
        if match:
            published = (
                datetime(int(match.group(1)), int(match.group(2)), int(match.group(3)), tzinfo=SHANGHAI)
                .isoformat()
            )
    return body, published


# --- 看雪 / Kanxue（首页列表，自带摘要与时间）-------------------------------


def kanxue_list(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    seen, out = set(), []
    for anchor in soup.find_all("a", href=True):
        match = re.search(r"thread-(\d+)\.htm", anchor["href"])
        if not match:
            continue
        title = clean(anchor.get("title") or anchor.get_text(" "))
        if len(title) < 8 or match.group(1) in seen:
            continue
        card = anchor.find_parent(class_="media-body") or anchor.parent
        text = clean(card.get_text(" ")) if card is not None else title
        date_match = re.search(r"(20\d{2}-\d{2}-\d{2} \d{2}:\d{2})", text)
        published = parse_datetime(date_match.group(1), default_tz="Asia/Shanghai") if date_match else None
        summary = text.replace(title, "", 1).strip()[:1200]
        body = summary if len(summary) >= 40 else f"{title}：{summary}"
        seen.add(match.group(1))
        out.append(
            {
                "id": "kanxue-" + match.group(1),
                "url": "https://bbs.kanxue.com/thread-" + match.group(1) + ".htm",
                "title": title,
                "body": body,
                "published": published,
            }
        )
    return out


# --- 安全牛 / aqniu（JSON API）-----------------------------------------------


def collect_aqniu(slug, manifest, state, client):
    cfg = manifest["collection"]
    api_url = manifest["source"]["index_url"]
    validate_url(api_url, cfg["allowed_hosts"])
    headers = {
        "User-Agent": "SecLensCollector/3.0 (+https://seclens.info/)",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    response = requests.post(
        api_url,
        json={"pageNum": 1, "pageSize": int(cfg.get("fetch_size", 20))},
        headers=headers,
        timeout=30,
    )
    response.raise_for_status()
    payload = response.json()
    articles = (payload.get("data") or {}).get("articles") or []
    if not articles:
        raise ValueError("Aqniu API returned no articles")
    articles.sort(key=lambda row: row.get("releaseTime") or "", reverse=True)
    exclude = re.compile(cfg["exclude_title"]) if cfg.get("exclude_title") else None
    delivered = state.get("records", {})
    items = []
    for article in articles:
        title = clean(article.get("title") or "")
        if not title or title in {""}:
            continue
        if exclude and exclude.search(title):
            continue
        identifier = "aqniu-" + str(article.get("id"))
        if identifier in delivered:
            continue
        raw_body = article.get("content") or article.get("articleSummary") or ""
        body = clean(BeautifulSoup(raw_body, "html.parser").get_text(" "))
        if len(body) < 40:
            body = f"{title}（原文链接：https://www.aqniu.net/）"
        published = parse_datetime(article.get("releaseTime"), default_tz="Asia/Shanghai")
        items.append(
            record(
                slug,
                manifest,
                identifier=identifier,
                url="https://www.aqniu.net/",
                title=title[:500],
                body=body,
                published=published,
                labels=cfg.get("labels") or ["security-news", "zh"],
                scope=cfg.get("content_scope") or "media_article",
                extra={
                    "publisher": manifest["source"].get("publisher"),
                    "author": article.get("authorName"),
                    "column": article.get("columnName") or article.get("module") or "",
                    "primary_source": False,
                    "publication_date_available": bool(published),
                },
            )
        )
        if len(items) >= int(cfg.get("max_entries", 10)):
            break
    return items


# --- SecWiki（链接聚合）------------------------------------------------------


def secwiki_list(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    seen, out = set(), []
    skip_hosts = {"www.sec-wiki.com", "sec-wiki.com"}
    for anchor in soup.find_all("a", href=True):
        url = urljoin(base_url, anchor["href"])
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"}:
            continue
        if parts.hostname in skip_hosts:
            continue
        title = clean(anchor.get_text(" "))
        if len(title) < 8 or url in seen:
            continue
        seen.add(url)
        digest = hashlib.sha1((title + "|" + url).encode()).hexdigest()[:16]
        body = (
            f"{title}\n来源链接：{url}\nSecWiki 聚合收录（仅标题与链接元数据，不含正文）。"
        )
        out.append(
            {
                "id": "secwiki-" + digest,
                "url": url,
                "title": title,
                "body": body,
                "published": None,
            }
        )
    return out


# --- 墨知 / murphysec -------------------------------------------------------


def murphysec_list(html, base_url):
    soup = BeautifulSoup(html, "html.parser")
    seen, out = set(), []
    for anchor in soup.find_all("a", href=True):
        match = re.search(r"zhi\.oscs1024\.com/(\d+)\.html", anchor["href"])
        if not match:
            continue
        title = clean(anchor.get_text(" "))
        title = re.sub(r"^置顶\s*", "", title)
        if len(title) < 8 or match.group(1) in seen:
            continue
        seen.add(match.group(1))
        out.append(
            {
                "id": "murphy-" + match.group(1),
                "url": "https://zhi.oscs1024.com/" + match.group(1) + ".html",
                "title": title,
            }
        )
    out.sort(key=lambda item: int(item["id"].split("-")[-1]), reverse=True)
    return out


def murphysec_detail(html, entry):
    soup = BeautifulSoup(html, "html.parser")
    node = soup.select_one(".entry-content")
    if node is None:
        raise ValueError("Murphysec article body not found")
    for child in node.select("script, style"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    published = None
    match = re.search(r'datePublished"\s*:\s*"([^"]+)"', html)
    if match:
        published = parse_datetime(match.group(1))
    if not published:
        match = re.search(r"(20\d{2}/\d{1,2}/\d{1,2})", html)
        if match:
            published = parse_datetime(match.group(1), default_tz="Asia/Shanghai")
    return body, published


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


def collect(slug: str, state: dict, client: Client | None = None) -> list[dict]:
    manifest, _, _ = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing source manifest")
    client = client or Client(state)
    cfg = manifest["collection"]
    mode = cfg.get("adapter")
    if mode == "weekly_feed":
        return collect_feed_source(slug, manifest, state, client)
    if slug == "dragos_blog":
        return _collect_html_source(slug, manifest, state, client, dragos_list, dragos_detail)
    if slug == "anquanke":
        return _collect_html_source(slug, manifest, state, client, anquanke_list, anquanke_detail)
    if slug == "dwcon":
        return _collect_html_source(slug, manifest, state, client, dwcon_list, dwcon_detail)
    if slug == "kanxue":
        return _collect_html_source(slug, manifest, state, client, kanxue_list, None)
    if slug == "aqniu":
        return collect_aqniu(slug, manifest, state, client)
    if slug == "secwiki":
        return _collect_html_source(slug, manifest, state, client, secwiki_list, None)
    if slug == "murphysec_blog":
        return _collect_html_source(slug, manifest, state, client, murphysec_list, murphysec_detail)
    raise ValueError("No weekly batch-3 adapter for slug: " + slug)


def run(slug: str):
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    state = load_state(slug)
    items = collect(slug, state)
    receipt = None
    if items:
        receipt = push_incremental(slug, items, state=state)
    pages = state.get("pages")
    if isinstance(pages, dict) and len(pages) > 200:
        keep = sorted(
            pages.items(), key=lambda pair: pair[1].get("at", 0), reverse=True
        )
        state["pages"] = dict(keep[:200])
    save_state(slug, state)
    LOG.info("%s: records=%s result=%s", slug, len(items), receipt or "no new records")
    return receipt
