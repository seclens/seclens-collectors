"""Anonymous first-party ByteDance research and Volcano Engine publications."""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import unquote, urljoin, urlsplit

from bs4 import BeautifulSoup

from shared.delivery import load_state
from shared.manifest import load_manifest_for_slug
from shared.official_pages import PublicClient, finish, item, parsed_date, readable

logger = logging.getLogger(__name__)

SECURITY_TITLE = re.compile("安全|漏洞|证书|投毒|攻击|紧急处置", re.IGNORECASE)
VOLC_API = "https://www.volcengine.com/api/notice/noticeList"
BYTE_DATA = (
    "https://lf-bytesecurity.bytecdn.com/obj/bytesecurity/security/public/page-data"
)


def clean(value):
    return str(value or "").replace("\x00", "").strip()


def volc_notices(manifest, client):
    rows = []
    for category in manifest["collection"]["categories"]:
        offset, total = 0, None
        while total is None or offset < total:
            data = json.loads(
                client.get(
                    VOLC_API,
                    params={"Type": category, "Limit": 100, "Offset": offset},
                    headers={
                        "x-use-bff-version": "1",
                        "Accept": "application/json",
                        "Referer": f"https://www.volcengine.com/notice/{category}",
                    },
                )
            )
            if data.get("ResponseMetadata", {}).get("Error") or "Result" not in data:
                raise ValueError(
                    "Volcano Engine public notice API rejected the request"
                )
            result = data["Result"]
            page, current_total = result["NoticeList"], result["Total"]
            if (
                not isinstance(page, list)
                or type(current_total) is not int
                or not 0 <= current_total <= 5000
            ):
                raise ValueError("Unexpected Volcano Engine notice pagination")
            if total is None:
                total = current_total
            if not page:
                if offset < total:
                    raise ValueError("Volcano Engine notice page is incomplete")
                break
            for entry in page:
                identifier = entry["Id"]
                if (
                    type(identifier) is not int
                    or identifier < 1
                    or entry["TypeId"] != category
                ):
                    raise ValueError(
                        "Unexpected Volcano Engine notice identity/category"
                    )
                title = clean(entry["Title"])
                # Some incident response notices live under platform announcements.
                if category == 189 and not SECURITY_TITLE.search(title):
                    continue
                rows.append(
                    {
                        "id": str(identifier),
                        "title": title,
                        "body": clean(entry["Content"]),
                        "published": entry["PublishedTime"],
                        "url": f"https://www.volcengine.com/notice/{category}/{identifier}",
                    }
                )
            offset += len(page)
    return rows


def byte_research(manifest, client):
    rows, page_number, pages, total = [], 1, None, None
    while pages is None or page_number <= pages:
        suffix = "techs" if page_number == 1 else f"techs/{page_number}"
        data = json.loads(client.get(f"{BYTE_DATA}/{suffix}/page-data.json"))
        context = data["result"]["pageContext"]
        if (
            context["currentPage"] != page_number
            or data["path"].rstrip("/") != "/" + suffix
        ):
            raise ValueError("ByteDance public research page identity mismatch")
        if pages is None:
            pages, total = context["numPages"], context["total"]
            if type(pages) is not int or not 1 <= pages <= 100:
                raise ValueError("Unexpected ByteDance research pagination")
        edges = data["result"]["data"]["allMarkdownRemark"]["edges"]
        if not edges:
            raise ValueError("ByteDance research page is empty")
        for edge in edges:
            entry = edge["node"]
            front = entry["frontmatter"]
            path = front["slug"]
            decoded = unquote(path)
            if not re.fullmatch(r"/techs/[^/?#]+/?", decoded) or ".." in decoded.split(
                "/"
            ):
                raise ValueError("ByteDance research leaves the official article path")
            rows.append(
                {
                    "id": path.rstrip("/"),
                    "title": clean(front["title"]),
                    "published": front["date"],
                    "url": "https://security.bytedance.com" + path,
                    "body": clean(
                        readable(BeautifulSoup(entry["html"], "html.parser"))
                    ),
                }
            )
        page_number += 1
    if len(rows) != total:
        raise ValueError("ByteDance research catalog is incomplete")
    return rows


def velinux_fixes(manifest, client):
    index = manifest["source"]["index_url"]
    soup = BeautifulSoup(client.get(index), "html.parser")
    catalog = soup.select_one(".volc-doceditor")
    if catalog is None:
        raise ValueError("veLinux public security document catalog missing")
    links = {}
    for anchor in catalog.select("a[href]"):
        title = clean(anchor.get_text(" ", strip=True))
        if not (re.search(r"CVE-\d{4}-\d{4,}|eMudhra", title, re.IGNORECASE)):
            continue
        url = urljoin(index, anchor["href"])
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or parts.hostname not in {"docs.volcengine.com", "www.volcengine.com"}
            or not parts.path.startswith("/docs/")
        ):
            raise ValueError(
                "veLinux remediation link leaves the official documentation"
            )
        links[url] = title
    if not 1 <= len(links) <= 100:
        raise ValueError("Unexpected veLinux remediation catalog size")
    rows = []
    for url, title in links.items():
        # The official document center is the canonical host. Several older
        # www links in this catalog intermittently return a waiting-room page.
        parts = urlsplit(url)
        fetch_url = "https://docs.volcengine.com" + parts.path
        fetch_url += "?" + (parts.query or "lang=zh")
        detail = BeautifulSoup(client.get(fetch_url, cache_key=title), "html.parser")
        body = detail.select_one(".volc-doceditor")
        if body is None:
            # Migrated numeric URLs can return only a shell. The canonical
            # semantic document URL includes the public server-rendered body.
            canonical = detail.select_one('link[rel="canonical"][href]')
            target = urljoin(url, canonical["href"]) if canonical else ""
            parts = urlsplit(target)
            if (
                parts.scheme != "https"
                or parts.hostname not in {"docs.volcengine.com", "www.volcengine.com"}
                or not parts.path.startswith("/docs/")
            ):
                raise ValueError(
                    "veLinux remediation canonical document is missing or outside the publisher"
                )
            if not urlsplit(target).query:
                target += "?lang=zh"
            detail = BeautifulSoup(client.get(target, cache_key=title), "html.parser")
            body = detail.select_one(".volc-doceditor")
        scope = "official_security_remediation"
        if body is None:
            heading = detail.title.get_text() if detail.title else ""
            identity = re.search(
                r"CVE-\d{4}-\d{4,}|eMudhra", title, re.IGNORECASE
            ).group()
            if identity.lower() not in heading.lower():
                raise ValueError("veLinux public remediation body missing: " + target)
            # A few new documents render their body only in the browser. Keep
            # verified catalog facts, never the navigation or a waiting room.
            text = "veLinux 官方安全修复目录记录\n标题：" + title + "\n原文链接：" + url
            scope = "official_security_remediation_metadata"
            logger.warning("veLinux catalog metadata only; body not rendered: %s", url)
        else:
            text = clean(readable(body))
        rows.append(
            {
                "id": urlsplit(url).path,
                "url": url,
                "title": title,
                "body": text,
                "published": None,
                "scope": scope,
            }
        )
    return rows


def bytesrc_notices(manifest, client):
    rows, page, total = [], 1, None
    while total is None or len(rows) < total:
        data = json.loads(
            client.get(
                "https://src.bytedance.com/api/v2/public/announcement",
                params={"page": page, "page_size": 100},
            )
        )
        if (
            data.get("code") != 0
            or type(data.get("total")) is not int
            or not 0 <= data["total"] <= 5000
        ):
            raise ValueError("ByteSRC public announcement catalog rejected the request")
        total = data["total"] if total is None else total
        if not data["data"]:
            if len(rows) != total:
                raise ValueError("ByteSRC announcement catalog is incomplete")
            break
        for entry in data["data"]:
            parts = urlsplit(entry["link"])
            if parts.scheme != "https" or parts.hostname not in {
                "mp.weixin.qq.com",
                "bytedance.feishu.cn",
                "q2a1fk6o03.feishu.cn",
                "nsw4cx1c9i.feishu.cn",
            }:
                raise ValueError(
                    "Unexpected ByteSRC official outbound publication link"
                )
            title, published = clean(entry["title"]), entry["create_time"]
            rows.append(
                {
                    "id": str(entry["id"]),
                    "title": title,
                    "url": entry["link"],
                    "published": published,
                    "body": "ByteSRC 官方公告目录记录\n标题："
                    + title
                    + "\n发布时间："
                    + published
                    + "\n原文链接："
                    + entry["link"]
                    + "\n"
                    + clean(entry.get("summary")),
                }
            )
        page += 1
    return rows


def collect(slug, state=None, *, client=None):
    manifest, _, _ = load_manifest_for_slug(slug)
    if manifest is None:
        raise ValueError("Missing ByteDance/Volcano Engine manifest")
    state = {} if state is None else state
    client = client or PublicClient(state)
    cfg = manifest["collection"]
    adapters = {
        "volc_notices": volc_notices,
        "byte_research": byte_research,
        "velinux_fixes": velinux_fixes,
        "bytesrc_notices": bytesrc_notices,
    }
    rows = adapters[cfg["adapter"]](manifest, client)
    if not rows or len({row["id"] for row in rows}) != len(rows):
        raise ValueError("Publisher catalog is empty or repeats article identities")
    results = []
    for row in rows:
        if row["published"] and not parsed_date(row["published"], "zh"):
            raise ValueError("Publisher date has an unexpected format")
        results.append(
            item(
                slug,
                row["id"],
                row["url"],
                row["title"],
                row["body"],
                row["published"],
                scope=row.get("scope", cfg["content_scope"]),
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "detail_fetched": cfg["adapter"] == "velinux_fixes"
                    and row.get("scope") != "official_security_remediation_metadata",
                    "content_type": cfg["content_type"],
                    "publisher_catalog": manifest["source"]["index_url"],
                },
            )
        )
    return results


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    finish(slug, collect(slug, state), state)
