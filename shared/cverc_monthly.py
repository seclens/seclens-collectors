"""CVERC 流行计算机病毒月报 (cverc_virus_monthly).

The National Computer Virus Emergency Response Center publishes one monthly
issue (「YYYY年M月流行计算机病毒列表及趋势研判」) under /yubao/yubao_YYYYMM.htm,
archived by year at /content/bddtYYYY.htm and indexed from
/content/bingdudongtai.htm. Detail pages carry the trend analysis in #text,
a 「发布时间：YYYY-M-D」 line (no <time>/meta), and an appendix link to a plain
MD5 sample list (/yubao/cverc_viruslist_YYYYMM.txt).

Bounded bootstrap: only the newest year page is read and at most
collection.max_entries issues are collected, newest first; 2022-2025 have no
year page and are intentionally not backfilled.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import parse_datetime
from shared.weekly_sources import Client, clean, record

LOG = logging.getLogger(__name__)

YEAR_PAGE = re.compile(r"/content/bddt(\d{4})\.htm$")
ISSUE_LINK = re.compile(r"/yubao/yubao_(\d{6})\.htm$")
PUBLISHED = re.compile(r"发布时间[:：]\s*(\d{4})-(\d{1,2})-(\d{1,2})")
APPENDIX_LINK = re.compile(r"/yubao/cverc_viruslist_(\d{6})\.txt$")
MD5_LINE = re.compile(r"^[0-9a-fA-F]{32}$")


# CVERC serves UTF-8 pages without a charset header, so a generic client can
# decode them as ISO-8859-1 (mojibake). Re-decode from the latin-1 bytes only
# when the markers of that failure are present.
MOJIBAKE_MARKERS = ("å", "æ", "ç", "è", "é", "ï", "ä")


def decode_text(text: str) -> str:
    if not any(marker in text for marker in MOJIBAKE_MARKERS):
        return text
    try:
        raw = text.encode("latin-1")
    except UnicodeEncodeError:
        return text
    for encoding in ("utf-8", "gb18030"):
        try:
            fixed = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if "年" in fixed or "发布" in fixed or "病毒" in fixed:
            return fixed
    return text


def parse_year_pages(text: str, base_url: str) -> dict[int, str]:
    """Map year -> year archive page URL from the 病毒动态/年份索引 page."""
    soup = BeautifulSoup(text, "html.parser")
    years: dict[int, str] = {}
    for anchor in soup.find_all("a", href=True):
        match = YEAR_PAGE.search(urlsplit(anchor["href"]).path)
        if not match:
            continue
        years[int(match.group(1))] = urljoin(base_url, urlsplit(anchor["href"]).path)
    return years


def parse_issue_list(text: str, base_url: str) -> list[dict]:
    """Parse one year page (/content/bddtYYYY.htm) into issue entries.

    Entries are ``<li><a href="../yubao/yubao_YYYYMM.htm">title</a><label>（date）</label>``.
    Commented-out anchors are not elements for html.parser, so they are skipped.
    """
    soup = BeautifulSoup(text, "html.parser")
    entries: dict[str, dict] = {}
    for anchor in soup.find_all("a", href=True):
        match = ISSUE_LINK.search(urlsplit(anchor["href"]).path)
        if not match:
            continue
        period = match.group(1)
        if period in entries:
            continue
        row = anchor.find_parent("li")
        label = row.find("label") if row else None
        title = clean(anchor.get_text(" "))
        if not title:
            raise ValueError("CVERC issue link has no title")
        entries[period] = {
            "id": "yubao_" + period,
            "period": period,
            "url": urljoin(base_url, urlsplit(anchor["href"]).path),
            "title": title,
            "list_date": clean(label.get_text(" ")) if label else "",
        }
    return sorted(entries.values(), key=lambda entry: entry["period"], reverse=True)


def parse_published(text: str) -> str | None:
    match = PUBLISHED.search(text)
    if not match:
        return None
    year, month, day = (int(part) for part in match.groups())
    return f"{year:04d}-{month:02d}-{day:02d}"


def parse_detail(text: str) -> dict:
    """Extract title, publication date, body text and appendix link."""
    soup = BeautifulSoup(text, "html.parser")
    node = soup.select_one("#text") or soup.select_one("#info")
    if node is None:
        raise ValueError("CVERC monthly report body selector missing")
    heading = node.select_one("h2.subject")
    published = parse_published(node.get_text(" ", strip=True))
    if heading is not None:
        for child in heading.select("p.publishing-date"):
            child.decompose()
    title = clean(heading.get_text(" ")) if heading else ""
    appendix_url = ""
    for anchor in node.find_all("a", href=True):
        if APPENDIX_LINK.search(urlsplit(anchor["href"]).path):
            appendix_url = urlsplit(anchor["href"]).path
            break
    for child in node.select("script, style, h2.subject, p.publishing-date, p.label"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    # Drop the bare 「附录」 link line: the appendix itself goes to attributes.
    body = "\n".join(
        line for line in body.splitlines() if clean(line) not in {"附录"}
    ).strip()
    if len(body) < 80:
        raise ValueError("CVERC monthly report body is unexpectedly short")
    return {
        "title": title,
        "published": published,
        "body": body,
        "appendix_path": appendix_url,
    }


def count_md5_records(text: str) -> int:
    return sum(1 for line in text.splitlines() if MD5_LINE.match(line.strip()))


def collect(slug: str, state: dict, client: Client | None = None) -> list[dict]:
    manifest, _, _ = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing source manifest")
    settings = manifest["collection"]
    hosts = settings["allowed_hosts"]
    index_url = manifest["source"]["index_url"]
    client = client or Client(state)

    year_pages = parse_year_pages(decode_text(client.get(index_url, hosts)), index_url)
    if not year_pages:
        raise ValueError("CVERC year index contains no year pages")
    latest_year = max(year_pages)
    year_url = year_pages[latest_year]
    entries = parse_issue_list(decode_text(client.get(year_url, hosts)), year_url)
    if not entries:
        raise ValueError("CVERC year page contains no monthly issues")

    delivered = state.get("records", {})
    limit = int(settings["max_entries"])
    # Window = the newest `limit` issues only. Anything older never enters the
    # window later, so a first run can never turn into a slow backfill.
    window = entries[:limit]
    selected = [entry for entry in window if entry["id"] not in delivered]
    items = []
    for entry in selected:
        detail_text = decode_text(
            client.get(
                entry["url"], hosts, cache_id="cverc-monthly-issue", max_age=7 * 86400
            )
        )
        detail = parse_detail(detail_text)
        title = detail["title"] or entry["title"]
        published = parse_datetime(
            detail["published"], default_tz="Asia/Shanghai"
        ) or parse_datetime(entry["list_date"], default_tz="Asia/Shanghai")
        appendix_url = ""
        appendix_count = 0
        if detail["appendix_path"]:
            appendix_url = urljoin(entry["url"], detail["appendix_path"])
            appendix_text = client.get(
                appendix_url, hosts, cache_id="cverc-monthly-appendix", max_age=7 * 86400
            )
            appendix_count = count_md5_records(appendix_text)
            if appendix_url and not appendix_count:
                raise ValueError("CVERC appendix contains no MD5 entries")
        period = entry["period"]
        items.append(
            record(
                slug,
                manifest,
                identifier=entry["id"],
                url=entry["url"],
                title=title[:500],
                body=detail["body"],
                published=published,
                labels=("security-research", "malware-analysis", "zh"),
                scope=settings["content_scope"],
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "primary_source": True,
                    "period": period[:4] + "-" + period[4:],
                    "publication_url": entry["url"],
                    "publication_date_available": bool(published),
                    "appendix_url": appendix_url or None,
                    "appendix_format": "md5-list" if appendix_url else None,
                    "appendix_md5_count": appendix_count,
                    "collection_window": (
                        f"latest {limit} issues of year {latest_year} index; "
                        "no historical backfill"
                    ),
                },
            )
        )
    return items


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
