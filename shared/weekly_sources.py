"""Sources approved from the 2026-12-20 weekly source discovery batch.

Every source keeps its own manifest, filter and identity rules. Feed sources
store the publisher-provided feed summary and record that scope; page-based
sources read only public pages, one request per second, and keep only fields
that the page actually exposes (never invent a publication date).
"""

from __future__ import annotations

import hashlib
import html
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.advisory_collector import envelope
from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import parse_datetime

LOG = logging.getLogger(__name__)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
USER_AGENT = "SecLensCollector/2.9 (+https://seclens.info/)"
UTC = timezone.utc  # noqa: UP017

# BleepingComputer marks partner material as "Sponsored by ..." in dc:creator.
SPONSORED_AUTHOR = re.compile(r"^\s*sponsored\b", re.IGNORECASE)
# Ivanti's security topic feed also carries plain marketing articles.
IVANTI_TITLE = re.compile(
    r"\b(patch tuesday|security update|security advisory|security bulletin)\b",
    re.IGNORECASE,
)
# GreyNoise: keep original telemetry / research posts, drop product announcements.
GREYNOISE_INCLUDE = re.compile(
    r"\b(threatwatch|exploit\w*|attack\w*|campaign\w*|scan\w*|botnet\w*|malware|"
    r"ransomware|proxyjack\w*|reconnaissance|intrusion\w*|brute[- ]force|"
    r"zero[- ]day|0-day|surge\w*|activity|vulnerab\w*|breach\w*|backdoor\w*|"
    r"spike\w*|targeting|cve-\d{4}-\d{4,})\b",
    re.IGNORECASE,
)
GREYNOISE_EXCLUDE = re.compile(
    r"(now available|introducing|dashboard|platform|webinar|available across|"
    r"welcomes|state of the edge|cyber index|benchmark|soc team|soc outcomes|"
    r"coverage gap|project swarm|new in event feeds|new way|\bmcp\b|\bllm\b|"
    r"blocklists|recall|integrates with|expands real-time|releases ai|"
    r"things i show|ways greynoise|saas|partnership)",
    re.IGNORECASE,
)
OSS_TITLE = re.compile(
    r"(cve-\d{4}-\d{4,}|cwe-\d+|security (advisory|release|fix|update|issue)|"
    r"advisory|vulnerab\w*|exploit\w*|\brce\b|\bxss\b|injection|bypass|"
    r"overflow|privilege escalation|\bdos\b|out-of-bounds|use-after-free|patch\w*)",
    re.IGNORECASE,
)
OSS_MONTH_LINK = re.compile(r"^(\d{1,2})/(\d+)$")


def clean(value: str) -> str:
    return " ".join((value or "").split())


def html_to_text(value: str) -> str:
    return clean(BeautifulSoup(value or "", "html.parser").get_text(" "))


def validate_url(url: str, hosts: list[str]) -> str:
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.hostname.lower() not in {h.lower() for h in hosts}
        or parts.username
        or parts.password
        or parts.port not in {None, 80, 443}
    ):
        raise ValueError("URL is outside the configured publisher: " + url)
    return url


class Client:
    """One request per second, approved hosts only, bounded responses."""

    def __init__(self, state: dict):
        self.session = requests.Session()
        self.last = None
        self.pages = state.setdefault("pages", {})

    def get(self, url, hosts, *, cache_id=None, max_age=86400, limit=8_000_000):
        if cache_id:
            cached = self.pages.get(url)
            if (
                cached
                and cached.get("id") == cache_id
                and time.time() - cached.get("at", 0) < max_age
            ):
                return cached["text"]
        for _ in range(6):
            validate_url(url, hosts)
            if self.last is not None:
                time.sleep(max(0, 1 - (time.monotonic() - self.last)))
            self.last = time.monotonic()
            response = self.session.get(
                url,
                allow_redirects=False,
                timeout=(10, 35),
                headers={"User-Agent": USER_AGENT},
            )
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("Location")
                if not location:
                    raise ValueError("Redirect without Location header")
                url = urljoin(url, location)
                continue
            response.raise_for_status()
            if len(response.content) > limit:
                raise ValueError("Publisher response exceeds size limit")
            encoding = response.encoding or "utf-8"
            text = response.content.decode(encoding, errors="replace")
            if cache_id:
                self.pages[url] = {"id": cache_id, "at": time.time(), "text": text}
            return text
        raise ValueError("Too many publisher redirects")


def feed_entries(text: str, feed_url: str, *, skip_missing_title: bool = False) -> list[dict]:
    """Parse RSS/Atom items including author and category, which the older
    shared parser does not return (needed for sponsored-post filtering)."""
    try:
        root = ET.fromstring(text.encode("utf-8"))
    except ET.ParseError as exc:
        raise ValueError("Publisher feed is not valid XML") from exc
    if root.tag.rsplit("}", 1)[-1] not in {"rss", "feed", "RDF"}:
        raise ValueError("Expected RSS/Atom feed")
    entries = []
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1] not in {"item", "entry"}:
            continue
        fields: dict[str, str] = {}
        categories = []
        for child in node:
            name = child.tag.rsplit("}", 1)[-1]
            if name == "category":
                value = child.get("term") or "".join(child.itertext())
                if clean(value):
                    categories.append(clean(value))
                continue
            fields.setdefault(name, "".join(child.itertext()).strip())
        link = fields.get("link", "")
        if not link:
            for child in node:
                if (
                    child.tag.rsplit("}", 1)[-1] == "link"
                    and child.get("rel", "alternate") == "alternate"
                ):
                    link = child.get("href", "")
                    break
        link = urljoin(feed_url, link)
        parts = urlsplit(link)
        if parts.scheme not in {"http", "https"} or len(link) > 1024:
            raise ValueError("Invalid feed entry link")
        identifier = fields.get("guid") or fields.get("id") or link
        if len(identifier) > 512:
            identifier = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
        title = clean(html.unescape(fields.get("title", "")))
        if not title:
            if skip_missing_title:
                continue
            raise ValueError("Feed entry has no title")
        entries.append(
            {
                "id": identifier,
                "url": link,
                "title": title,
                "summary": html_to_text(
                    html.unescape(
                        fields.get("description")
                        or fields.get("summary")
                        or fields.get("content")
                        or ""
                    )
                ),
                "published_at": parse_datetime(
                    fields.get("pubDate")
                    or fields.get("published")
                    or fields.get("date")
                    or fields.get("updated")
                    or ""
                ),
                "author": clean(fields.get("creator") or fields.get("author") or ""),
                "categories": categories,
            }
        )
    return entries


def record(
    slug: str,
    manifest: dict,
    *,
    identifier: str,
    url: str,
    title: str,
    body: str,
    published=None,
    labels=(),
    scope: str,
    extra: dict | None = None,
    severity: str | None = None,
) -> dict:
    body = body.strip()
    if len(body) < 40:
        raise ValueError("Publisher content is unexpectedly short: " + title[:80])
    result = envelope(
        slug,
        identifier,
        url,
        title,
        body[:100000],
        published,
        severity=severity,
        topics=manifest.get("topics"),
        extra={"content_scope": scope, **(extra or {})},
    )
    result["content"]["language"] = manifest.get("language", "en")
    cves = sorted({m.upper() for m in CVE.findall(title + " " + body)})
    result["labels"] = list(dict.fromkeys([*labels, *(f"cve:{c}" for c in cves)]))
    return result


def severity_from_cvss(value: str) -> str | None:
    try:
        score = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return None


# ---------------------------------------------------------------------------
# Feed-backed sources
# ---------------------------------------------------------------------------


def feed_source(
    slug: str,
    manifest: dict,
    state: dict,
    client: Client,
    *,
    accept,
    labels: tuple[str, ...],
    scope: str,
    kind: str,
) -> list[dict]:
    source = manifest["source"]
    settings = manifest["collection"]
    feed_url = source["feed_url"]
    text = client.get(feed_url, settings["allowed_hosts"])
    entries = feed_entries(text, feed_url)
    if not entries:
        raise ValueError("Publisher feed unexpectedly contains no entries")
    selected = [entry for entry in entries if accept(entry)]
    items = []
    for entry in selected[: int(settings["max_entries"])]:
        if not entry["summary"]:
            raise ValueError(
                "Feed entry has no readable summary: " + entry["title"][:80]
            )
        items.append(
            record(
                slug,
                manifest,
                identifier=entry["id"],
                url=entry["url"],
                title=entry["title"][:500],
                body=entry["summary"],
                published=entry["published_at"],
                labels=list(labels),
                scope=scope,
                extra={
                    "publisher": source["publisher"],
                    "source_kind": kind,
                    "author": entry["author"] or None,
                    "categories": entry["categories"],
                    "primary_source": True,
                    "publication_date_available": bool(entry["published_at"]),
                },
            )
        )
    return items


def collect_bleepingcomputer(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda e: "/news/security/" in urlsplit(e["url"]).path
        and not SPONSORED_AUTHOR.match(e["author"]),
        labels=("security-news",),
        scope="media_feed_summary",
        kind="independent_security_news",
    )


def collect_therecord(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda e: True,
        labels=("security-news",),
        scope="media_feed_summary",
        kind="independent_security_news",
    )


def collect_sans_isc(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda e: not e["title"].startswith("ISC Stormcast"),
        labels=("security-research", "diary"),
        scope="publisher_feed_summary",
        kind="community_diary",
    )


def collect_ivanti(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda e: bool(IVANTI_TITLE.search(e["title"])),
        labels=("official-source", "vendor-advisory"),
        scope="vendor_blog_feed_summary",
        kind="vendor_security_blog",
    )


def collect_greynoise(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda e: bool(GREYNOISE_INCLUDE.search(e["title"]))
        and not GREYNOISE_EXCLUDE.search(e["title"]),
        labels=("security-research", "threat-telemetry"),
        scope="publisher_feed_summary",
        kind="vendor_threat_research",
    )


# ---------------------------------------------------------------------------
# Zimbra security advisory table
# ---------------------------------------------------------------------------


def parse_zimbra_table(text: str, page_url: str, max_versions: int):
    soup = BeautifulSoup(text, "html.parser")
    table = None
    headers: list[str] = []
    for candidate in soup.select("table"):
        rows = candidate.select("tr")
        if not rows:
            continue
        current = [
            clean(cell.get_text(" "))
            for cell in rows[0].find_all(["th", "td"], recursive=False)
        ]
        if "CVE-ID" in current and any(h.startswith("Fix") for h in current):
            table, headers = candidate, current
            break
    if table is None:
        raise ValueError("Zimbra security advisory table not found")

    index = {name: i for i, name in enumerate(headers)}
    for required in ("Summary", "CVE-ID", "CVSS Score", "Zimbra Rating"):
        if required not in index:
            raise ValueError("Zimbra advisory table header changed: " + required)
    fix_column = next(i for i, h in enumerate(headers) if h.startswith("Fix"))
    reporter_column = index.get("Reporter")
    bug_column = index.get("Bug#")

    rows = []
    versions = []
    for row in table.select("tr")[1:]:
        cells = row.find_all("td", recursive=False)
        if not cells:
            continue
        if len(cells) != len(headers):
            raise ValueError("Zimbra advisory row width does not match header")
        values = [clean(cell.get_text(" ")) for cell in cells]
        fix = values[fix_column]
        if not fix or fix.lower() == "tbd":
            continue
        if fix not in versions:
            versions.append(fix)
        if len(versions) > max_versions:
            break
        summary = values[index["Summary"]]
        if not summary:
            raise ValueError("Zimbra advisory row has no summary")
        cves = sorted({m.upper() for m in CVE.findall(values[index["CVE-ID"]])})
        bug = values[bug_column] if bug_column is not None else ""
        rows.append(
            {
                "fix": fix,
                "summary": summary,
                "cves": cves,
                "cvss": values[index["CVSS Score"]],
                "rating": values[index["Zimbra Rating"]],
                "reporter": values[reporter_column] if reporter_column is not None else "",
                "bug": bug if bug and bug != "-" else "",
                "identifier": "zimbra:"
                + fix
                + ":"
                + hashlib.sha1(summary.encode("utf-8")).hexdigest()[:16],
                "url": page_url,
            }
        )
    if not rows:
        raise ValueError("Zimbra security advisory table contains no rows")
    return rows


def collect_zimbra(slug, manifest, state, client):
    settings = manifest["collection"]
    page_url = manifest["source"]["index_url"]
    text = client.get(page_url, settings["allowed_hosts"])
    rows = parse_zimbra_table(text, page_url, int(settings.get("max_versions", 3)))
    items = []
    for row in rows[: int(settings["max_entries"])]:
        body = "\n".join(
            [
                f"Zimbra Collaboration security advisory (fixed in {row['fix']})",
                f"Summary: {row['summary']}",
                "CVE: " + (", ".join(row["cves"]) or "none listed"),
                f"CVSS score: {row['cvss']}",
                f"Zimbra rating: {row['rating']}",
                f"Reporter: {row['reporter'] or 'not listed'}",
                f"Advisory index: {page_url}",
            ]
        )
        items.append(
            record(
                slug,
                manifest,
                identifier=row["identifier"],
                url=row["url"],
                title=f"Zimbra {row['fix']}: {row['summary']}"[:500],
                body=body,
                published=None,
                labels=("official-source", "vendor-advisory"),
                scope="official_advisory_table",
                severity=severity_from_cvss(row["cvss"]),
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "fixed_versions": [row["fix"]],
                    "cves": row["cves"],
                    "cvss_score": row["cvss"],
                    "zimbra_rating": row["rating"],
                    "reporter": row["reporter"] or None,
                    "bug_id": row["bug"] or None,
                    "primary_source": True,
                    "publication_date_available": False,
                },
            )
        )
    return items


# ---------------------------------------------------------------------------
# oss-security mailing list
# ---------------------------------------------------------------------------


def parse_oss_month(text: str, month_url: str) -> list[dict]:
    soup = BeautifulSoup(text, "html.parser")
    parts = urlsplit(month_url)
    match = re.search(r"/(\d{4})/(\d{2})/?$", parts.path.rstrip("/") or "/")
    if not match:
        raise ValueError("oss-security month URL has no year/month")
    year, month = int(match.group(1)), int(match.group(2))
    messages = []
    for anchor in soup.find_all("a", href=True):
        link = OSS_MONTH_LINK.match(anchor["href"])
        if not link:
            continue
        day, sequence = int(link.group(1)), int(link.group(2))
        title = clean(anchor.get_text(" "))
        if not title:
            continue
        url = urljoin(month_url, anchor["href"])
        if urlsplit(url).hostname not in {"www.openwall.com", "openwall.com"}:
            continue
        parent = anchor.find_parent("li") or anchor.parent
        author = ""
        if parent is not None:
            rest = clean(parent.get_text(" "))
            tail = rest[len(title):].strip() if rest.startswith(title) else rest
            found = re.search(r"\(([^()]*)\)\s*$", tail)
            if found:
                author = found.group(1)
        messages.append(
            {
                "id": urlsplit(url).path,
                "url": url,
                "title": title,
                "author": author,
                "sort": (year, month, day, sequence),
            }
        )
    return messages


def parse_oss_detail(text: str, fallback_title: str):
    soup = BeautifulSoup(text, "html.parser")
    pre = soup.select_one("pre")
    if pre is None:
        raise ValueError("oss-security message body not found")
    body = pre.get_text("\n").strip()
    if len(body) < 40:
        raise ValueError("oss-security message is unexpectedly short")
    date_match = re.search(r"^Date:\s*(.+?)\s*$", body, re.MULTILINE)
    published = parse_datetime(date_match.group(1)) if date_match else None
    from_match = re.search(r"^From:\s*(.+?)\s*$", body, re.MULTILINE)
    author = clean(from_match.group(1)) if from_match else ""
    if not published:
        raise ValueError("oss-security message has no parsable Date header")
    return body, published, author


def collect_oss_security(slug, manifest, state, client):
    settings = manifest["collection"]
    hosts = settings["allowed_hosts"]
    index_url = manifest["source"]["index_url"].rstrip("/") + "/"
    now = datetime.now(UTC)
    month_offsets = int(settings.get("months_to_scan", 2))
    months = []
    cursor = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    for _ in range(month_offsets):
        months.append(
            urljoin(index_url, f"{cursor.year:04d}/{cursor.month:02d}/")
        )
        cursor = (cursor - timedelta(days=1)).replace(
            day=1, hour=0, minute=0, second=0, microsecond=0
        )
    delivered = state.get("records", {})
    candidates = []
    seen = set()
    for month_url in months:
        text = client.get(month_url, hosts)
        for message in parse_oss_month(text, month_url):
            if message["id"] in seen or message["id"] in delivered:
                continue
            if not OSS_TITLE.search(message["title"]):
                continue
            seen.add(message["id"])
            candidates.append(message)
    candidates.sort(key=lambda m: m["sort"], reverse=True)
    selected = candidates[: int(settings["max_entries"])]
    items = []
    for message in selected:
        detail = client.get(message["url"], hosts, cache_id="oss-message", max_age=604800)
        body, published, author = parse_oss_detail(detail, message["title"])
        items.append(
            record(
                slug,
                manifest,
                identifier=message["id"],
                url=message["url"],
                title=message["title"][:500],
                body=body,
                published=published,
                labels=("mailing-list", "oss-security"),
                scope="mailing_list_message",
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "list": "oss-security",
                    "author": author or message["author"] or None,
                    "primary_source": True,
                    "publication_date_available": bool(published),
                },
            )
        )
    return items


# ---------------------------------------------------------------------------
# 安全内参 (SecRSS)
# ---------------------------------------------------------------------------


def parse_secrss_list(text: str, base_url: str) -> list[dict]:
    soup = BeautifulSoup(text, "html.parser")
    items = soup.select("ul#article-list li.list-item")
    if not items:
        raise ValueError("SecRSS article list not found")
    entries = []
    for node in items:
        anchor = node.select_one("h2.title a[href]")
        if anchor is None:
            continue
        url = urljoin(base_url, anchor["href"])
        if urlsplit(url).hostname not in {"www.secrss.com", "secrss.com"}:
            raise ValueError("SecRSS article link is outside the publisher")
        title = clean(anchor.get_text(" ")) or clean(anchor.get("title", ""))
        time_node = node.select_one(".time")
        if not title or time_node is None:
            raise ValueError("SecRSS list item is missing title or date")
        tag_node = node.select_one(".tag")
        author_node = node.select_one(".author")
        intro_node = node.select_one(".intro")
        entries.append(
            {
                "id": urlsplit(url).path,
                "url": url,
                "title": title,
                "date": clean(time_node.get_text(" ")),
                "tag": clean(tag_node.get_text(" ")) if tag_node else "",
                "author": clean(author_node.get_text(" ")) if author_node else "",
                "intro": clean(intro_node.get_text(" ")) if intro_node else "",
            }
        )
    return entries


def parse_secrss_article(text: str, url: str):
    soup = BeautifulSoup(text, "html.parser")
    article = soup.select_one("article")
    if article is None:
        raise ValueError("SecRSS article page has no article element")
    body_node = article.select_one(".article-body")
    if body_node is None:
        raise ValueError("SecRSS article has no body")
    for node in body_node.select("script, style"):
        node.decompose()
    body = body_node.get_text("\n", strip=True)
    if len(body) < 80:
        raise ValueError("SecRSS article body is unexpectedly short")
    return body


def collect_secrss(slug, manifest, state, client):
    settings = manifest["collection"]
    hosts = settings["allowed_hosts"]
    index_url = manifest["source"]["index_url"]
    text = client.get(index_url, hosts)
    entries = parse_secrss_list(text, index_url)
    cutoff = datetime.now(UTC) - timedelta(days=int(settings.get("recent_days", 30)))
    delivered = state.get("records", {})
    selected = []
    for entry in entries:
        if entry["id"] in delivered:
            continue
        published = parse_datetime(entry["date"], default_tz="Asia/Shanghai")
        if not published:
            continue
        if datetime.fromisoformat(published) < cutoff:
            continue
        selected.append((entry, published))
        if len(selected) == int(settings["max_entries"]):
            break
    items = []
    for entry, published in selected:
        detail = client.get(entry["url"], hosts, cache_id="secrss-article", max_age=604800)
        body = parse_secrss_article(detail, entry["url"])
        summary = entry["intro"] or body[:300]
        items.append(
            record(
                slug,
                manifest,
                identifier=entry["id"],
                url=entry["url"],
                title=entry["title"][:500],
                body=body,
                published=published,
                labels=("security-news", "zh"),
                scope="publisher_article",
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "author": entry["author"] or None,
                    "tag": entry["tag"] or None,
                    "summary": summary[:1000],
                    "primary_source": False,
                    "aggregator": True,
                    "primary_source_note": "以聚合转载与译文为主，保留原出处提示",
                },
            )
        )
        items[-1]["content"]["summary"] = summary[:1000]
    return items


COLLECTORS = {
    "bleepingcomputer_security": collect_bleepingcomputer,
    "therecord": collect_therecord,
    "sans_isc_diaries": collect_sans_isc,
    "zimbra_security_advisories": collect_zimbra,
    "ivanti_security_updates": collect_ivanti,
    "greynoise_blog": collect_greynoise,
    "oss_security": collect_oss_security,
    "secrss": collect_secrss,
}


def collect(slug: str, state: dict, client: Client | None = None) -> list[dict]:
    manifest, _, _ = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing source manifest")
    if slug not in COLLECTORS:
        raise ValueError("No weekly source adapter for slug: " + slug)
    client = client or Client(state)
    return COLLECTORS[slug](slug, manifest, state, client)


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
        keep = sorted(pages.items(), key=lambda pair: pair[1].get("at", 0), reverse=True)
        state["pages"] = dict(keep[:200])
    save_state(slug, state)
    LOG.info(
        "%s: records=%s result=%s", slug, len(items), receipt or "no new records"
    )
    return receipt
