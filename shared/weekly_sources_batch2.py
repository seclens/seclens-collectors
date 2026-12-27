"""Sources approved from the 2026-12-27 weekly source discovery batch.

Eleven public feed/page sources plus one trust-center page that needs a
browser (AnyDesk). Each source keeps its own manifest, filter and identity
rules; unverified dark-web sale claims are labelled as such.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import parse_datetime
from shared.weekly_sources import (
    Client,
    clean,
    feed_entries,
    feed_source,
    record,
)

LOG = logging.getLogger(__name__)
UTC = timezone.utc  # noqa: UP017
SHANGHAI = timezone(timedelta(hours=8))


def feed_records(
    slug,
    manifest,
    client,
    *,
    accept,
    labels,
    scope,
    kind,
    body_fallback=None,
    transform=None,
):
    """Feed reader with an explicit fallback for entries lacking a summary."""
    settings = manifest["collection"]
    feed_url = manifest["source"]["feed_url"]
    entries = feed_entries(client.get(feed_url, settings["allowed_hosts"]), feed_url)
    if not entries:
        raise ValueError("Publisher feed unexpectedly contains no entries")
    selected = [entry for entry in entries if accept(entry)][: int(settings["max_entries"])]
    items = []
    for entry in selected:
        body = entry["summary"]
        if len(body) < 40 and body_fallback is not None:
            body = body_fallback(entry)
        item = record(
            slug,
            manifest,
            identifier=entry["id"],
            url=entry["url"],
            title=entry["title"][:500],
            body=body,
            published=entry["published_at"],
            labels=list(labels),
            scope=scope,
            extra={
                "publisher": manifest["source"]["publisher"],
                "source_kind": kind,
                "author": entry["author"] or None,
                "categories": entry["categories"],
                "primary_source": True,
                "publication_date_available": bool(entry["published_at"]),
            },
        )
        if transform is not None:
            transform(item, entry)
        items.append(item)
    return items


# ---------------------------------------------------------------------------
# Feed-backed sources
# ---------------------------------------------------------------------------


def collect_darkwebinformer(slug, manifest, state, client):
    items = feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: True,
        labels=("security-news", "unverified-claim"),
        scope="unverified_claim_feed_summary",
        kind="darkweb_aggregator",
    )
    for item in items:
        item["extra"]["unverified"] = True
    return items


HIBP_ACCOUNTS = re.compile(r"([\d,]+)\s+breached accounts", re.IGNORECASE)


def collect_hibp(slug, manifest, state, client):
    items = feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: True,
        labels=("breach", "verified-breach"),
        scope="breach_announcement_summary",
        kind="verified_breach_catalog",
    )
    for item in items:
        title = item["content"]["title"]
        match = HIBP_ACCOUNTS.search(title)
        item["extra"]["breached_accounts"] = (
            int(match.group(1).replace(",", "")) if match else None
        )
        item["extra"]["breach_name"] = title.split(" - ")[0].strip()
    return items


def collect_ransomlook(slug, manifest, state, client):
    def fallback(entry):
        victim, separator, group = entry["title"].rpartition(" By ")
        victim = victim.strip() if separator else entry["title"]
        group = group.strip() if separator else "unknown group"
        return (
            f"{victim} listed by {group} on a ransomware leak site "
            f"(feed description not provided). {entry['url']}"
        )

    def transform(item, entry):
        title = item["content"]["title"]
        victim, separator, group = title.rpartition(" By ")
        if not separator:
            victim, group = title, ""
        item["extra"]["victim"] = victim.strip()
        item["extra"]["group"] = group.strip() or None
        item["source"]["origin_url"] = item["source"]["origin_url"].replace(
            "//www.ransomlook.io//", "//www.ransomlook.io/", 1
        )

    return feed_records(
        slug,
        manifest,
        client,
        accept=lambda entry: True,
        labels=("ransomware", "leak-site-listing"),
        scope="ransomware_leak_site_listing",
        kind="ransomware_tracker",
        body_fallback=fallback,
        transform=transform,
    )


def collect_zerotier(slug, manifest, state, client):
    def fallback(entry):
        return (
            f"ZeroTier One release {entry['title']} "
            f"(GitHub release notes not provided in feed). {entry['url']}"
        )

    def transform(item, entry):
        item["extra"]["repository"] = "zerotier/ZeroTierOne"

    return feed_records(
        slug,
        manifest,
        client,
        accept=lambda entry: True,
        labels=("release-notes", "remote-access", "github-release"),
        scope="github_release_notes",
        kind="vendor_release_feed",
        body_fallback=fallback,
        transform=transform,
    )


TAILSCALE_DESCRIPTION = re.compile(
    r"Description\s*:\s*(.+?)(?:\s+What happened\?|\s+Affected|\s*$)", re.IGNORECASE
)


def collect_tailscale(slug, manifest, state, client):
    items = feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: True,
        labels=("official-source", "vendor-advisory", "remote-access"),
        scope="official_security_bulletin_feed",
        kind="vendor_security_bulletin",
    )
    for item in items:
        advisory_id = item["content"]["title"]
        body = item["content"]["body_text"]
        match = TAILSCALE_DESCRIPTION.search(body)
        summary = clean(match.group(1) if match else body[:160])[:160].rstrip(".,;")
        if summary and advisory_id not in summary:
            item["content"]["title"] = f"Tailscale {advisory_id}: {summary}"[:500]
        item["extra"]["advisory_id"] = advisory_id
    return items


def collect_rustdesk(slug, manifest, state, client):
    items = feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: entry["title"].strip().lower() != "nightly",
        labels=("open-source", "remote-desktop", "release-notes"),
        scope="github_release_notes",
        kind="open_source_release_feed",
    )
    for item in items:
        title = item["content"]["title"]
        if not title.lower().startswith("rustdesk"):
            item["content"]["title"] = f"RustDesk {title}"[:500]
        item["extra"]["repository"] = "rustdesk/rustdesk"
    return items


def collect_securityaffairs(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: True,
        labels=("security-news",),
        scope="media_feed_summary",
        kind="independent_security_news",
    )


def collect_cyberscoop(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: urlsplit(entry["url"]).hostname
        in {"cyberscoop.com", "www.cyberscoop.com"},
        labels=("security-news", "policy"),
        scope="media_feed_summary",
        kind="policy_news",
    )


def collect_thedfirreport(slug, manifest, state, client):
    return feed_source(
        slug,
        manifest,
        state,
        client,
        accept=lambda entry: True,
        labels=("security-research", "incident-response"),
        scope="publisher_feed_summary",
        kind="incident_report",
    )


# ---------------------------------------------------------------------------
# 贝锐安全应急响应中心（向日葵 / 蒲公英 / 花生壳）
# ---------------------------------------------------------------------------

ORAY_VIEW = re.compile(r"[?&]c=page&a=view&id=(\d+)")
ORAY_DATE = re.compile(r"发布日期[：:]\s*(\d{4}/\d{2}/\d{2})")
ORAY_NOTICE = re.compile(r"安全通告")


def parse_oray_list(text: str, base_url: str) -> list[dict]:
    soup = BeautifulSoup(text, "html.parser")
    entries, seen = [], set()
    for anchor in soup.find_all("a", href=True):
        match = ORAY_VIEW.search(anchor["href"])
        if not match:
            continue
        title = clean(anchor.get_text(" "))
        if not title or not ORAY_NOTICE.search(title):
            continue
        identifier = "oray-" + match.group(1)
        if identifier in seen:
            continue
        seen.add(identifier)
        entries.append(
            {
                "id": identifier,
                "url": urljoin(base_url, anchor["href"]),
                "title": title,
            }
        )
    return entries


def parse_oray_detail(text: str):
    soup = BeautifulSoup(text, "html.parser")
    node = soup.select_one(".article_body")
    if node is None:
        raise ValueError("Oray advisory body not found")
    for child in node.select("script, style"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    if len(body) < 40:
        raise ValueError("Oray advisory body is unexpectedly short")
    match = ORAY_DATE.search(soup.get_text(" ", strip=True))
    published = None
    if match:
        published = (
            datetime.strptime(match.group(1), "%Y/%m/%d")
            .replace(tzinfo=SHANGHAI)
            .isoformat()
        )
    return body, published


def collect_oray(slug, manifest, state, client):
    settings = manifest["collection"]
    hosts = settings["allowed_hosts"]
    index_url = manifest["source"]["index_url"]
    entries = parse_oray_list(client.get(index_url, hosts), index_url)
    if not entries:
        raise ValueError("Oray security notice list contains no security notices")
    delivered = state.get("records", {})
    selected = [
        entry for entry in entries if entry["id"] not in delivered
    ][: int(settings["max_entries"])]
    items = []
    for entry in selected:
        detail = client.get(entry["url"], hosts, cache_id="oray-detail", max_age=604800)
        body, published = parse_oray_detail(detail)
        items.append(
            record(
                slug,
                manifest,
                identifier=entry["id"],
                url=entry["url"],
                title=entry["title"][:500],
                body=body,
                published=published,
                labels=("official-source", "vendor-advisory", "remote-access"),
                scope="official_vendor_advisory",
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "advisory_ref": entry["id"],
                    "primary_source": True,
                    "publication_date_available": bool(published),
                },
            )
        )
    return items


# ---------------------------------------------------------------------------
# 火绒安全实验室 病毒报告
# ---------------------------------------------------------------------------

HUORONG_LINK = re.compile(r"/document/tech/vir_report/(\d+)/?$")


def parse_huorong_list(text: str, base_url: str) -> list[dict]:
    soup = BeautifulSoup(text, "html.parser")
    entries, seen = [], set()
    for anchor in soup.find_all("a", href=True):
        match = HUORONG_LINK.search(urlsplit(anchor["href"]).path)
        if not match:
            continue
        row = anchor.find_parent("li") or anchor
        title_node = row.select_one(".std_title4")
        date_node = row.select_one(".hnbt_time")
        summary_node = row.select_one(".hnbt_parga")
        title = (
            clean(title_node.get_text(" "))
            if title_node
            else clean(anchor.get_text(" "))
        )
        date = clean(date_node.get_text(" ")) if date_node else ""
        summary = clean(summary_node.get_text(" ")) if summary_node else ""
        if not title:
            raise ValueError("Huorong list item has no title")
        identifier = "huorong-" + match.group(1)
        if identifier in seen:
            continue
        seen.add(identifier)
        entries.append(
            {
                "id": identifier,
                "url": urljoin(base_url, urlsplit(anchor["href"]).path),
                "title": title,
                "date": date,
                "summary": summary,
            }
        )
    return entries


def parse_huorong_detail(text: str) -> str:
    soup = BeautifulSoup(text, "html.parser")
    node = soup.select_one(".casedet_wrap_bt_text") or soup.select_one(".cwbt_cont")
    if node is None:
        raise ValueError("Huorong article body not found")
    for child in node.select("script, style"):
        child.decompose()
    body = node.get_text("\n", strip=True)
    if len(body) < 80:
        raise ValueError("Huorong article body is unexpectedly short")
    return body


def collect_huorong(slug, manifest, state, client):
    settings = manifest["collection"]
    hosts = settings["allowed_hosts"]
    index_url = manifest["source"]["index_url"]
    entries = parse_huorong_list(client.get(index_url, hosts), index_url)
    if not entries:
        raise ValueError("Huorong virus report list contains no entries")
    delivered = state.get("records", {})
    selected = [
        entry for entry in entries if entry["id"] not in delivered
    ][: int(settings["max_entries"])]
    items = []
    for entry in selected:
        detail = client.get(
            entry["url"], hosts, cache_id="huorong-article", max_age=604800
        )
        body = parse_huorong_detail(detail)
        published = parse_datetime(entry["date"], default_tz="Asia/Shanghai")
        item = record(
            slug,
            manifest,
            identifier=entry["id"],
            url=entry["url"],
            title=entry["title"][:500],
            body=body,
            published=published,
            labels=("security-research", "malware-analysis", "zh"),
            scope="vendor_research_article",
            extra={
                "publisher": manifest["source"]["publisher"],
                "summary": entry["summary"][:1000],
                "primary_source": True,
                "publication_date_available": bool(published),
            },
        )
        if entry["summary"]:
            item["content"]["summary"] = entry["summary"][:1000]
        items.append(item)
    return items


# ---------------------------------------------------------------------------
# AnyDesk Trust Center（Vanta JS 页面，需要 Chrome）
# ---------------------------------------------------------------------------

ANYDESK_ROWS_JS = """
return Array.from(document.querySelectorAll("tbody tr")).map(function (row) {
  var heading = row.querySelector("h3");
  var text = (row.innerText || row.textContent || "").replace(/\\s+/g, " ").trim();
  var links = Array.from(row.querySelectorAll("a[href]")).map(function (a) { return a.href; });
  return {title: heading ? heading.textContent.replace(/\\s+/g, " ").trim() : "", text: text, links: links};
});
"""
ANYDESK_PUBLISHED = re.compile(r"Published\s+[A-Za-z]{3},\s+([A-Za-z]{3}\s+\d{1,2},\s+\d{4})")


def parse_anydesk_rows(rows: list[dict]) -> list[dict]:
    entries = []
    for row in rows:
        title = clean(row.get("title") or "")
        text = clean(row.get("text") or "")
        if not title or title.lower().startswith("subscribe to"):
            continue
        match = ANYDESK_PUBLISHED.search(text)
        published = None
        if match:
            published = (
                datetime.strptime(clean(match.group(1)), "%b %d, %Y")
                .replace(tzinfo=UTC)
                .isoformat()
            )
        body = text[match.end():] if match else text
        body = clean(body.split("Read more")[0].replace("Opens in new tab", " "))
        if len(body) < 40:
            raise ValueError("AnyDesk update description is unexpectedly short")
        identifier = "anydesk-" + hashlib.sha1(
            (title + "|" + (published or "")).encode("utf-8")
        ).hexdigest()[:16]
        entries.append(
            {
                "id": identifier,
                "title": title,
                "body": body,
                "published": published,
                "links": [link for link in (row.get("links") or []) if link],
            }
        )
    return entries


def render_anydesk(url: str) -> list[dict]:
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.support.ui import WebDriverWait
    from webdriver_manager.chrome import ChromeDriverManager

    options = webdriver.ChromeOptions()
    options.add_argument("--headless=new")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    options.add_argument("--disable-extensions")
    options.add_argument("--no-first-run")
    options.add_argument("--disable-background-networking")
    options.add_argument("--window-size=1366,900")
    options.add_argument(
        "--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
    )
    chrome_binary = os.environ.get("CHROME_BINARY_PATH")
    chrome_driver = os.environ.get("CHROME_DRIVER_PATH")
    if chrome_binary and os.path.exists(chrome_binary):
        options.binary_location = chrome_binary
    if chrome_driver and os.path.exists(chrome_driver):
        service = Service(chrome_driver)
    else:
        service = Service(ChromeDriverManager().install())
    driver = webdriver.Chrome(service=service, options=options)
    try:
        driver.set_page_load_timeout(45)
        driver.get(url)
        WebDriverWait(driver, 30).until(
            lambda browser: browser.execute_script(
                "return Array.from(document.querySelectorAll('tbody tr')).some("
                "function (row) { return (row.innerText || '').trim().length > 40; })"
            )
        )
        return driver.execute_script(ANYDESK_ROWS_JS)
    finally:
        driver.quit()


def collect_anydesk(slug, manifest, state, client):
    settings = manifest["collection"]
    page_url = manifest["source"]["index_url"]
    entries = parse_anydesk_rows(render_anydesk(page_url))
    if not entries:
        raise ValueError("AnyDesk Trust Center returned no security updates")
    delivered = state.get("records", {})
    selected = [
        entry for entry in entries if entry["id"] not in delivered
    ][: int(settings["max_entries"])]
    items = []
    for entry in selected:
        title = entry["title"]
        if entry["published"]:
            title = f"{title} ({entry['published'][:10]})"
        items.append(
            record(
                slug,
                manifest,
                identifier=entry["id"],
                url=page_url,
                title=title[:500],
                body=entry["body"],
                published=entry["published"],
                labels=("official-source", "vendor-advisory", "remote-access"),
                scope="official_vendor_update",
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "links": entry["links"],
                    "primary_source": True,
                    "publication_date_available": bool(entry["published"]),
                },
            )
        )
    return items


COLLECTORS = {
    "darkwebinformer": collect_darkwebinformer,
    "hibp_breaches": collect_hibp,
    "ransomlook": collect_ransomlook,
    "zerotier_security": collect_zerotier,
    "tailscale_security": collect_tailscale,
    "rustdesk_releases": collect_rustdesk,
    "oray_security": collect_oray,
    "anydesk_security": collect_anydesk,
    "huorong_virus_report": collect_huorong,
    "securityaffairs": collect_securityaffairs,
    "cyberscoop": collect_cyberscoop,
    "thedfirreport": collect_thedfirreport,
}


def collect(slug: str, state: dict, client: Client | None = None) -> list[dict]:
    manifest, _, _ = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing source manifest")
    if slug not in COLLECTORS:
        raise ValueError("No batch-2 weekly source adapter for slug: " + slug)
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
        keep = sorted(
            pages.items(), key=lambda pair: pair[1].get("at", 0), reverse=True
        )
        state["pages"] = dict(keep[:200])
    save_state(slug, state)
    LOG.info("%s: records=%s result=%s", slug, len(items), receipt or "no new records")
    return receipt
