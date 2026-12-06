"""Bounded first-party industrial advisories and security research adapters.

Discovery and article revisions are acknowledged only after complete ingest.
Public publisher domains are checked before every redirect. No credentials,
challenge bypass or cross-publisher CVE suppression. Explicit catalog metadata
fallbacks retain their scope, original URL and article-access error.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import suppress
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date

LOG = logging.getLogger(__name__)


def publisher_url(url, hosts):
    """Validate host, protocol and credentials before any network operation."""
    p = urlsplit(url.strip())
    if (
        p.scheme not in {"https", "http"}
        or p.hostname not in hosts
        or p.username
        or p.password
        or p.port not in {None, 80, 443}
    ):
        raise ValueError("URL outside approved publisher hosts: " + url)
    query = "&".join(
        part
        for part in p.query.split("&")
        if not part.split("=", 1)[0].lower().startswith("utm_")
        and part.split("=", 1)[0].lower() != "afd_azwaf_tok"
    )
    return urlunsplit(("https", p.netloc, p.path, query, ""))


class Client:
    def __init__(self):
        self.session = requests.Session()
        self.last = 0

    def get(self, url, hosts, *, headers=None):
        for _ in range(6):
            url = publisher_url(url, hosts)
            time.sleep(max(0, 1 - (time.monotonic() - self.last)))
            self.last = time.monotonic()
            with self.session.get(
                url,
                timeout=(10, 35),
                stream=True,
                allow_redirects=False,
                headers={
                    "User-Agent": "SecLensCollector/2.8 (+https://seclens.info/)",
                    **(headers or {}),
                },
            ) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    url = urljoin(url, response.headers["Location"])
                    continue
                response.raise_for_status()
                if response.status_code == 304:
                    return b"", url, dict(response.headers), 304
                chunks, size = [], 0
                for chunk in response.iter_content(65536):
                    size += len(chunk)
                    if size > 15_000_000:
                        raise ValueError("Publisher response exceeds 15 MB")
                    chunks.append(chunk)
                return (
                    b"".join(chunks),
                    url,
                    dict(response.headers),
                    response.status_code,
                )
        raise ValueError("Publisher redirect limit exceeded")


class BrowserClient:
    """Bounded public Chrome DOM reads in disposable profiles; no WebDriver."""

    def get(self, url, hosts, *, headers=None):
        url = publisher_url(url, hosts)
        binary = shutil.which("google-chrome") or shutil.which("chromium")
        mac = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        binary = binary or (mac if Path(mac).exists() else None)
        if not binary:
            raise RuntimeError(
                "This collector requires an existing Chrome installation"
            )
        with tempfile.TemporaryDirectory(prefix="seclens-browser-") as temp:
            output, errors = Path(temp) / "dom.html", Path(temp) / "stderr.log"
            command = [
                binary,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-dev-shm-usage",
                "--disable-extensions",
                "--blink-settings=imagesEnabled=false",
                "--disk-cache-size=1048576",
                "--virtual-time-budget=6000",
                "--user-data-dir=" + str(Path(temp) / "profile"),
                "--dump-dom",
                url,
            ]
            with output.open("wb") as stdout, errors.open("wb") as stderr:
                process = subprocess.Popen(
                    command, stdout=stdout, stderr=stderr, start_new_session=True
                )
                deadline = time.monotonic() + 45
                try:
                    while process.poll() is None:
                        if time.monotonic() > deadline:
                            raise TimeoutError("Publisher browser exceeded 45 seconds")
                        if (
                            output.stat().st_size > 15_000_000
                            or errors.stat().st_size > 1_000_000
                        ):
                            raise ValueError(
                                "Publisher browser output exceeds size limit"
                            )
                        time.sleep(0.1)
                finally:
                    # Chrome may leave subprocesses after the parent has completed.
                    with suppress(ProcessLookupError):
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            if process.returncode != 0:
                raise RuntimeError(
                    "Publisher browser failed: "
                    + errors.read_text(errors="replace")[-500:]
                )
            body = output.read_bytes()
            if len(body) > 15_000_000:
                raise ValueError("Publisher browser output exceeds size limit")
            soup = BeautifulSoup(body, "html.parser")
            title = soup.title.get_text() if soup.title else ""
            if len(soup.get_text(" ", strip=True)) < 200 or re.search(
                r"^(Access Denied|Just a moment|Azure WAF|Vercel Security Checkpoint)",
                title,
                re.IGNORECASE,
            ):
                raise ValueError(
                    "Publisher browser access remains challenged or denied"
                )
            canonical = soup.select_one('link[rel="canonical"]')
            final = (
                publisher_url(urljoin(url, canonical["href"]), hosts)
                if canonical
                else url
            )
            return body, final, {}, 200


def _hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _json_nodes(value):
    if isinstance(value, dict):
        yield value
        for x in value.values():
            yield from _json_nodes(x)
    elif isinstance(value, list):
        for x in value:
            yield from _json_nodes(x)


def article_date(soup):
    for selector, attr in [
        ('meta[property="article:published_time"]', "content"),
        ('meta[name="date"]', "content"),
        ("time[datetime]", "datetime"),
    ]:
        for n in soup.select(selector):
            if value := parsed_date(n.get(attr, "")):
                return value
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            for node in _json_nodes(json.loads(script.get_text())):
                if value := parsed_date(str(node.get("datePublished", ""))):
                    return value
        except (ValueError, TypeError):
            continue
    return None


def article_text(soup, selectors):
    """Use explicit verified content containers, never the entire document."""
    for selector in selectors:
        nodes = soup.select(selector)
        if not nodes:
            continue
        roots = [n for n in nodes if not any(p in nodes for p in n.parents)]
        parts = []
        for node in roots:
            for child in node.select(
                "script,style,nav,header,footer,form,button,aside"
            ):
                child.decompose()
            parts.append(node.get_text("\n", strip=True))
        text = "\n\n".join(parts)
        if len(text) >= 100:
            return text[:100000]
    raise ValueError("Verified article content container missing or unexpectedly short")


def publication_soup(body, cfg):
    # Some legacy WordPress pages contain decimal references without a semicolon.
    # Repair only that invalid syntax before Python's HTMLParser consumes it.
    if cfg.get("repair_missing_numeric_semicolons"):
        body = re.sub(rb"&#([0-9]+)(?=[^0-9;]|$)", rb"&#\1;", body)
    return BeautifulSoup(body, "html.parser")


def catalog_access_failure(error):
    if isinstance(error, requests.RequestException):
        return True
    return (
        isinstance(error, ValueError)
        and str(error) == "Publisher redirect limit exceeded"
    )


def feed_entries(body, base, cfg):
    root = ET.fromstring(body)
    # WAGO publishes an empty placeholder item; it has neither a title nor a URL.
    # Remove only completely empty placeholders, not malformed real records.
    if cfg.get("skip_empty_placeholders"):
        for parent in root.iter():
            for node in list(parent):
                if node.tag.rsplit("}", 1)[-1] != "item":
                    continue
                values = {
                    c.tag.rsplit("}", 1)[-1]: "".join(c.itertext()).strip()
                    for c in node
                }
                if not any(
                    values.get(k) for k in ("title", "link", "description", "content")
                ):
                    parent.remove(node)
        body = ET.tostring(root)
    entries = parse_feed(body, base)
    nodes = [n for n in root.iter() if n.tag.rsplit("}", 1)[-1] in {"entry", "item"}]
    result = []
    for entry, node in zip(entries, nodes, strict=True):
        categories = [
            n.text or n.get("term", "")
            for n in node
            if n.tag.rsplit("}", 1)[-1] == "category"
        ]
        entry["categories"] = categories
        if cfg.get("include_categories") and not set(categories) & set(
            cfg["include_categories"]
        ):
            continue
        if cfg.get("exclude_title") and re.search(
            cfg["exclude_title"], entry["title"], re.IGNORECASE
        ):
            continue
        try:
            entry["url"] = publisher_url(entry["url"], cfg["allowed_hosts"])
        except ValueError:
            continue
        if not re.search(cfg["link_pattern"], entry["url"]):
            continue
        entry["revision"] = hashlib.sha256(ET.tostring(node)).hexdigest()
        result.append(entry)
    if not entries:
        raise ValueError("Official feed unexpectedly empty")
    if not result:
        raise ValueError(
            "Official feed contains no records matching the monitored channel"
        )
    return result


def index_entries(body, base, cfg):
    soup = BeautifulSoup(body, "html.parser")
    result = {}
    for a in soup.select(cfg.get("link_selector", "a[href]")):
        try:
            url = publisher_url(urljoin(base, a["href"]), cfg["allowed_hosts"])
        except ValueError:
            continue
        if not re.search(cfg["link_pattern"], url):
            continue
        title_node = (
            a.select_one(cfg["index_title_selector"])
            if cfg.get("index_title_selector")
            else None
        )
        title = (title_node or a).get_text(" ", strip=True) or a.get("title", "")
        if cfg.get("exclude_title") and re.search(
            cfg["exclude_title"], title, re.IGNORECASE
        ):
            continue
        if cfg.get("exclude_url") and re.search(cfg["exclude_url"], url, re.IGNORECASE):
            continue
        if not title:
            continue
        parent = a.find_parent("tr") or a.parent
        context = parent.get_text(" ", strip=True)
        date_node = (
            a.select_one(cfg["index_date_selector"])
            if cfg.get("index_date_selector")
            else None
        )
        published = (
            parsed_date(date_node.get_text(" ", strip=True)) if date_node else None
        )
        result.setdefault(
            url,
            {
                "id": url,
                "url": url,
                "title": title[:500],
                "published_at": published,
                "categories": [],
                "revision": _hash(title + context + url),
                "index_context": context,
            },
        )
    if not result:
        raise ValueError("Official index contains no matching publications")
    entries = list(result.values())
    if cfg.get("reverse_index"):
        entries.reverse()
    if cfg.get("index_sort") == "date":

        def index_date(entry):
            match = re.search(r"\d{4}-\d{2}-\d{2}", entry["title"])
            return match.group() if match else ""

        entries.sort(key=index_date, reverse=True)
    return entries


def pdf_text(body):
    if not body.startswith(b"%PDF"):
        raise ValueError("Expected official PDF document")
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(body))
    if reader.is_encrypted and not reader.decrypt(""):
        raise ValueError("Official PDF requires a password")
    if len(reader.pages) > 120:
        raise ValueError("Official PDF exceeds 120 pages")
    text = "\n\n".join(page.extract_text() or "" for page in reader.pages)
    if len(text.strip()) < 100:
        raise ValueError("Official PDF text is unavailable (possibly scanned)")
    return text[:100000]


def csaf_record(body):
    doc = json.loads(body)
    if (
        not isinstance(doc, dict)
        or "document" not in doc
        or "vulnerabilities" not in doc
    ):
        raise ValueError("Expected official CSAF vulnerability document")
    document = doc["document"]
    title = document["title"]
    published = document.get("tracking", {}).get("initial_release_date")
    return title, published, json.dumps(doc, ensure_ascii=False, indent=2)[:100000]


def collect(slug, state=None, client=None, *, limit=None):
    """Collect without persisting, ingesting, or modifying caller state."""
    state = state or {}
    manifest, digest, _ = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing collector manifest")
    cfg = manifest["collection"]
    client = client or (BrowserClient() if cfg.get("browser_required") else Client())
    source = manifest["source"]
    old_entries = (
        state.get("entries", {}) if state.get("manifest_hash") == digest else {}
    )
    now = time.time()
    checks = state.get("checked_at", {})
    base = source.get("feed_url") or source["index_url"]
    conditional = {}
    if (
        old_entries
        and not state.get("backlog")
        and all(now - t < cfg.get("refresh_seconds", 86400) for t in checks.values())
    ):
        if state.get("etag"):
            conditional["If-None-Match"] = state["etag"]
        if state.get("last_modified"):
            conditional["If-Modified-Since"] = state["last_modified"]
    body, final, headers, status = client.get(
        base, cfg["allowed_hosts"], headers=conditional
    )
    if status == 304:
        return {"items": [], "unchanged": True, "backlog": False}
    if cfg["adapter"] == "codesys_index":
        entries = []
        for row in _json_nodes(json.loads(body)):
            if not row.get("advisory-link") or row.get("access_label") != "public":
                continue
            url = publisher_url(
                urljoin(final, row.get("csaf-link") or row["advisory-link"]),
                cfg["allowed_hosts"],
            )
            entries.append(
                {
                    "id": row["advisory-num"],
                    "url": url,
                    "title": row.get("file-name") or row["advisory-num"],
                    "published_at": None,
                    "categories": [],
                    "revision": _hash(json.dumps(row, sort_keys=True)),
                }
            )
        if not entries:
            raise ValueError("Official CMS has no public security advisories")
    elif cfg["adapter"] == "aem_index":
        rows = json.loads(body)
        data = rows["data"]
        total = int(rows.get("total", len(data)))
        for _page in range(1, 4):
            if len(data) >= total:
                break
            extra, _, _, _ = client.get(
                base + "?offset=" + str(len(data)) + "&limit=1000", cfg["allowed_hosts"]
            )
            chunk = json.loads(extra)["data"]
            if not chunk:
                raise ValueError(
                    "Official research index pagination unexpectedly empty"
                )
            data += chunk
        if len(data) < total:
            raise ValueError("Official research index exceeds bounded pagination")
        entries = []
        for row in data:
            url = publisher_url(
                urljoin(final, row.get("path", "")), cfg["allowed_hosts"]
            )
            if row.get("resourceType") != "research" or not re.search(
                cfg["link_pattern"], url
            ):
                continue
            entries.append(
                {
                    "id": url,
                    "url": url,
                    "title": row["title"],
                    "published_at": parsed_date(row.get("publishedDate", "")),
                    "categories": [],
                    "revision": _hash(json.dumps(row, sort_keys=True)),
                }
            )
        if not entries:
            raise ValueError("Official research index has no research records")
    else:
        if cfg["adapter"] == "json_html_index":
            values = [
                v
                for node in _json_nodes(json.loads(body))
                for v in node.values()
                if isinstance(v, str) and "<a " in v
            ]
            if not values:
                raise ValueError("Official CMS page has no publication table")
            body = "\n".join(values)
        entries = (
            feed_entries(body, final, cfg)
            if cfg["adapter"] == "feed"
            else index_entries(body, final, cfg)
        )
    for feed_url in cfg.get("additional_feed_urls", []):
        extra, extra_url, _, _ = client.get(feed_url, cfg["allowed_hosts"])
        entries += feed_entries(extra, extra_url, cfg)
    if cfg.get("filter_index_url"):
        index, index_url, _, _ = client.get(
            cfg["filter_index_url"], cfg["allowed_hosts"]
        )
        urls = {e["url"] for e in index_entries(index, index_url, cfg)}
        entries = [e for e in entries if e["url"] in urls]
        if not entries:
            raise ValueError("No feed entries match the publisher research index")
    if cfg["adapter"] in {"feed", "aem_index"} or cfg.get("additional_feed_urls"):
        entries.sort(
            key=lambda e: (e.get("published_at") or "", e["url"]), reverse=True
        )
    pending = [e for e in entries if old_entries.get(e["url"]) != e["revision"]]
    maximum = min(int(limit or cfg.get("max_entries", 5)), 25)
    selected = pending[:maximum]
    if not pending:
        selected = [
            e
            for e in entries
            if now - checks.get(e["url"], 0) >= cfg.get("refresh_seconds", 86400)
        ][:maximum]
    records, revisions, checked, access_issues = [], {}, {}, {}
    for e in selected:
        url, published, title = e["url"], e.get("published_at"), e["title"]
        article_error = None
        if cfg.get("feed_fulltext"):
            text = e["feed_body"]
            if len(text) < 100:
                raise ValueError("Official fulltext feed unexpectedly short")
            scope = "original_publisher_feed_fulltext"
        else:
            try:
                content, url, _, _ = client.get(url, cfg["allowed_hosts"])
            except (requests.RequestException, ValueError) as error:
                if not (
                    cfg.get("catalog_metadata_on_access_error")
                    and e.get("index_context")
                    and catalog_access_failure(error)
                ):
                    raise
                article_error = f"{type(error).__name__}: {error}"
                content = None
                LOG.warning("%s: article unavailable %s: %s", slug, url, article_error)
            document_format = cfg.get("document_format")
            if document_format == "auto_advisory":
                document_format = "pdf" if content.startswith(b"%PDF") else "csaf"
            if content is None:
                text = e["index_context"]
                scope = "official_research_catalog_metadata"
            elif document_format == "csaf":
                title, published, text = csaf_record(content)
                scope = "official_csaf_document"
            elif document_format == "pdf":
                text = pdf_text(content)
                scope = "official_pdf_document"
                # Do not infer publication dates from CVE years or HTTP modification times.
                match = re.search(
                    r"(?:Initial (?:publication|release)|Publication [Dd]ate|Release [Dd]ate|First [Pp]ublished)\s*[:\-]?\s*(\d{4}-\d{2}-\d{2})",
                    text,
                )
                published = parsed_date(match.group(1)) if match else None
                if title.lower().endswith(".pdf"):
                    title = title[:-4] + ": " + " ".join(text.splitlines()[:3])[:180]
            else:
                soup = publication_soup(content, cfg)
                published = published or article_date(soup)
                text = article_text(soup, cfg["detail_selectors"])
                scope = "original_publisher_article"
                # A feed/index URL is the stable publisher identity even after a migration.
                if heading := soup.select_one("h1"):
                    title = heading.get_text(" ", strip=True) or title
        record = item(
            slug,
            e["id"],
            url,
            title,
            text,
            published,
            scope=scope,
            extra={
                "primary_source": True,
                "publisher": source["publisher"],
                "publication_url": url,
                "discovery_url": base,
                "content_type": cfg.get("content_type", "research"),
                "publisher_categories": e.get("categories", []),
                "publication_date_available": bool(published),
                **(
                    {"detail_fetched": False, "article_fetch_error": article_error}
                    if article_error
                    else {}
                ),
            },
        )
        record["labels"].append("primary-source")
        records.append(record)
        revisions[e["url"]] = e["revision"]
        checked[e["url"]] = now
        access_issues[e["url"]] = (
            {"article_url": e["url"], "error": article_error, "checked_at": now}
            if article_error
            else None
        )
    headers = requests.structures.CaseInsensitiveDict(headers)
    return {
        "items": records,
        "revisions": revisions,
        "checked_at": checked,
        "article_access_issues": access_issues,
        "eligible": len(entries),
        "backlog": len(pending) > len(selected),
        "manifest_hash": digest,
        "etag": headers.get("ETag"),
        "last_modified": headers.get("Last-Modified"),
    }


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    result = collect(slug, state)
    receipt = push_incremental(slug, result["items"], state=state)
    if not result.get("unchanged"):
        if state.get("manifest_hash") != result["manifest_hash"]:
            state["entries"] = {}
            state["checked_at"] = {}
        state.setdefault("entries", {}).update(result["revisions"])
        state.setdefault("checked_at", {}).update(result["checked_at"])
        issues = state.setdefault("article_access_issues", {})
        for url, issue in result.get("article_access_issues", {}).items():
            if issue:
                issues[url] = issue
            else:
                issues.pop(url, None)
        for key in ("manifest_hash", "etag", "last_modified", "backlog"):
            state[key] = result[key]
        save_state(slug, state)
    LOG.info(
        "%s: records=%s eligible=%s backlog=%s result=%s",
        slug,
        len(result["items"]),
        result.get("eligible"),
        result.get("backlog"),
        receipt,
    )
    return receipt
