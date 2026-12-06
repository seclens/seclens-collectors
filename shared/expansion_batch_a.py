"""Bounded first-party vendor catalogs for the December expansion.

Catalogs and article templates are configured separately. Public HTML challenges,
empty catalogs and missing article bodies are errors, never successful ingestion.
The existing delivery helper advances fingerprints only after acknowledgement.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date
from shared.vendor_research import PublisherClient, validate_url

UTC = timezone(timedelta(0))  # Python 3.10 on production collector nodes.

logger = logging.getLogger(__name__)

DATE = re.compile(
    r"20\d{2}[-/.年]\d{1,2}[-/.月]\d{1,2}日?(?:[ T]\d{2}:\d{2}(?::\d{2})?)?"
    r"|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
    r"\s+\d{1,2},?\s+20\d{2}",
    re.IGNORECASE,
)


class BrowserClient:
    """Read public pages in a disposable browser profile, never a user's profile."""

    def __init__(self, ready_selector=None):
        self.ready_selector = ready_selector
        self.binary = os.environ.get("SECLENS_BROWSER_BIN") or shutil.which(
            "google-chrome"
        )
        if not self.binary:
            mac_binary = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
            self.binary = mac_binary if os.path.isfile(mac_binary) else None
        if not self.binary:
            raise RuntimeError(
                "This official source requires an installed Chrome browser"
            )
        self.last = None

    def get(self, url, hosts):
        import requests
        import websocket

        validate_url(url, hosts)
        if self.last is not None:
            time.sleep(max(0, 1 - (time.monotonic() - self.last)))
        self.last = time.monotonic()
        deadline = time.monotonic() + 45
        with tempfile.TemporaryDirectory(prefix="seclens-public-browser-") as directory:
            process = subprocess.Popen(
                [
                    self.binary,
                    "--headless=new",
                    "--disable-gpu",
                    "--disable-dev-shm-usage",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--renderer-process-limit=2",
                    "--remote-debugging-address=127.0.0.1",
                    "--remote-debugging-port=0",
                    "--user-data-dir=" + directory,
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            connection = None
            try:
                active_port = os.path.join(directory, "DevToolsActivePort")
                while not os.path.exists(active_port):
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(
                            "Public browser failed to expose its isolated debugging port"
                        )
                    time.sleep(0.1)
                with open(active_port, encoding="utf-8") as stream:
                    port = int(stream.readline().strip())
                with requests.Session() as local:
                    # This session talks only to the owned browser on loopback.
                    local.trust_env = False
                    response = local.get(
                        f"http://127.0.0.1:{port}/json/list", timeout=3
                    )
                    response.raise_for_status()
                    target = next(
                        target for target in response.json() if target["type"] == "page"
                    )
                connection = websocket.create_connection(
                    target["webSocketDebuggerUrl"], timeout=1, suppress_origin=True
                )
                connection.send(
                    json.dumps(
                        {"id": 1, "method": "Page.navigate", "params": {"url": url}}
                    )
                )
                sequence = 1
                selector_ready = (
                    (
                        " || !!document.querySelector("
                        + json.dumps(self.ready_selector)
                        + ")"
                    )
                    if self.ready_selector
                    else ""
                )
                while time.monotonic() < deadline:
                    sequence += 1
                    connection.send(
                        json.dumps(
                            {
                                "id": sequence,
                                "method": "Runtime.evaluate",
                                "params": {
                                    "expression": "JSON.stringify({ready:!!document.body && document.body.innerText.length>200 && (document.body.innerText.includes('CVE-')"
                                    + selector_ready
                                    + "),url:location.href,html:document.documentElement.outerHTML})",
                                    "returnByValue": True,
                                },
                            }
                        )
                    )
                    while time.monotonic() < deadline:
                        try:
                            message = json.loads(connection.recv())
                        except websocket.WebSocketTimeoutException:
                            continue
                        if message.get("id") != sequence:
                            continue
                        value = message.get("result", {}).get("result", {}).get("value")
                        page = json.loads(value) if isinstance(value, str) else {}
                        if page.get("ready"):
                            final_url = page["url"]
                            validate_url(final_url, hosts)
                            body = page["html"].encode("utf-8")
                            if len(body) > 10_000_000:
                                raise RuntimeError(
                                    "Public browser response exceeds size limit"
                                )
                            return body, final_url, {}, 200
                        break
                    time.sleep(0.5)
                raise RuntimeError(
                    "Public browser timed out before real CVE publication content appeared"
                )
            finally:
                if connection is not None:
                    connection.close()
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait(timeout=5)


def clean(node):
    """Remove page furniture inside an explicitly selected article container."""
    node = BeautifulSoup(str(node), "html.parser")
    for n in node.select("script,style,nav,header.site-header,footer,form,button"):
        n.decompose()
    return node.get_text("\n", strip=True)


def date_in(text, language="en"):
    text = re.sub(r"(?<=\d)\s+(?=[年月日])|(?<=[年月])\s+(?=\d)", "", text or "")
    match = DATE.search(text)
    if not match:
        match = re.search(
            r"\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+20\d{2}",
            text,
            re.IGNORECASE,
        )
    if not match:
        return None
    value = re.sub(r"[年月/.]", "-", match.group()).replace("日", "")
    numeric = re.match(r"(20\d{2})-(\d{1,2})-(\d{1,2})(.*)", value)
    if numeric:
        y, m, d, rest = numeric.groups()
        value = f"{y}-{int(m):02d}-{int(d):02d}{rest}"
        zone = re.search(r"UTC([+-]\d{1,2})", text[match.end() : match.end() + 12])
        if zone:
            return (
                datetime.fromisoformat(value)
                .replace(tzinfo=timezone(timedelta(hours=int(zone.group(1)))))
                .astimezone(UTC)
                .isoformat()
            )
    result = parsed_date(value, language)
    if result:
        return result
    for fmt in (
        "%b %d, %Y",
        "%b %d %Y",
        "%B %d, %Y",
        "%B %d %Y",
        "%d %b %Y",
        "%d %B %Y",
    ):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC).isoformat()
        except ValueError:
            pass
    return None


def read(client, url, cfg):
    validate_url(url, cfg["allowed_hosts"])
    body, final_url, _, _ = client.get(url, cfg["allowed_hosts"])
    validate_url(final_url, cfg["allowed_hosts"])
    return body, final_url


def html_candidates(body, index, cfg, language="en"):
    soup = BeautifulSoup(body, "html.parser")
    rows = {}
    for anchor in soup.select(cfg.get("link_selector", "a[href]")):
        href = anchor.get("href", "")
        if not re.search(cfg["link_pattern"], href):
            continue
        url = urljoin(cfg.get("base_url", index), href)
        validate_url(url, cfg["allowed_hosts"])
        row = anchor.find_parent(cfg["row_tag"]) if cfg.get("row_tag") else anchor
        row = row or anchor
        title_node = (
            row.select_one(cfg["title_selector"])
            if cfg.get("title_selector")
            else anchor
        )
        if title_node is None:
            raise ValueError("Official catalog title selector missing")
        title = title_node.get_text(" ", strip=True)
        if len(title) < 4 or url in rows:
            continue
        if cfg.get("title_pattern") and not re.search(
            cfg["title_pattern"], title, re.IGNORECASE
        ):
            continue
        date_node = (
            row.select_one(cfg["row_date_selector"])
            if cfg.get("row_date_selector")
            else row
        )
        if cfg.get("row_date_parts"):
            date_text = "".join(
                n.get_text(" ", strip=True)
                for selector in cfg["row_date_parts"]
                if (n := row.select_one(selector))
            )
        else:
            date_text = date_node.get_text(" ", strip=True) if date_node else ""
        rows[url] = {
            "url": url,
            "title": title,
            "published_at": date_in(date_text, language),
        }
    if not rows:
        raise ValueError("Official catalog has no matching publications")
    return list(rows.values())


def article(entry, cfg, client, language="en"):
    body, _ = read(client, entry["url"], cfg)
    soup = BeautifulSoup(body, "html.parser")
    containers = soup.select(cfg["detail_selector"])
    if not containers:
        raise ValueError("Official article container is missing: " + entry["url"])
    text = "\n\n".join(clean(n) for n in containers)
    if len(text.strip()) < cfg.get("minimum_body_chars", 80):
        raise ValueError("Official article body is unexpectedly short")
    if cfg.get("detail_title_selector"):
        heading = soup.select_one(cfg["detail_title_selector"])
        if heading is None:
            raise ValueError("Official article heading missing")
        entry["title"] = heading.get_text(" ", strip=True)
    published = entry.get("published_at")
    if not published:
        for selector in (
            "meta[property='article:published_time']",
            "meta[name='date']",
            "meta[name='pubdate']",
            "time[datetime]",
        ):
            node = soup.select_one(selector)
            if node:
                published = parsed_date(
                    node.get("content") or node.get("datetime"), language
                )
                if published:
                    break
    if not published and cfg.get("date_selector"):
        node = soup.select_one(cfg["date_selector"])
        if node:
            published = date_in(node.get_text(" ", strip=True), language)
    return text, published


def html_sections(body, url, cfg, language):
    """Publish each advisory section of a single, maintained official document."""
    soup = BeautifulSoup(body, "html.parser")
    records = []
    for heading in soup.select(cfg["section_selector"]):
        title = heading.get_text(" ", strip=True)
        if cfg.get("title_pattern") and not re.search(
            cfg["title_pattern"], title, re.IGNORECASE
        ):
            continue
        chunks = []
        for n in heading.next_siblings:
            if getattr(n, "name", None) == heading.name:
                break
            chunks.append(str(n))
        text = clean(BeautifulSoup("".join(chunks), "html.parser"))
        if len(text) < 40:
            raise ValueError("Official advisory section body is missing")
        fragment = heading.get("id")
        records.append(
            {
                "url": url + ("#" + fragment if fragment else ""),
                "id": fragment or hashlib.sha256(title.encode()).hexdigest(),
                "title": title,
                "body": text,
                "published_at": date_in(text, language),
            }
        )
    if not records:
        raise ValueError("Official document has no advisory sections")
    return records


def collect(slug, *, client=None, limit=None):
    manifest, _, _ = load_manifest_for_slug(slug)
    if not manifest:
        raise ValueError("Missing collector manifest")
    cfg = manifest["collection"]
    client = client or (
        BrowserClient(cfg.get("browser_ready_selector"))
        if cfg.get("browser")
        else PublisherClient()
    )
    language = manifest.get("language", "en")
    index = manifest["source"]["index_url"]
    body, index = read(client, cfg.get("catalog_url", index), cfg)
    mode = cfg.get("mode", "html")
    if mode == "sections":
        entries = html_sections(body, index, cfg, language)
    elif mode == "feed":
        entries = parse_feed(body, index)
        for entry in entries:
            validate_url(entry["url"], cfg["allowed_hosts"])
        if cfg.get("title_pattern"):
            entries = [
                entry
                for entry in entries
                if re.search(cfg["title_pattern"], entry["title"], re.IGNORECASE)
            ]
    elif mode == "honor":
        entries = honor_candidates(body, index, cfg)
    elif mode in {"netapp", "qnap"}:
        entries = api_candidates(body, cfg, mode)
    elif mode == "dahua_catalog":
        entries = dahua_candidates(body, cfg)
    elif mode == "tplink":
        entries = tplink_candidates(body, cfg)
    else:
        entries = html_candidates(body, index, cfg, language)
    if not entries:
        raise ValueError("Official publication channel is empty")
    if cfg.get("reverse_catalog"):
        entries.reverse()
    if cfg.get("sort_by_date"):
        entries = sorted(
            entries, key=lambda e: e.get("published_at") or "", reverse=True
        )
    entries = entries[: limit or cfg.get("max_entries", 15)]
    result = []
    for entry in entries:
        if "body" in entry:
            text, published = entry["body"], entry.get("published_at")
        elif cfg.get("detail_selector"):
            text, published = article(entry, cfg, client, language)
        else:
            text, published = entry.get("feed_body", ""), entry.get("published_at")
        if len(text.strip()) < 40:
            raise ValueError("Official publication text is missing")
        identity = entry.get("id") or entry["url"]
        if len(identity) > 400:
            identity = hashlib.sha256(identity.encode()).hexdigest()
        result.append(
            item(
                slug,
                identity,
                entry["url"],
                entry["title"],
                text,
                published,
                scope=cfg.get("content_scope", "official_security_advisory"),
                extra={
                    "content_type": cfg.get("content_type", "security-advisory"),
                    "publisher": manifest["source"]["publisher"],
                    "detail_fetched": bool(cfg.get("detail_selector"))
                    or mode == "sections",
                    "date_unavailable": published is None,
                    **(
                        {"detail_unavailable_reason": cfg["detail_unavailable_reason"]}
                        if cfg.get("detail_unavailable_reason")
                        else {}
                    ),
                },
            )
        )
    return result


def honor_candidates(body, index, cfg):
    """HONOR publishes its catalog as literal objects in its Vue page script."""
    soup = BeautifulSoup(body, "html.parser")
    script = next(
        (s.get_text() for s in soup.select("script") if "allNewsData:" in s.get_text()),
        "",
    )
    script = re.sub(r"//[^\n\r]*", "", script)
    entries = []
    for block in re.findall(r"\{([^{}]*pageUrl\s*:[^{}]*)\}", script):
        fields = dict(re.findall(r"(\w+)\s*:\s*'([^']*)'", block))
        if not fields.get("title") or not fields.get("pageUrl"):
            continue
        url = urljoin(index, fields["pageUrl"].replace("/content/honor", "") + "/")
        validate_url(url, cfg["allowed_hosts"])
        entries.append(
            {
                "url": url,
                "title": fields["title"],
                "published_at": date_in(fields.get("time", "")),
            }
        )
    if not entries:
        raise ValueError("HONOR public advisory catalog missing")
    return entries


def api_candidates(body, cfg, mode):
    payload = json.loads(body)
    rows = payload.get("advisories") if mode == "netapp" else payload.get("items")
    if not isinstance(rows, list) or not rows:
        raise ValueError("Official advisory API returned no publications")
    if mode == "qnap" and payload.get("success") is not True:
        raise ValueError("QNAP advisory API reported a failure")
    result = []
    for row in rows:
        if mode == "qnap":
            url = urljoin("https://www.qnap.com/", row["summary_link"])
            record = {
                "id": row["bulletin_id"],
                "url": url,
                "title": row["title"],
                "body": clean(row["summary"]),
                "published_at": parsed_date(row["publication_date"]),
            }
        else:
            identifier = row["ntap_advisory_id"]
            sections = [
                row.get("kb_summary", ""),
                "Impact",
                row.get("kb_impact", ""),
                "Affected products",
                "\n".join(row.get("kb_affected_list", [])),
                "Fixes and workarounds",
                json.dumps(row.get("kb_fixes", []), ensure_ascii=False),
                "CVE",
                ", ".join(row.get("kb_cve", [])),
            ]
            record = {
                "id": identifier,
                "url": "https://security.netapp.com/advisory/" + identifier,
                "title": row["kb_title"],
                "body": clean("\n".join(sections)),
                "published_at": parsed_date(row.get("published_date")),
            }
        validate_url(record["url"], cfg["allowed_hosts"])
        result.append(record)
    return result


def tplink_candidates(body, cfg):
    soup = BeautifulSoup(body, "html.parser")
    script = next(
        (
            n.get_text()
            for n in soup.select("script")
            if "window.__SECURITY_ADVISORIES__" in n.get_text()
        ),
        "",
    )
    marker = script.find("=")
    if marker < 0:
        raise ValueError("TP-Link official advisory catalog missing")
    data, _ = json.JSONDecoder().raw_decode(script[marker + 1 :].lstrip())
    if not isinstance(data, dict) or not data:
        raise ValueError("TP-Link official advisory catalog empty")
    result = []
    for row in data.values():
        identifier = str(row["id"])
        if not identifier.isdigit():
            raise ValueError("TP-Link invalid advisory identifier")
        result.append(
            {
                "url": "https://www.tp-link.com/us/support/faq/" + identifier + "/",
                "id": row["faqId"],
                "title": row["question"],
                "published_at": None,
            }
        )
    return result


def dahua_candidates(body, cfg):
    """Keep the publisher's directory metadata while original article access is blocked."""
    payload = json.loads(body)
    if str(payload.get("code")) != "200":
        raise ValueError("Dahua public catalog API reported failure")
    data = payload.get("data", {})
    rows = data.get("list")
    if not isinstance(rows, list) or not rows:
        raise ValueError("Dahua public catalog API is empty")
    if data.get("total", 0) > len(rows):
        raise ValueError(
            "Dahua catalog exceeds configured bounded page; increase pagination before advancing"
        )
    result = []
    for row in rows:
        title = row["title"].strip()
        url = urljoin("https://www.dahuasecurity.com/", row["detail_url"])
        validate_url(url, cfg["allowed_hosts"])
        text = "\n".join(
            [title, clean(row.get("description", "")), row.get("post_date", ""), url]
        )
        result.append(
            {
                "id": str(row["id"]),
                "url": url,
                "title": title,
                "body": text,
                "published_at": parsed_date(row.get("post_date")),
            }
        )
    return result


def run(slug):
    logging.basicConfig(level=logging.INFO)
    records = collect(slug)
    state = load_state(slug)
    result = push_incremental(slug, records, state=state)
    save_state(slug, state)
    logger.info("%s: fetched=%d delivery=%s", slug, len(records), json.dumps(result))
