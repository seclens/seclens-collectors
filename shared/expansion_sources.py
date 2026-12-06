"""Bounded first-party feeds, product tables and public security publications.

Collection is separate from delivery so public-network smoke checks cannot write
production checkpoints. A failed/partial acknowledgement never saves state.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from urllib.parse import urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import PublicClient, finish, item, readable


def fetch(url, *, limit=10_000_000):
    with requests.get(
        url,
        stream=True,
        timeout=(10, 45),
        headers={"User-Agent": "SecLensCollector/2.5"},
    ) as response:
        response.raise_for_status()
        chunks, size = [], 0
        for chunk in response.iter_content(65536):
            size += len(chunk)
            if size > limit:
                raise ValueError("Publisher document exceeds configured size limit")
            chunks.append(chunk)
        return b"".join(chunks)


def validate_origin(url, allowed_hosts):
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or parts.hostname not in allowed_hosts
        or parts.username
        or parts.password
        or parts.port not in {None, 80, 443}
    ):
        raise ValueError("Record origin is outside the configured publisher")
    return url


def between(heading, stop):
    nodes = [str(heading)]
    for sibling in heading.next_siblings:
        if getattr(sibling, "name", None) in stop:
            break
        nodes.append(str(sibling))
    return readable(BeautifulSoup("".join(nodes), "html.parser"))


def table_rows(soup, cfg, index):
    result = []
    for row in soup.select(cfg["row_selector"]):
        cells = (
            row.find_all(attrs={"role": "cell"}, recursive=False)
            if cfg.get("aria_table")
            else row.find_all(["td", "th"], recursive=False)
        )
        if not cells or (not cfg.get("aria_table") and row.find("td") is None):
            continue
        text = row.get_text(" | ", strip=True)
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE)))
        if not cves:
            continue
        if cfg.get("title_cell") is not None:
            title = cells[cfg["title_cell"]].get_text(" ", strip=True)
        else:
            title = text
        for cve in cves:
            result.append(
                {
                    "id": cve,
                    "title": title,
                    "body": cfg.get("row_prefix", "") + text,
                    "url": index,
                    "published": None,
                }
            )
    return result


def sections(soup, cfg, index):
    result = []
    for heading in soup.select(cfg["heading_selector"]):
        title = heading.get_text(" ", strip=True)
        cves = re.findall(r"CVE-\d{4}-\d{4,}", title, re.IGNORECASE)
        if not cves:
            continue
        if cfg["adapter"] == "httpd":
            content = heading.parent.find_next_sibling("dd")
            if content is None:
                raise ValueError("HTTPD advisory description missing")
            body = title + "\n" + readable(content)
        else:
            body = between(heading, {heading.name})
        for cve in dict.fromkeys(cves):
            result.append(
                {
                    "id": cve,
                    "title": title,
                    "body": body,
                    "url": index + "#" + (heading.get("id") or cve),
                    "published": None,
                }
            )
    return result


def tomcat(soup, cfg, index):
    result = []
    for group in soup.select("div.text"):
        heading = group.find_previous(["h2", "h3"])
        release = heading.get_text(" ", strip=True) if heading else ""
        release = release if "Fixed in Apache Tomcat" in release else ""
        current, content = None, []

        def flush(title, paragraphs, fixed_release=release):
            if title:
                for cve in dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,}", title)):
                    result.append(
                        {
                            "id": cve,
                            "title": title,
                            "body": "\n".join(paragraphs)
                            + ("\nPublisher fixed release: " + fixed_release if fixed_release else ""),
                            "url": index,
                            "published": None,
                        }
                    )

        for node in group.children:
            if not getattr(node, "name", None):
                continue
            text = node.get_text(" ", strip=True)
            if (
                node.name == "p"
                and node.find("strong")
                and re.search(r"CVE-\d{4}-", text)
            ):
                flush(current, content)
                current, content = text, [text]
            elif current:
                content.append(text)
        flush(current, content)
    return result


def mongodb(soup, cfg, index):
    rows = []
    for card in soup.select('div[class*="__CardContainer-"]'):
        body = card.get_text("\n", strip=True)
        cves = re.findall(r"CVE-\d{4}-\d{4,}", body)
        if not cves:
            continue
        title = card.find(["h2", "h3", "h4"])
        title = title.get_text(" ", strip=True) if title else "MongoDB Security Alert"
        date = re.search(r"\b\d{2}/\d{2}/20\d{2}\b", body)
        published = (
            datetime.strptime(date.group(), "%m/%d/%Y").date().isoformat()
            if date
            else None
        )
        for cve in dict.fromkeys(cves):
            rows.append(
                {
                    "id": cve,
                    "title": cve + " — " + title,
                    "body": body,
                    "url": index,
                    "published": published,
                }
            )
    return rows


def collect(slug, state=None, client=None):
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    state = {} if state is None else state
    client = client or PublicClient(state)
    source = manifest["source"]
    index = source.get("index_url") or source.get("feed_url")
    mode = cfg["adapter"]
    rows = []
    if mode in {
        "h3c",
        "sangfor",
        "kylin",
        "aruba",
        "alma",
        "cve_program",
        "ruijie",
        "yonyou",
        "uniontech",
        "suse",
        "wordpress",
        "intel_csaf",
        "checkpoint",
        "opengauss",
        "ibm",
        "trendmicro",
        "qax",
        "qualcomm",
        "seeyon",
        "cac",
    }:
        from shared import expanded_catalogs as catalogs

        if mode in {
            "h3c",
            "sangfor",
            "kylin",
            "ruijie",
            "yonyou",
            "uniontech",
            "suse",
            "wordpress",
            "checkpoint",
            "opengauss",
            "ibm",
        }:
            rows = catalogs.public_api(manifest, client)
        elif mode == "trendmicro":
            rows = catalogs.trendmicro(manifest, client)
        elif mode == "aruba":
            rows = catalogs.aruba(manifest, client, fetch)
        elif mode == "alma":
            rows = catalogs.alma(manifest)
        elif mode == "intel_csaf":
            rows = catalogs.intel_csaf(manifest, client, fetch)
        elif mode in {"qax", "qualcomm", "seeyon", "cac"}:
            from shared import static_publications

            rows = getattr(static_publications, mode)(manifest, client)
        else:
            established = bool(state.get("release_tag"))
            rows = catalogs.cve_program(manifest, state, fetch)
            if rows is None:
                return []
            if established:
                cfg = {**cfg, "max_entries": 5000}
    elif mode == "feed":
        for entry in parse_feed(fetch(index), index):
            validate_origin(entry["url"], cfg["allowed_hosts"])
            if cfg.get("match_pattern") and not re.search(
                cfg["match_pattern"], entry["title"], re.IGNORECASE
            ):
                continue
            if cfg.get("exclude_pattern") and re.search(
                cfg["exclude_pattern"], entry["title"], re.IGNORECASE
            ):
                continue
            body = entry["feed_body"]
            if cfg.get("text_details"):
                body = fetch(entry["url"], limit=2_000_000).decode("utf-8-sig")
            rows.append({**entry, "body": body, "published": entry["published_at"]})
            if len(rows) >= cfg["max_entries"]:
                break
    elif mode == "jetbrains":
        data = json.loads(fetch(source["data_url"]))
        if not isinstance(data, list) or not data:
            raise ValueError("JetBrains issue dataset is unexpectedly empty")
        for entry in data:
            cve = re.search(r"CVE-\d{4}-\d{4,}", entry.get("cve") or "")
            ticket = re.search(r"\b[A-Z]{2,10}-\d+\b", entry["description"])
            if not (cve or ticket):
                continue
            identity = cve.group() if cve else entry["product"] + ":" + ticket.group()
            rows.append(
                {
                    "id": identity,
                    "title": entry["product"] + " — " + entry["description"],
                    "body": json.dumps(entry, ensure_ascii=False, indent=2),
                    "published": entry.get("publication_date"),
                    "url": index,
                }
            )
    elif mode == "json_feed":
        data = json.loads(fetch(index))
        if data.get("version", "").startswith("https://jsonfeed.org/") is False:
            raise ValueError("Unexpected JSON feed version")
        rows = [
            {
                "id": e["id"],
                "title": e.get("title") or e["summary"],
                "url": e["url"],
                "body": e.get("content_text")
                or readable(BeautifulSoup(e.get("content_html", ""), "html.parser")),
                "published": e.get("date_published"),
                "modified": e.get("date_modified"),
            }
            for e in data["items"]
        ]
    else:
        soup = BeautifulSoup(client.get(index), "html.parser")
        if mode in {"httpd", "sections"}:
            rows = sections(soup, cfg, index)
        elif mode == "tomcat":
            combined = {}
            urls = cfg.get("index_urls", [index])
            for page_url in urls:
                page = (
                    soup
                    if page_url == index
                    else BeautifulSoup(client.get(page_url), "html.parser")
                )
                for entry in tomcat(page, cfg, page_url)[: cfg["max_entries"]]:
                    entry["body"] = (
                        "Publisher branch page: " + page_url + "\n" + entry["body"]
                    )
                    if entry["id"] in combined:
                        combined[entry["id"]]["body"] += "\n\n" + entry["body"]
                    else:
                        combined[entry["id"]] = entry
            rows = list(combined.values())
            # max_entries is the window PER branch. Applying it a second time
            # drops vulnerabilities exclusive to older supported branches.
            cfg = {**cfg, "max_entries": max(len(rows), cfg["max_entries"])}
        elif mode == "table":
            rows = table_rows(soup, cfg, index)
        elif mode == "mongodb":
            rows = mongodb(soup, cfg, index)
        elif mode == "samsung":
            for card in soup.select(".wrap_acc"):
                heading = card.select_one(".acc_title")
                if heading is None or not re.fullmatch(
                    r"SMR-[A-Z]{3}-20\d{2}", heading.get_text(strip=True)
                ):
                    continue
                identifier = heading.get_text(strip=True)
                rows.append(
                    {
                        "id": identifier,
                        "title": "Samsung Mobile " + identifier,
                        "body": readable(card),
                        "url": index + "#" + heading.get("id", ""),
                        "published": None,
                    }
                )
        elif mode in {"index", "text_index"}:
            links = {}
            for a in soup.select(cfg["link_selector"]):
                label = a.get_text(" ", strip=True)
                if not label:
                    continue
                url = urljoin(index, a["href"])
                if urlsplit(url).hostname not in cfg["allowed_hosts"]:
                    raise ValueError("Advisory link leaves the configured publisher")
                if cfg.get("url_pattern") and not re.search(cfg["url_pattern"], url):
                    continue
                if cfg.get("match_pattern") and not re.search(
                    cfg["match_pattern"], a.get_text(" ", strip=True), re.IGNORECASE
                ):
                    continue
                links.setdefault(url, label)
            candidates = (
                sorted(links.items(), reverse=True)
                if cfg.get("sort_url_desc")
                else list(links.items())
            )
            if cfg.get("sort_advisory_number"):
                candidates.sort(
                    key=lambda pair: int(re.search(r"S2-(\d+)", pair[1]).group(1)),
                    reverse=True,
                )
            for url, title in candidates[: cfg["max_entries"]]:
                if mode == "text_index":
                    rows.append(
                        {
                            "id": url,
                            "url": url,
                            "title": title,
                            "body": fetch(url, limit=2_000_000).decode("utf-8-sig"),
                            "published": None,
                        }
                    )
                    continue
                detail = BeautifulSoup(client.get(url, cache_key=title), "html.parser")
                node = detail.select_one(cfg["detail_selector"])
                if node is None:
                    raise ValueError("Publisher article body selector missing")
                heading = detail.select_one(cfg.get("title_selector", "h1"))
                title = (heading.get_text(" ", strip=True) if heading else "") or title
                if cfg.get("title_strip_suffix"):
                    title = re.sub(cfg["title_strip_suffix"], "", title)
                date = detail.select_one(
                    'meta[property="article:published_time"],time[datetime]'
                )
                published = (
                    (date.get("content") or date.get("datetime")) if date else None
                )
                for child in node.select(cfg.get("strip_selectors", "header,footer")):
                    child.decompose()
                if cfg.get("metadata_only"):
                    body = json.dumps(
                        {
                            "title": title,
                            "publisher": source["publisher"],
                            "publication_url": url,
                            "published_at": published,
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                else:
                    body = readable(node)
                rows.append(
                    {
                        "id": url,
                        "url": url,
                        "title": title,
                        "body": body,
                        "published": published,
                    }
                )
        else:
            raise ValueError("Unknown expansion adapter")
    return normalize(slug, rows, manifest, cfg, index)


def normalize(slug, rows, manifest, cfg, index):
    if not rows:
        raise ValueError("Publisher returned no matching security records")
    records, seen = [], set()
    for row in rows:
        identifier = row["id"]
        if identifier in seen:
            continue
        seen.add(identifier)
        url = row.get("url") or index
        validate_origin(url, cfg["allowed_hosts"])
        record = item(
            slug,
            identifier,
            url,
            row["title"],
            row["body"],
            row.get("published"),
            scope=row.get("scope", cfg["content_scope"]),
            extra={
                "primary_source": True,
                "publisher": manifest["source"]["publisher"],
                "publication_url": url,
                "modified_at": row.get("modified"),
                "author": row.get("author"),
                "collection_window": cfg.get(
                    "window", "current public index; bounded bootstrap"
                ),
            },
        )
        record["labels"].append("primary-source")
        records.append(record)
        if len(records) >= cfg["max_entries"]:
            break
    return records


def run(slug):
    state = load_state(slug)
    records = collect(slug, state)
    if not records:
        # Only the validated unchanged CVE release path can return an empty list.
        return
    # Delivery persists confirmed fingerprints after each batch. Keep the release
    # high-water mark out of those intermediate saves until EVERY batch succeeds.
    pending_release = state.pop("_pending_release_tag", None)
    finish(slug, records, state)
    if pending_release is not None:
        state["release_tag"] = pending_release
        save_state(slug, state)
