"""Original disclosures, research, standards and first-party risk measurements."""

from __future__ import annotations

import json
import hashlib
import logging
import math
import re
import xml.etree.ElementTree as ET
from datetime import date, datetime
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import PublicClient, finish, item, readable


def checked_url(url, cfg):
    parts = urlsplit(url.strip())
    if (
        parts.scheme not in {"http", "https"}
        or parts.hostname not in cfg["allowed_hosts"]
        or parts.username
        or parts.password
        or parts.port not in {None, 80, 443}
        or not re.search(cfg["path_pattern"], parts.path)
    ):
        raise ValueError("Entry is outside the primary publisher's channel")
    return urlunsplit(("https", parts.hostname, parts.path, parts.query, ""))


def provenance(manifest, url, **evidence):
    return {
        "primary_source": True,
        "publisher": manifest["source"]["publisher"],
        "primary_basis": manifest["source"]["primary_basis"],
        "publication_url": url,
        **evidence,
    }


def declared_date(detail, cfg):
    """Use the visible publication date, ahead of a CMS metadata timestamp."""
    if cfg.get("date_selector"):
        node = detail.select_one(cfg["date_selector"])
        if node is None:
            raise ValueError("Publication date selector missing")
        value = node.get("datetime") or node.get_text(" ", strip=True)
    else:
        node = detail.find("meta", attrs={"name": cfg.get("date_meta", "")})
        value = node.get("content") if node else None
    if not value:
        raise ValueError("Publication date missing")
    if cfg.get("date_pattern"):
        match = re.search(cfg["date_pattern"], value)
        if not match:
            raise ValueError("Publication date pattern missing")
        value = match.group(1)
    if cfg.get("date_format"):
        value = datetime.strptime(value.strip(), cfg["date_format"]).date().isoformat()
    return value


def feed_records(body, feed_url, cfg):
    entries = parse_feed(body, feed_url)
    nodes = [
        n
        for n in ET.fromstring(body).iter()
        if n.tag.rsplit("}", 1)[-1] in {"entry", "item"}
    ]
    for entry, node in zip(entries, nodes, strict=True):
        authors = [
            " ".join(n.itertext()).strip()
            for n in node
            if n.tag.rsplit("}", 1)[-1] in {"author", "creator"}
        ]
        entry["authors"] = [a for a in authors if a]
        if (
            cfg.get("required_author")
            and cfg["required_author"] not in entry["authors"]
        ):
            raise ValueError("Entry author is not the expected primary publisher")
        entry["url"] = checked_url(entry["url"], cfg)
        if cfg.get("prefer_summary"):
            entry["feed_body"] = entry["summary"]
    if not entries:
        raise ValueError("Primary publisher feed is unexpectedly empty")
    return entries


def resolve_identities(entries, state):
    """Keep article identity stable even when a publisher reuses an Atom ID.

    Prefer the article whose canonical URL matches the original ID, retaining
    the identity already ingested by earlier versions. Other articles receive
    their own URL identity. Remember assignments if either leaves the feed.
    This registry is identity metadata, not a delivered-record checkpoint.
    """
    assignments = state.setdefault("identities", {})
    owners = {identifier: url for url, identifier in assignments.items()}
    if len(owners) != len(assignments):
        raise ValueError("Corrupt primary article identity registry")
    groups = {}
    urls = set()
    for entry in entries:
        if entry["url"] in urls:
            raise ValueError("Primary feed repeats an article URL")
        urls.add(entry["url"])
        groups.setdefault(entry["id"], []).append(entry)
    for original, group in groups.items():
        ordered = sorted(
            group, key=lambda e: (e["url"].removesuffix(".html") != original, e["url"])
        )
        for entry in ordered:
            url = entry["url"]
            assigned = assignments.get(url, original)
            if assigned in owners and owners[assigned] != url:
                assigned = (
                    url if len(url) <= 512 else hashlib.sha256(url.encode()).hexdigest()
                )
            if assigned in owners and owners[assigned] != url:
                raise ValueError("Primary article identity collision")
            assignments[url] = assigned
            owners[assigned] = url
            entry["id"] = assigned
    if len(assignments) > 10000:
        raise ValueError("Primary identity registry exceeds 10000 articles")
    return entries


def run_feed(slug):
    logging.basicConfig(level=logging.INFO)
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    feed_url = manifest["source"]["feed_url"]
    response = requests.get(
        feed_url, timeout=30, headers={"User-Agent": "SecLensCollector/2.4"}
    )
    response.raise_for_status()
    if len(response.content) > 10_000_000:
        raise ValueError("Primary feed exceeds size limit")
    entries = feed_records(response.content, feed_url, cfg)
    if cfg.get("match_pattern"):
        entries = [
            e for e in entries if re.search(cfg["match_pattern"], e["title"], re.I)
        ]
    if cfg.get("exclude_pattern"):
        entries = [
            e
            for e in entries
            if not re.search(cfg["exclude_pattern"], e["title"], re.I)
        ]
    state = load_state(slug)
    resolve_identities(entries, state)
    client = PublicClient(state)
    items = []
    for entry in entries[: cfg.get("max_candidates", cfg["max_entries"])]:
        body = entry["feed_body"]
        scope = cfg["content_scope"]
        evidence = {"feed_url": feed_url, "authors": entry["authors"]}
        if cfg.get("detail_selector"):
            soup = BeautifulSoup(
                client.get(
                    entry["url"], cache_key=entry["title"] + str(entry["published_at"])
                ),
                "html.parser",
            )
            if cfg.get("reject_selector") and soup.select_one(cfg["reject_selector"]):
                continue
            content = soup.select_one(cfg["detail_selector"])
            if content is None:
                raise ValueError("Primary article content selector missing")
            evidence["document_links"] = document_links(content, entry["url"])
            body = readable(content)
            if cfg.get("date_selector"):
                entry["published_at"] = declared_date(soup, cfg)
        record = item(
            slug,
            entry["id"],
            entry["url"],
            entry["title"],
            body,
            entry["published_at"],
            scope=scope,
            extra=provenance(manifest, entry["url"], **evidence),
        )
        record["labels"].append("primary-source")
        items.append(record)
        if len(items) >= cfg["max_entries"]:
            break
    finish(slug, items, state)


def document_links(content, base):
    return list(
        dict.fromkeys(
            urljoin(base, a["href"].strip())
            for a in content.select("a[href]")
            if re.search(r"\.(pdf|docx?|xlsx?)(?:[?#]|$)", a["href"], re.I)
            and urlsplit(urljoin(base, a["href"].strip())).scheme in {"http", "https"}
        )
    )[:30]


def run_publications(slug):
    """Publisher-only indexes; retain abstracts and attachment links honestly."""
    logging.basicConfig(level=logging.INFO)
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    index = manifest["source"]["index_url"]
    state = load_state(slug)
    client = PublicClient(state)
    soup = BeautifulSoup(client.get(index), "html.parser")
    rows = {}
    for a in soup.select(cfg["link_selector"]):
        url = checked_url(urljoin(index, a["href"].strip()), cfg)
        title = a.get_text(" ", strip=True)
        if not title or url in rows:
            continue
        if cfg.get("match_pattern") and not re.search(cfg["match_pattern"], title):
            continue
        rows[url] = title
        if len(rows) >= cfg["max_entries"]:
            break
    records = []
    for url, title in rows.items():
        detail = BeautifulSoup(client.get(url, cache_key=title), "html.parser")
        content = detail.select_one(cfg["detail_selector"])
        if content is None:
            raise ValueError("Primary publication content selector missing")
        if not cfg.get("use_index_title") and (
            heading := detail.select_one(cfg.get("title_selector", "h1"))
        ):
            title = heading.get_text(" ", strip=True)
        published = declared_date(detail, cfg)
        links = document_links(content, url)
        record = item(
            slug,
            url,
            url,
            title,
            readable(content),
            published,
            scope=cfg["content_scope"],
            extra=provenance(
                manifest, url, document_links=links, attachment_text_extracted=False
            ),
        )
        if not record["content"]["published_at"]:
            raise ValueError("Unrecognized publication date")
        record["labels"].append("primary-source")
        records.append(record)
    finish(slug, records, state)


def normalize_epss(payload):
    if payload.get("status") != "OK" or payload.get("status-code") != 200:
        raise ValueError("FIRST EPSS API error")
    rows = payload.get("data")
    if not isinstance(rows, list) or not rows or len(rows) > 100:
        raise ValueError("Unexpected EPSS snapshot size")
    records, ids, dates = [], set(), set()
    for row in rows:
        cve = row["cve"]
        score, percentile = float(row["epss"]), float(row["percentile"])
        as_of = date.fromisoformat(row["date"])
        if (
            not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve)
            or cve in ids
            or any(not math.isfinite(x) or not 0 <= x <= 1 for x in (score, percentile))
            or not 0 <= (date.today() - as_of).days <= 3
        ):
            raise ValueError("Invalid or stale EPSS risk measurement")
        ids.add(cve)
        dates.add(as_of)
        url = "https://api.first.org/data/v1/epss?cve=" + cve
        manifest, _, _ = load_manifest_for_slug("first_epss")
        record = item(
            "first_epss",
            cve,
            url,
            f"{cve}: EPSS {score:.2%} ({as_of})",
            f"FIRST EPSS risk measurement as of {as_of}.\nCVE: {cve}\n"
            f"Probability: {score}\nPercentile: {percentile}\n"
            "Model estimate of exploitation in the next 30 days; not confirmation of exploitation.\n"
            "Coverage: the current top 100 CVEs by EPSS, not the full EPSS dataset.",
            row["date"],
            scope="risk_model_measurement",
            extra=provenance(
                manifest, url, epss=score, percentile=percentile, as_of=row["date"]
            ),
        )
        record["labels"].append("primary-source")
        records.append(record)
    if len(dates) != 1:
        raise ValueError("Mixed EPSS snapshot dates")
    return records


def run_epss(slug):
    manifest, _, _ = load_manifest_for_slug(slug)
    state = load_state(slug)
    client = PublicClient(state)
    records = normalize_epss(json.loads(client.get(manifest["source"]["api_url"])))
    finish(slug, records, state)
