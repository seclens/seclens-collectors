"""Public guest catalogs, vendor databases and security-advisory sitemaps.

Discovery is read-only, bounded, publisher-scoped and independent of user login.
Only acknowledged items advance per-publication discovery checkpoints.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.expansion_batch_a import date_in
from shared.expansion_batch_b import (
    Client,
    article_date,
    article_text,
    pdf_text,
    publisher_url,
)
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item

logger = logging.getLogger(__name__)
UTC = timezone(timedelta(0))


def digest(row):
    return hashlib.sha256(
        json.dumps(row, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def get(client, url, cfg, **kwargs):
    body, final, _, _ = client.get(url, cfg["allowed_hosts"], **kwargs)
    publisher_url(final, cfg["allowed_hosts"])
    return body, final


def discover_nutanix(client, manifest):
    cfg = manifest["collection"]
    body, _ = get(client, manifest["source"]["index_url"], cfg)
    payload = json.loads(body)
    if payload.get("id") != "securityAdvisories":
        raise ValueError("Unexpected public guest catalog")
    rows = payload.get("content", {}).get("body")
    if not isinstance(rows, list) or not rows:
        raise ValueError("Nutanix guest advisory catalog is empty")
    return [
        {
            "id": r["advisoryNumber"],
            "url": publisher_url(r["href"], cfg["allowed_hosts"]),
            "title": r["title"],
            "published_at": date_in(r.get("date", "")),
            "revision": digest(r),
            "format": "pdf",
            "metadata": r,
        }
        for r in rows
    ]


def discover_manageengine(client, manifest):
    cfg = manifest["collection"]
    rows = []
    for page in range(cfg.get("max_catalog_pages", 12)):
        params = {
            "host": "me",
            "from": 1 + page * 100,
            "limit": 100,
            "sort": "true",
            "criteria": "(For_product_search==0)",
        }
        url = manifest["source"]["index_url"] + "?" + urlencode(params)
        body, _ = get(
            client,
            url,
            cfg,
            headers={
                "Origin": "https://www.manageengine.com",
                "Referer": manifest["source"]["homepage"],
            },
        )
        response = json.loads(body)
        if response.get("code") == 3100 and page > 0:
            break
        if response.get("code") != 3000 or not isinstance(response.get("data"), list):
            raise ValueError("ManageEngine public advisory API reported a failure")
        batch = response["data"]
        rows += batch
        if len(batch) < 100:
            break
    else:
        raise ValueError("ManageEngine catalog exceeds bounded pagination")
    if not rows:
        raise ValueError("ManageEngine public advisory catalog is empty")
    entries = []
    for r in rows:
        link = r.get("CVE_Details_Link", {}).get("url")
        try:
            link = (
                publisher_url(link, cfg["allowed_hosts"])
                if link
                else manifest["source"]["homepage"]
            )
        except ValueError:
            # External references (e.g. NVD) stay inside the original database
            # record; the authoritative origin remains the vendor's public API.
            link = (
                manifest["source"]["index_url"]
                + "?"
                + urlencode(
                    {
                        "host": "me",
                        "from": 1,
                        "limit": 1,
                        "sort": "true",
                        "criteria": "ID==" + str(r["ID"]),
                    }
                )
            )
        value = r.get("Added_Time", "")
        try:
            published = (
                datetime.strptime(value, "%d-%b-%Y %H:%M:%S")
                .replace(tzinfo=UTC)
                .isoformat()
            )
        except ValueError:
            published = None
        entries.append(
            {
                "id": r["ID"],
                "url": link,
                "title": r.get("CVE_ID", "")
                + ": "
                + r.get("ADVISORY", r.get("Summary", "")),
                "published_at": published,
                "revision": digest(r),
                "format": "database_record",
                "body": json.dumps(r, ensure_ascii=False, indent=2),
                "metadata": r,
            }
        )
    return entries


def discover_netskope(client, manifest):
    cfg = manifest["collection"]
    body, _ = get(client, manifest["source"]["index_url"], cfg)
    root = ET.fromstring(body)
    if root.tag.rsplit("}", 1)[-1] != "urlset":
        raise ValueError("Expected Netskope public resource sitemap")
    entries = []
    for node in root:
        fields = {n.tag.rsplit("}", 1)[-1]: n.text for n in node}
        url = fields.get("loc", "")
        if not re.search(cfg["link_pattern"], url, re.IGNORECASE):
            continue
        url = publisher_url(url, cfg["allowed_hosts"])
        # Sitemap lastmod is a discovery revision, not a publication timestamp.
        entries.append(
            {
                "id": url,
                "url": url,
                "title": url.rsplit("/", 1)[-1],
                "published_at": None,
                "revision": digest(fields),
                "format": "html",
            }
        )
    if not entries:
        raise ValueError("Netskope sitemap has no security advisories")
    entries.reverse()
    return entries


def discover_progress(client, manifest):
    cfg = manifest["collection"]
    body, _ = get(client, manifest["source"]["index_url"], cfg)
    root = ET.fromstring(body)
    maps = [
        n.text
        for n in root.iter()
        if n.tag.rsplit("}", 1)[-1] == "loc"
        and re.search(r"/sitemap-topicarticle-\d+\.xml$", n.text or "")
    ]
    if not maps or len(maps) > cfg.get("max_catalog_pages", 6):
        raise ValueError(
            "Progress public knowledge sitemap is missing or exceeds bounds"
        )
    entries = []
    for url in maps:
        body, _ = get(client, url, cfg)
        root = ET.fromstring(body)
        if root.tag.rsplit("}", 1)[-1] != "urlset":
            raise ValueError("Progress article sitemap is malformed")
        for node in root:
            fields = {n.tag.rsplit("}", 1)[-1]: n.text for n in node}
            url = fields.get("loc", "")
            if not re.search(cfg["link_pattern"], url, re.IGNORECASE):
                continue
            entries.append(
                {
                    "id": url,
                    "url": publisher_url(url, cfg["allowed_hosts"]),
                    "title": url.rsplit("/", 1)[-1].replace("-", " "),
                    "published_at": None,
                    "revision": digest(fields),
                    "last_modified": fields.get("lastmod") or "",
                    "format": "progress_browser",
                }
            )
    if not entries:
        raise ValueError("Progress public catalog has no product security bulletins")
    # Lastmod only orders discovery; the article's visible date supplies publication.
    entries.sort(key=lambda e: e["last_modified"], reverse=True)
    return entries


def discover_ubiquiti(client, manifest):
    cfg = manifest["collection"]
    rows, cursor = [], None
    for _ in range(cfg.get("max_catalog_pages", 5)):
        params = {
            "threadType": "RELEASE",
            "sort": "LATEST",
            "tags": "security",
            "limit": 30,
        }
        if cursor:
            params["cursor"] = cursor
        body, _ = get(
            client, manifest["source"]["index_url"] + "?" + urlencode(params), cfg
        )
        data = json.loads(body)
        if not isinstance(data.get("items"), list):
            raise TypeError("Ubiquiti public release feed is malformed")
        rows += data["items"]
        cursor = data.get("nextCursor")
        if not cursor:
            break
    else:
        raise ValueError("Ubiquiti security catalog exceeds bounded pagination")
    entries = []
    for row in rows:
        release = row.get("release", {})
        if (
            not release.get("isSecurity")
            or release.get("status") != "PUBLISHED"
            or row.get("betas")
            or row.get("alphas")
        ):
            continue
        url = "https://community.ui.com/releases/" + row["slug"] + "/" + row["id"]
        stable = {k: row.get(k) for k in ("id", "slug", "title", "release")}
        stable["lastActivityAt"] = row.get("stats", {}).get("lastActivityAt")
        entries.append(
            {
                "id": row["id"],
                "url": publisher_url(url, cfg["allowed_hosts"]),
                "title": row["title"] + " " + release.get("version", ""),
                "published_at": row.get("stats", {}).get("createdAt"),
                "revision": digest(stable),
                "format": "ui_graphql",
            }
        )
    if not entries:
        raise ValueError(
            "Ubiquiti public feed contains no published security advisories"
        )
    return entries


UI_QUERY = """query SecLensPublicRelease($id: ID!) { release(id:$id) {
 id slug title version status tags betas alphas createdAt updatedAt
 content { ...PublicText } importantNotes { ...PublicText }
 instructions { ...PublicText } newFeatures { ...PublicText }
 improvements { ...PublicText } bugfixes { ...PublicText }
 knownIssues { ...PublicText } rollingReleaseNotes { ...PublicText }
}} fragment PublicText on Content { type ... on TextContent { content } }"""


def ubiquiti_detail(client, entry, cfg):
    params = {
        "operationName": "SecLensPublicRelease",
        "query": UI_QUERY,
        "variables": json.dumps({"id": entry["id"]}),
    }
    body, _ = get(
        client,
        "https://community.svc.ui.com/?" + urlencode(params),
        cfg,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/graphql-response+json",
        },
    )
    payload = json.loads(body)
    if payload.get("errors"):
        raise ValueError("Ubiquiti public GraphQL reported errors")
    row = payload.get("data", {}).get("release")
    if (
        not row
        or row.get("id") != entry["id"]
        or row.get("status") != "PUBLISHED"
        or row.get("betas")
        or row.get("alphas")
    ):
        raise ValueError("Expected the requested published public security release")
    parts = []
    for key in (
        "content",
        "importantNotes",
        "instructions",
        "newFeatures",
        "improvements",
        "bugfixes",
        "knownIssues",
        "rollingReleaseNotes",
    ):
        values = row.get(key) or []
        if isinstance(values, dict):
            values = [values]
        for value in values:
            if value.get("type") == "TEXT" and isinstance(value.get("content"), str):
                parts.append(
                    BeautifulSoup(value["content"], "html.parser").get_text(
                        "\n", strip=True
                    )
                )
    text = "\n\n".join(parts)
    if len(text) < 100:
        raise ValueError("Ubiquiti public advisory content is missing")
    stamp = re.search(r"Published:\s*([A-Za-z]+\s+\d{1,2},\s+\d{4})", text)
    return text, date_in(stamp.group(1)) if stamp else row.get("createdAt")


DISCOVERY = {
    "nutanix_api": discover_nutanix,
    "manageengine_api": discover_manageengine,
    "netskope_sitemap": discover_netskope,
    "ubiquiti_api": discover_ubiquiti,
    "progress_sitemap": discover_progress,
}


def collect(slug, state=None, client=None, limit=None):
    state = state or {}
    client = client or Client()
    manifest, manifest_hash, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    entries = DISCOVERY[cfg["mode"]](client, manifest)
    if any(e.get("published_at") for e in entries):
        entries.sort(key=lambda e: e.get("published_at") or "", reverse=True)
    revisions = (
        state.get("discovery_entries", {})
        if state.get("manifest_hash") == manifest_hash
        else {}
    )
    pending = [e for e in entries if revisions.get(e["id"]) != e["revision"]]
    maximum = min(int(limit or cfg.get("max_entries", 5)), 25)
    selected = pending[:maximum]
    if not pending:
        selected = [
            e
            for e in entries
            if time.time() - state.get("checked_at", {}).get(e["id"], 0) >= 86400
        ][:maximum]
    records, staged = [], {}
    for e in selected:
        if e["format"] == "progress_browser":
            from shared.expansion_progress_browser import read_public_article

            rendered = read_public_article(e["url"], cfg["allowed_hosts"])
            published = date_in(rendered["summary"])
            e["title"] = rendered["title"].removesuffix(" - Progress Community")
            e["url"] = rendered["url"]
            text = rendered["content"]
            scope = "official_security_advisory"
        elif e["format"] == "ui_graphql":
            text, published = ubiquiti_detail(client, e, cfg)
            scope = "official_security_advisory"
        elif e["format"] == "database_record":
            text, published, scope = (
                e["body"],
                e["published_at"],
                "official_advisory_database_record",
            )
        else:
            body, final = get(client, e["url"], cfg)
            e["url"] = final
            if e["format"] == "pdf":
                text, published, scope = (
                    pdf_text(body),
                    e["published_at"],
                    "official_pdf_document",
                )
            else:
                soup = BeautifulSoup(body, "html.parser")
                published = article_date(soup)
                heading = soup.select_one("h1")
                if heading:
                    e["title"] = heading.get_text(" ", strip=True)
                text, scope = (
                    article_text(soup, cfg["detail_selectors"]),
                    "official_security_advisory",
                )
                if cfg["mode"] == "netskope_sitemap":
                    first = re.search(
                        r"First Published:\s*([A-Za-z]+\s+\d{1,2},\s+\d{4})", text
                    )
                    if first:
                        published = date_in(first.group(1))
        records.append(
            item(
                slug,
                e["id"],
                e["url"],
                e["title"],
                text,
                published,
                scope=scope,
                extra={
                    "publisher": manifest["source"]["publisher"],
                    "primary_source": True,
                    "content_type": "security-advisory",
                    "discovery_url": manifest["source"]["index_url"],
                },
            )
        )
        staged[e["id"]] = e["revision"]
    return {
        "items": records,
        "revisions": staged,
        "manifest_hash": manifest_hash,
        "eligible": len(entries),
        "backlog": len(pending) > len(selected),
    }


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    result = collect(slug, state=state)
    receipt = push_incremental(slug, result["items"], state=state)
    if state.get("manifest_hash") != result["manifest_hash"]:
        state["discovery_entries"] = {}
        state["checked_at"] = {}
    state.setdefault("discovery_entries", {}).update(result["revisions"])
    state.setdefault("checked_at", {}).update(
        {key: time.time() for key in result["revisions"]}
    )
    state["manifest_hash"] = result["manifest_hash"]
    state["backlog"] = result["backlog"]
    save_state(slug, state)
    logger.info(
        "%s: eligible=%s sent=%s backlog=%s result=%s",
        slug,
        result["eligible"],
        len(result["items"]),
        result["backlog"],
        receipt,
    )
    return receipt
