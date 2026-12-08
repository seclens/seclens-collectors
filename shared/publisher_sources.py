"""Public vendor catalogs, security release notes and selected reporting feeds."""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from shared.delivery import load_state
from shared.expansion_sources import validate_origin
from shared.feed_collector import build_item, parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import PublicClient, finish, item
from shared.time_helpers import parse_datetime

logger = logging.getLogger(__name__)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
SEVERITIES = {
    "critical": "critical",
    "high": "high",
    "important": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
}
NABLE_SECURITY = re.compile(
    r"\bsecurity (?:update|hotfix|vulnerabilit(?:y|ies))\b", re.IGNORECASE
)
VULNCHECK_OBSERVATION = re.compile(
    r"\bcanar(?:y|ies) (?:detections?|hits?|caught)\b|"
    r"\bobserved in (?:VulnCheck |our )?canar(?:y|ies)\b|\bin[- ]the[- ]wild\b|"
    r"\bexploitation (?:activity|targeting|attempts)\b|"
    r"\bobserv(?:e[ds]?|ing)\b[^.!?]{0,100}\bexploit",
    re.IGNORECASE,
)


def cves_in(text):
    return list(dict.fromkeys(CVE.findall(text.upper())))


def vates(body, homepage):
    for row in json.loads(body)["advisories"]:
        yield {
            "id": row["id"],
            "title": row["title"],
            "url": urljoin(homepage, row["path"]),
            "published": row["published"],
            "modified": row.get("updated"),
            "priority": row.get("severity"),
            "cvss": row.get("cvss"),
            "cves": row.get("cve") or [],
            "products": row.get("products") or [],
            "summary": row.get("summary"),
        }


def mitel(body, homepage):
    soup = BeautifulSoup(body, "html.parser")
    for table in soup.select("table"):
        headers = [h.get_text(" ", strip=True) for h in table.select("thead th")]
        if headers[1:5] != ["Advisory ID", "CVE#", "Severity", "Publish Date"]:
            continue
        for tr in table.select("tbody tr"):
            cells = tr.find_all("td", recursive=False)
            if len(cells) != 6 or not (anchor := cells[0].find("a", href=True)):
                raise ValueError("Mitel advisory row does not match the catalog")
            title, identifier, cves, priority, published, modified = (
                cell.get_text(" ", strip=True) for cell in cells
            )
            yield {
                "id": identifier,
                "title": title,
                "url": urljoin(homepage, anchor["href"]),
                "published": published,
                "modified": modified,
                "priority": priority,
                "cves": cves_in(cves),
            }


def acronis(body, homepage):
    for row in json.loads(body)["items"]:
        identifier = row["id"]
        if not re.fullmatch(r"SEC-\d+", identifier):
            raise ValueError("Acronis advisory identifier is invalid")
        severity = row.get("severity") or {}
        products = row.get("products") or []
        yield {
            "id": identifier,
            "title": row["summary"],
            "url": urljoin(homepage, "advisories/" + identifier),
            "published": row["published"],
            "modified": row.get("updated"),
            "priority": severity.get("name"),
            "cvss": severity.get("cvss"),
            "cves": cves_in(row.get("cve") or ""),
            "products": list(dict.fromkeys(p["name"] for p in products)),
            "fixed_versions": [
                {
                    "product": p["name"],
                    "version": p["patched"],
                    "platforms": p.get("platforms") or [],
                }
                for p in products
                if p.get("patched")
            ],
        }


def catalog_items(slug, rows, publisher, limit):
    results = {}
    for row in rows:
        identifier = row["id"]
        published = parse_datetime(row["published"])
        modified = parse_datetime(row.get("modified"))
        if not published or not identifier or not row["title"]:
            raise ValueError(
                f"{publisher} catalog row is missing identity, title or date"
            )
        cves = row.get("cves") or []
        products = row.get("products") or []
        fixes = row.get("fixed_versions") or []
        priority = row.get("priority") or ""
        body = [
            f"{publisher} security advisory {identifier}",
            row.get("summary") or row["title"],
        ]
        if cves:
            body.append("Assigned CVE: " + ", ".join(cves))
        if products:
            body.append("Affected products: " + "; ".join(products))
        body.extend(
            f"Fixed version for {fix['product']}: {fix['version']}" for fix in fixes
        )
        updated = max(published, modified or "")
        if identifier in results and results[identifier][0] >= updated:
            continue
        results[identifier] = (
            updated,
            item(
                slug,
                identifier,
                row["url"],
                row["title"],
                "\n".join(body),
                published,
                severity=SEVERITIES.get(priority.lower()),
                scope="official_bulletin_catalog_metadata",
                extra={
                    "publisher": publisher,
                    "primary_source": True,
                    "modified_at": modified,
                    "cves": cves,
                    "vendor_priority": priority or None,
                    "cvss": row.get("cvss"),
                    "affected_products": products,
                    "fixed_versions": fixes,
                },
            ),
        )
    if not results:
        raise ValueError(f"{publisher} catalog contains no advisories")
    return [
        entry
        for _, entry in sorted(results.values(), key=lambda row: row[0], reverse=True)[
            :limit
        ]
    ]


def selected_feed(entries, mode):
    for entry in entries:
        title, summary = entry["title"], entry["summary"]
        if mode == "nable":
            if title.lower().startswith("n-central ") and (
                CVE.search(title + " " + summary)
                or NABLE_SECURITY.search(title + " " + summary)
            ):
                yield entry
        elif mode == "securityweek":
            if {tag.lower() for tag in entry["categories"]} & {
                "data breaches",
                "ransomware",
            }:
                yield entry
        elif VULNCHECK_OBSERVATION.search(title + " " + summary):
            yield entry


def collect(slug, state, client=None):
    manifest, digest, version = load_manifest_for_slug(slug)
    source, settings = manifest["source"], manifest["collection"]
    homepage, index, mode = source["homepage"], source["index_url"], settings["adapter"]
    limit = settings["max_entries"]
    client = client or PublicClient(state)
    if mode in {"vates", "mitel", "acronis"}:
        parsers = {"vates": vates, "mitel": mitel, "acronis": acronis}
        body = client.get(index, params=settings.get("params"))
        records = catalog_items(
            slug, parsers[mode](body, homepage), source["publisher"], limit
        )
    else:
        entries = parse_feed(
            client.get(index, raw=True), index, include_categories=True
        )
        if not entries:
            raise ValueError(f"{source['publisher']} feed contains no entries")
        records = []
        seen = set()
        for entry in selected_feed(entries, mode):
            if entry["id"] in seen:
                continue
            seen.add(entry["id"])
            record = build_item(slug, entry, manifest, digest, version)
            summary = " ".join(entry["summary"].split()[:24])
            record["content"]["summary"] = summary
            cves = cves_in(entry["title"] + " " + entry["summary"])
            record["labels"] = [settings["label"], *("cve:" + cve for cve in cves)]
            record["extra"] = {
                "publisher": source["publisher"],
                "content_scope": settings["content_scope"],
                "primary_source": mode != "securityweek",
                "cves": cves,
            }
            records.append(record)
            if len(records) == limit:
                break
    for record in records:
        validate_origin(record["source"]["origin_url"], [urlsplit(homepage).hostname])
    return records


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    records = collect(slug, state)
    if records:
        finish(slug, records, state)
    else:
        logger.info("%s: valid publisher feed, no matching entries", slug)
