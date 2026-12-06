"""First-party CERT, software and AI advisories with acknowledged checkpoints.

``collect`` is read-only. Publisher revisions are staged separately from delivery
fingerprints and become durable only after a complete ingest acknowledgement.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from shared.advisory_collector import normalize_github
from shared.delivery import load_state, push_incremental, save_state
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date, readable
from shared.vendor_research import PublisherClient, validate_url

logger = logging.getLogger(__name__)


def digest(value):
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


def publication_date(value):
    if result := parsed_date(value):
        return result
    for fmt in ("%d.%m.%Y", "%d/%m/%Y", "%B %d, %Y", "%d %B %Y"):
        try:
            return (
                datetime.strptime(value.strip(), fmt)
                .replace(tzinfo=timezone.utc)  # noqa: UP017 - collector nodes use Python 3.10
                .isoformat()
            )
        except (AttributeError, ValueError):
            continue
    return None


def get(client, url, cfg, *, headers=None):
    body, final, response_headers, status = client.get(
        url, cfg["allowed_hosts"], headers=headers or {}
    )
    if status != 200:
        raise ValueError(f"Unexpected publisher status {status}")
    validate_url(final, cfg["allowed_hosts"])
    return body, final, response_headers


def source_record(slug, manifest, entry):
    if not entry.get("published_at") and not entry.get("date_unavailable"):
        raise ValueError("Publisher publication date missing: " + entry["url"])
    result = item(
        slug,
        entry.get("id") or entry["url"],
        entry["url"],
        entry["title"],
        entry["body"],
        entry.get("published_at"),
        scope=entry.get("scope", "official_publisher_article"),
        extra={
            "primary_source": True,
            "publisher": manifest["source"]["publisher"],
            "publication_url": entry["url"],
            "publisher_date_unavailable": entry.get("date_unavailable", False),
            **entry.get("extra", {}),
        },
    )
    return result


def feed_entries(body, final, cfg):
    entries = parse_feed(body, final)
    if not entries:
        raise ValueError("Official feed unexpectedly contains no publications")
    result = []
    for entry in entries:
        entry["url"] = validate_url(entry["url"], cfg["allowed_hosts"])
        if (pattern := cfg.get("title_pattern")) and not re.search(
            pattern, entry["title"] + " " + entry["feed_body"], re.IGNORECASE
        ):
            continue
        result.append(
            {
                **entry,
                "body": entry["feed_body"],
                "scope": "official_publisher_feed_content",
                "revision": digest(entry),
            }
        )
    if not result and not cfg.get("allow_no_matching_records"):
        raise ValueError("No security publications matched the official feed")
    return result


def php_entries(body, cfg):
    """PHP Atom uses enclosure-only links; announcement URL is entry/id."""
    root = ET.fromstring(body)
    if root.tag != "{http://www.w3.org/2005/Atom}feed":
        raise ValueError("Expected official PHP Atom feed")
    entries = []
    for node in root.findall("{http://www.w3.org/2005/Atom}entry"):
        values = {child.tag.rsplit("}", 1)[-1]: child.text or "" for child in node}
        if values.get("tag") != "security":
            continue
        url = validate_url(values["id"], cfg["allowed_hosts"])
        entries.append(
            {
                "id": url,
                "url": url,
                "title": values["title"],
                "published_at": publication_date(values.get("published")),
                "body": values.get("summary", ""),
                "revision": digest(values),
                "scope": "official_release_security_notes",
            }
        )
    if not entries:
        raise ValueError("Official PHP feed has no security releases")
    return entries


def article_date(soup, cfg, fallback=None):
    for selector in cfg.get("date_selectors", []):
        for node in soup.select(selector):
            value = (
                node.get("datetime")
                or node.get("content")
                or node.get_text(" ", strip=True)
            )
            if (match := re.search(cfg.get("date_pattern", r".+"), value)) and (
                result := publication_date(
                    match.group(1) if match.lastindex else match.group()
                )
            ):
                return result
    return fallback


def index_entries(body, final, cfg):
    soup = BeautifulSoup(body, "html.parser")
    entries = {}
    for anchor in soup.select(cfg["link_selector"]):
        if not anchor.get("href"):
            continue
        url = urljoin(final, anchor["href"])
        if not re.search(cfg["path_pattern"], urlsplit(url).path):
            continue
        url = validate_url(url, cfg["allowed_hosts"])
        title = anchor.get_text(" ", strip=True)
        if not title:
            continue
        if cfg.get("identity_query_keys"):
            parts = urlsplit(url)
            query = parse_qs(parts.query)
            query = {
                key: query[key][0]
                for key in cfg["identity_query_keys"]
                if query.get(key)
            }
            url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urlencode(query), "")
            )
        row = anchor.find_parent(cfg.get("row_tag", "article")) or anchor.parent
        date = article_date(row, cfg)
        entries[url] = {
            "id": url,
            "url": url,
            "title": title,
            "published_at": date,
            # Index links have no reliable article revision; details are re-read
            # each scheduled run to detect edits to the original disclosure.
            "revision": None,
        }
    if not entries:
        raise ValueError("Official index contains no matching publication links")
    return list(entries.values())


def detail(entry, client, cfg):
    body, final, _ = get(client, entry["url"], cfg)
    soup = BeautifulSoup(body, "html.parser")
    node = soup.select_one(cfg["detail_selector"])
    if node is None:
        raise ValueError("Official article selector missing: " + final)
    text = readable(node)
    if len(text) < 80:
        raise ValueError("Official article body unexpectedly short: " + final)
    heading = next(
        (
            node
            for node in soup.select(cfg.get("heading_selector", "h1"))
            if node.get_text(" ", strip=True)
        ),
        None,
    )
    return {
        **entry,
        "url": final,
        "body": text,
        "title": (heading.get_text(" ", strip=True) if heading else "")
        or entry["title"],
        "published_at": article_date(soup, cfg, entry.get("published_at")),
        "scope": "official_publisher_article",
        "revision": digest(text),
    }


def github_entries(body, cfg):
    rows = json.loads(body)
    if not isinstance(rows, list):
        raise TypeError("Unexpected public repository API response")
    if not rows:
        raise ValueError(
            "No published repository advisories; empty channel is unverified"
        )
    result = []
    for row in rows:
        if row.get("state") != "published":
            raise ValueError("Repository API returned an unpublished advisory")
        validate_url(row["html_url"], cfg["allowed_hosts"])
        result.append(
            {
                "id": row["ghsa_id"],
                "row": row,
                "published_at": row["published_at"],
                "revision": digest(row),
            }
        )
    return result


def release_entries(body, cfg):
    rows = json.loads(body)
    if not isinstance(rows, list) or not rows:
        raise ValueError("Official release API unexpectedly empty")
    result = []
    for row in rows:
        if row.get("draft") or row.get("prerelease"):
            continue
        text = row.get("body") or ""
        if not re.search(cfg["security_pattern"], text, re.IGNORECASE):
            continue
        result.append(
            {
                "id": str(row["id"]),
                "url": validate_url(row["html_url"], cfg["allowed_hosts"]),
                "title": row.get("name") or row["tag_name"],
                "body": text,
                "published_at": row["published_at"],
                "revision": digest(row),
                "scope": "official_release_security_notes",
                "extra": {
                    "tag_name": row["tag_name"],
                    "coverage_overlap": "github_advisory/osv",
                },
            }
        )
    if not result:
        raise ValueError(
            "No security-related official release notes in the current window"
        )
    return result


def bounded_li(node):
    # OpenBSD's intentionally short HTML omits </li>; html.parser nests later
    # advisories. Remove those descendants without removing this entry's text.
    node = copy.copy(node)
    for child in node.find_all("li"):
        child.decompose()
    return node


def openssh_entries(body, final, cfg):
    soup = BeautifulSoup(body, "html.parser")
    result = []
    for node in soup.select("li"):
        node = bounded_li(node)
        date_node = node.select_one("b")
        date = (
            publication_date(date_node.get_text(" ", strip=True)) if date_node else None
        )
        if not date:
            continue
        text = readable(node)
        # Stable identity uses the issue description, not the mutable body or
        # position in the historical list (several disclosures share a date).
        lines = [line for line in text.splitlines() if line.strip()]
        title = " ".join(lines[1:3])
        identity = digest([date, title])[:20]
        result.append(
            {
                "id": identity,
                "url": final,
                "title": title,
                "published_at": date,
                "body": text,
                "revision": digest(text),
                "scope": "official_security_disclosure",
            }
        )
    if not result:
        raise ValueError("OpenSSH security disclosures missing")
    return result


def openbsd_entries(body, final, cfg):
    soup = BeautifulSoup(body, "html.parser")
    result = []
    for node in soup.select('li[id^="p"]'):
        identity = node["id"]
        node = bounded_li(node)
        heading = node.select_one("strong")
        title = heading.get_text(" ", strip=True) if heading else ""
        if "SECURITY FIX:" not in title:
            continue
        date = publication_date(title.split("SECURITY FIX:", 1)[1])
        if not date:
            raise ValueError("OpenBSD erratum publication date missing")
        text = readable(node)
        result.append(
            {
                "id": final + "#" + identity,
                "url": final + "#" + identity,
                "title": title,
                "published_at": date,
                "body": text,
                "revision": digest(text),
                "scope": "official_security_erratum",
            }
        )
    return result


def swiss_entries(body, final, cfg):
    """Read published news teasers from the new BACS site's public SSR data.

    Its server-rendered HTML intentionally has very little visible markup; the
    same response contains a Nuxt/devalue table with publisher dates and URLs.
    Only known teaser objects are read, rather than evaluating any JavaScript.
    """
    soup = BeautifulSoup(body, "html.parser")
    node = soup.select_one('script#__NUXT_DATA__[type="application/json"]')
    if node is None:
        raise ValueError("BACS public server-rendered news data missing")
    table = json.loads(node.get_text())
    if not isinstance(table, list) or len(table) > 100000:
        raise ValueError("Unexpected BACS SSR reference table")

    def value(ref):
        if (
            not isinstance(ref, int)
            or isinstance(ref, bool)
            or ref < 0
            or ref >= len(table)
        ):
            raise ValueError("Invalid BACS SSR reference")
        return table[ref]

    entries = {}
    for row in table:
        if not isinstance(row, dict) or not all(
            k in row for k in ("title", "slug", "description", "metaInfo")
        ):
            continue
        path = value(row["slug"])
        if not isinstance(path, str) or not re.search(cfg["path_pattern"], path):
            continue
        meta = value(row["metaInfo"])
        if not isinstance(meta, dict) or "date" not in meta:
            continue
        published = publication_date(value(meta["date"]))
        description = value(row["description"])
        if (
            not published
            or not isinstance(description, str)
            or len(description.strip()) < 40
        ):
            continue
        url = validate_url(urljoin(final, path), cfg["allowed_hosts"])
        entry = {
            "id": url,
            "url": url,
            "title": value(row["title"]),
            "body": BeautifulSoup(description, "html.parser").get_text(
                "\n", strip=True
            ),
            "published_at": published,
            "scope": "official_publisher_news_teaser",
        }
        entry["revision"] = digest(entry)
        entries[url] = entry
    if not entries:
        raise ValueError("BACS SSR data contains no dated news publications")
    return list(entries.values())


def certbr_entries(body, final, cfg):
    """Monthly first-party exposure measurements, not new CVE advisories.

    The old statistics RSS stopped in 2023. Current charts fetch this public
    pipe-separated dataset. A reporting month does not reveal its publication
    date, so records retain a null publisher date and explicit period metadata.
    """
    reader = csv.DictReader(io.StringIO(body.decode("utf-8-sig")), delimiter="|")
    fields = reader.fieldnames
    if (
        not fields
        or fields[0] != "month"
        or len(fields) < 3
        or len(set(fields)) != len(fields)
    ):
        raise ValueError("Unexpected CERT.br measurement header")
    entries = []
    for row in reader:
        month = row.get("month") or ""
        if not re.fullmatch(r"\d{4}-(?:0[1-9]|1[0-2])", month) or None in row:
            raise ValueError("Malformed CERT.br measurement row")
        measurements = {}
        for key in fields[1:]:
            text = row.get(key)
            if text is None or not text.isdigit():
                raise ValueError("Invalid CERT.br measurement count")
            measurements[key] = int(text)
        entry = {
            "id": "vulns:" + month,
            "url": "https://stats.cert.br/vulns/",
            "title": "CERT.br — Serviços Vulneráveis — " + month,
            "body": "Reporting month: "
            + month
            + "\nFirst-party counts of notified exposed hosts and autonomous systems by vulnerable service."
            + "\nThese are exposure measurements, not counts of unique vulnerabilities or confirmed breaches.\n"
            + json.dumps(measurements, ensure_ascii=False, indent=2),
            "published_at": None,
            "date_unavailable": True,
            "reporting_period": month,
            "scope": "official_monthly_exposure_measurement",
            "extra": {
                "reporting_period": month,
                "measurement_data_url": final,
                "measurements": measurements,
                "measurement_type": "notified_exposed_hosts_and_asns",
            },
        }
        entry["revision"] = digest(entry)
        entries.append(entry)
    if not entries:
        raise ValueError("CERT.br measurement data unexpectedly empty")
    return entries


def collect(slug, state=None, client=None, *, limit=None):
    """Return staged records and revisions without ingesting or saving state."""
    state = {} if state is None else state
    manifest, manifest_hash, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    client = client or PublisherClient()
    url = manifest["source"]["data_url"]
    body, final, _ = get(client, url, cfg)
    adapter = cfg["adapter"]
    previous = (
        state.get("entries", {}) if state.get("manifest_hash") == manifest_hash else {}
    )
    if adapter == "feed":
        entries = feed_entries(body, final, cfg)
    elif adapter == "php":
        entries = php_entries(body, cfg)
    elif adapter == "github":
        entries = github_entries(body, cfg)
    elif adapter == "releases":
        entries = release_entries(body, cfg)
    elif adapter == "index":
        entries = index_entries(body, final, cfg)
    elif adapter == "openssh":
        entries = openssh_entries(body, final, cfg)
    elif adapter == "openbsd":
        security = BeautifulSoup(body, "html.parser")
        urls = sorted(
            {
                urljoin(final, a["href"])
                for a in security.select("a[href]")
                if re.search(r"/errata\d+\.html$", urljoin(final, a["href"]))
            },
            key=lambda u: int(re.search(r"errata(\d+)", u).group(1)),
            reverse=True,
        )[:2]
        if not urls:
            raise ValueError("OpenBSD supported errata links missing")
        entries = []
        for url in urls:
            data, actual, _ = get(client, url, cfg)
            entries.extend(openbsd_entries(data, actual, cfg))
    elif adapter == "swiss":
        entries = swiss_entries(body, final, cfg)
    elif adapter == "certbr":
        entries = certbr_entries(body, final, cfg)
    elif adapter == "go":
        rows = json.loads(body)
        if not isinstance(rows, list) or not rows:
            raise ValueError("Go vulnerability index empty")
        entries = [
            {"id": row["id"], "published_at": row["modified"], "revision": digest(row)}
            for row in rows
        ]
    else:
        raise ValueError("Unknown first-party adapter: " + adapter)
    entries.sort(
        key=lambda e: (
            e.get("reporting_period") or e.get("published_at") or "",
            e["id"],
        ),
        reverse=True,
    )
    pending = [
        e
        for e in entries
        if not e["revision"] or previous.get(e["id"]) != e["revision"]
    ]
    if adapter == "index":
        pending.sort(key=lambda e: e["id"] in previous)
    selected = pending[: limit or cfg.get("max_entries", 20)]
    records, staged = [], {}
    for entry in selected:
        if adapter == "github":
            record = normalize_github(slug, entry["row"])
            record["extra"].update(
                {
                    "content_scope": "maintainer_published_repository_advisory",
                    "primary_source": True,
                    "coverage_overlap": "github_advisory/osv",
                }
            )
        elif adapter == "go":
            data_url = "https://vuln.go.dev/ID/" + entry["id"] + ".json"
            data, _, _ = get(client, data_url, cfg)
            row = json.loads(data)
            record = source_record(
                slug,
                manifest,
                {
                    "id": row["id"],
                    "url": "https://pkg.go.dev/vuln/" + row["id"],
                    "title": row.get("summary") or row["id"],
                    "body": (row.get("details") or row.get("summary") or row["id"])
                    + "\n\nAffected packages and fixes:\n"
                    + json.dumps(row.get("affected", []), ensure_ascii=False),
                    "published_at": row["published"],
                    "scope": "maintainer_osv_advisory",
                    "extra": {
                        "modified": row["modified"],
                        "aliases": row.get("aliases", []),
                        "coverage_overlap": "osv_vulnerabilities",
                    },
                },
            )
        else:
            if cfg.get("detail_selector"):
                entry = detail(entry, client, cfg)
            if previous.get(entry["id"]) == entry["revision"]:
                continue
            record = source_record(slug, manifest, entry)
        records.append(record)
        staged[entry["id"]] = entry["revision"]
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
    result = collect(slug, state)
    delivery = push_incremental(slug, result["items"], state=state)
    if state.get("manifest_hash") != result["manifest_hash"]:
        state["entries"] = {}
    state.setdefault("entries", {}).update(result["revisions"])
    state["manifest_hash"] = result["manifest_hash"]
    state["backlog"] = result["backlog"]
    save_state(slug, state)
    logger.info(
        "%s: records=%s backlog=%s result=%s",
        slug,
        len(result["items"]),
        result["backlog"],
        delivery,
    )
    return delivery
