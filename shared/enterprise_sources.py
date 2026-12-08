"""First-party enterprise advisories, public APIs and security release notes.

Collection has no delivery side effects. Publication and modification dates stay
separate; private/unpublished portal content is never ingested.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from shared.delivery import load_state
from shared.expansion_sources import between, validate_origin
from shared.feed_collector import parse_feed
from shared.manifest import load_manifest_for_slug
from shared.official_pages import PublicClient, finish, item, readable
from shared.time_helpers import parse_datetime

SECURITY = re.compile(
    r"CVE-\d{4}-\d{4,}|\bsecur(?:ity|e)\b|vulnerabilit|安全", re.IGNORECASE
)
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
TEAMVIEWER_COLUMNS = {
    "Bulletin ID",
    "Date Published",
    "Assigned CVE",
    "Title",
    "CVSS",
    "Priority",
    "Affected Products",
    "Last Update",
}
TEAMVIEWER_PRIORITY = {
    "critical": "critical",
    "important": "high",
    "moderate": "medium",
    "low": "low",
}


def plain(value):
    return readable(BeautifulSoup(value or "", "html.parser"))


def us_date(value):
    return (
        datetime.strptime(value.strip(), "%m/%d/%Y")
        .replace(tzinfo=timezone.utc)  # noqa: UP017 -- production supports Python 3.10
        .isoformat()
    )


def apache(soup, index):
    rows = []
    for heading in soup.select("#project h2[id]"):
        identifier = heading["id"]
        if not CVE.fullmatch(identifier):
            continue
        body = between(heading, {"h1", "h2"})
        modified = re.search(r"Last updated:\s*(\S+)", body)
        rows.append(
            {
                "id": identifier,
                "title": identifier + " — " + heading.get_text(" ", strip=True),
                "body": body,
                "url": index + "#" + identifier,
                "modified": modified.group(1) if modified else None,
                "extra": {"experimental_catalog": True, "catalog_history_starts": 2023},
            }
        )
    return sorted(rows, key=lambda r: r.get("modified") or "", reverse=True)


def salesforce(data):
    if not isinstance(data, list):
        raise TypeError("Salesforce public messages must be a list")
    rows = []
    for record in data:
        if record.get("publicView") is not True or record.get("isVisible") is not True:
            continue
        title, body = record.get("subject", ""), plain(record.get("body"))
        if not SECURITY.search(title + "\n" + body):
            continue
        rows.append(
            {
                "id": str(record["id"]),
                "title": title,
                "body": body,
                "url": "https://status.salesforce.com/generalmessages/"
                + str(record["id"]),
                "published": record.get("createdAt"),
                "modified": record.get("updatedAt"),
                "scope": "official_public_security_message",
            }
        )
    return sorted(
        rows, key=lambda r: r.get("modified") or r.get("published") or "", reverse=True
    )


def salesforce_archive(body):
    """Public archive summaries only; linked customer KB articles may be gated."""
    soup = BeautifulSoup(body, "html.parser")
    rows = []
    for article in soup.select("article.sfs-security-advisories-section__item"):
        anchor = article.select_one("[class$='--subject'] a[href]")
        date = article.select_one("[class$='--date']")
        if not anchor:
            continue
        url = anchor["href"]
        validate_origin(
            url,
            {
                "status.salesforce.com",
                "help.salesforce.com",
                "kb.tableau.com",
                "security.salesforce.com",
                "www.salesforce.com",
            },
        )
        identifier = (
            url.rsplit("/", 1)[-1]
            if re.fullmatch(r"https://status\.salesforce\.com/generalmessages/\d+", url)
            else "archive:" + hashlib.sha256(url.encode()).hexdigest()
        )
        rows.append(
            {
                "id": identifier,
                "title": anchor.get_text(" ", strip=True),
                "body": article.get_text("\n", strip=True),
                "url": url,
                "published": date.get_text(strip=True) if date else None,
                "scope": "official_archive_catalog_metadata",
            }
        )
    if not rows:
        raise ValueError("Salesforce archive catalog changed or returned no records")
    return rows


def security_feed(body, index, cfg):
    pattern = re.compile(cfg.get("match_pattern") or SECURITY.pattern, re.IGNORECASE)
    rows = []
    for entry in parse_feed(body.encode("utf-8"), index):
        content = entry.get("feed_body") or ""
        if not pattern.search(entry["title"] + "\n" + content):
            continue
        rows.append(
            {
                "id": entry["id"],
                "title": entry["title"],
                "body": plain(content),
                "url": entry["url"],
                "published": entry.get("published_at"),
                "scope": "official_security_release_note",
            }
        )
    return rows


def opencloudos(client, index, limit):
    data = json.loads(client.get(index, params={"page": 1, "page_size": 50}))
    if data.get("code") != 0 or not isinstance(data.get("data"), list):
        raise ValueError("OpenCloudOS API rejected the advisory request")
    rows = []
    for entry in data["data"][:limit]:
        identifier = entry["sa_id"]
        detail_url = (
            "https://security.opencloudos.tech/api/v1/vms/public-info/csaf/"
            + identifier
        )
        detail = json.loads(client.get(detail_url, cache_key=entry.get("update_date")))
        if detail.get("document", {}).get("category") not in {
            "csaf_security_advisory",
            "csaf_vex",
        }:
            raise ValueError("OpenCloudOS returned a non-CSAF document")
        doc = detail["document"]
        # Retain CSAF products, fixed packages, references and remediation text.
        body = "\n".join(n.get("text", "") for n in doc.get("notes", []))
        body += "\n\n" + json.dumps(detail, ensure_ascii=False, indent=2)
        rows.append(
            {
                "id": identifier,
                "title": identifier + " " + entry["synopsis"],
                "body": body,
                "url": detail_url,
                "published": entry.get("publish_date"),
                "modified": entry.get("update_date"),
                "severity": entry.get("severity"),
                "scope": "official_csaf_advisory",
                "extra": {"advisory_data": {"format": "csaf", "data": detail}},
            }
        )
    return rows


def anolis(data):
    if data.get("status", {}).get("code") != 200:
        raise ValueError("Anolis public advisory API failed")
    entries = data["data"]["data"]
    rows = []
    for entry in entries:
        identifier = entry.get("advisory_id", "")
        if entry.get("is_publish") is not True or not identifier.startswith("ANSA-"):
            continue
        # Do not include update-user/staff or internal workflow fields.
        details = {
            k: entry.get(k)
            for k in [
                "advisory_id",
                "synpopsis",
                "description",
                "solution",
                "product",
                "affected_packages",
                "cve",
                "severity",
                "restart_tips",
            ]
        }
        rows.append(
            {
                "id": identifier,
                "title": identifier + " " + entry.get("synpopsis", ""),
                "body": json.dumps(details, ensure_ascii=False, indent=2),
                "url": "https://anas.openanolis.cn/errata/detail/" + str(entry["id"]),
                "published": entry.get("publish_date"),
                "modified": entry.get("gmt_modified"),
                "severity": entry.get("severity"),
                "scope": "official_security_erratum",
                "extra": {"advisory_data": {"format": "anolis", "data": details}},
            }
        )
    return rows


def public_portal(client, index):
    """Use the portal's anonymous SDK bootstrap, never a customer login.

    Public bootstrap material is discovered anew from the official frontend;
    neither the anonymous access token nor bootstrap material is persisted.
    API data must belong to ServiceNow and pass ALL public display predicates.
    """
    soup = BeautifulSoup(client.get(index), "html.parser")
    script = next(
        (
            s["src"]
            for s in soup.select("script[src]")
            if s["src"].startswith("/static/index-")
        ),
        None,
    )
    if not script:
        raise ValueError("Public portal SDK entry not found")
    text = client.get(urljoin(index, script))
    basic = re.search(r"Basic \$\{btoa\(`\$\{(\w+)\}:\$\{(\w+)\}`\)\}", text)
    if not basic:
        raise ValueError("Public portal SDK bootstrap changed")
    values = []
    for name in basic.groups():
        literal = re.search(r"\b" + re.escape(name) + r'=("(?:[^"\\]|\\.)*")', text)
        encoded = re.search(
            r"\b" + re.escape(name) + r'=atob\(("(?:[^"\\]|\\.)*")\)', text
        )
        if literal:
            values.append(json.loads(literal.group(1)))
        elif encoded:
            values.append(base64.b64decode(json.loads(encoded.group(1))).decode())
        else:
            raise ValueError("Public portal bootstrap format changed")
    backend = "https://backend.trustcloud.ai"
    auth = json.loads(
        client.get(
            backend + "/auth/public/login",
            method="POST",
            data={},
            headers={
                "Origin": "https://trust.servicenow.com",
                "X-Kintent-Auth": "Basic "
                + base64.b64encode(":".join(values).encode()).decode(),
            },
        )
    )
    if auth.get("teamId") != "a5e8e29f-fca6-4cb2-8b9d-3bcc29ac17ed":
        raise ValueError("Anonymous portal tenant does not match ServiceNow")
    entries = json.loads(
        client.get(
            backend + "/trustshare/notifications",
            headers={
                "X-Kintent-Auth": "Bearer " + auth["token"],
                "Origin": "https://trust.servicenow.com",
            },
        )
    )
    rows = []
    for entry in entries:
        if entry.get("teamId") != auth["teamId"]:
            raise ValueError("Cross-tenant portal record rejected")
        if (
            entry.get("published") is not True
            or entry.get("accessLevel") != "public"
            or entry.get("shouldDisplay") is not True
        ):
            continue
        if entry.get("type") not in {"security_advisory", "cve_publication"}:
            continue
        rows.append(
            {
                "id": entry["id"],
                "title": entry["title"].strip(),
                "body": plain(entry["description"]),
                "url": index + "/" + entry["id"],
                "published": entry.get("publishedDate"),
                "modified": entry.get("_metadata", {}).get("lastModifiedDate"),
                "scope": "official_public_customer_advisory",
            }
        )
    return sorted(rows, key=lambda r: r.get("published") or "", reverse=True)


def teamviewer(soup, index):
    rows = []
    bulletin_path = urlsplit(index).path.rstrip("/") + "/"
    for table in soup.select("table"):
        headers = [
            header.get_text(" ", strip=True) for header in table.select("thead th")
        ]
        if not TEAMVIEWER_COLUMNS.issubset(headers):
            continue
        for tr in table.select("tbody tr"):
            cells = tr.find_all("td", recursive=False)
            if len(cells) != len(headers):
                raise ValueError("TeamViewer bulletin row does not match its columns")
            columns = dict(zip(headers, cells))
            anchor = columns["Bulletin ID"].find("a", href=True)
            if not anchor:
                raise ValueError("TeamViewer bulletin permalink missing")
            url = urljoin(index, anchor["href"])
            path = urlsplit(url).path.rstrip("/")
            identifier = path.removeprefix(bulletin_path).upper()
            if not re.fullmatch(r"(?:TV|1E)-\d{4}-\d+", identifier):
                raise ValueError("Unexpected TeamViewer bulletin permalink")

            values = {
                name: cell.get_text(" ", strip=True) for name, cell in columns.items()
            }
            title = values["Title"]
            if not title:
                raise ValueError("TeamViewer bulletin title missing")
            published = parse_datetime(
                datetime.strptime(values["Date Published"], "%b %d, %Y")
            )
            modified = None
            if values["Last Update"]:
                modified = parse_datetime(
                    datetime.strptime(values["Last Update"], "%b %d, %Y")
                )
            cves = list(dict.fromkeys(CVE.findall(values["Assigned CVE"].upper())))
            products = [
                li.get_text(" ", strip=True)
                for li in columns["Affected Products"].select("li")
                if li.get_text(strip=True)
            ]
            if not products and values["Affected Products"]:
                products = [values["Affected Products"]]
            cvss, priority = values["CVSS"], values["Priority"]
            rating = re.search(r"\((critical|high|medium|low)\)", cvss, re.IGNORECASE)
            body_lines = [f"TeamViewer security bulletin {identifier}", title]
            if cves:
                body_lines.append("Assigned CVE: " + ", ".join(cves))
            body_lines.extend(
                f"{name}: {values[name]}"
                for name in ("CVSS", "Priority")
                if values[name]
            )
            if products:
                body_lines.append("Affected products: " + "; ".join(products))
            rows.append(
                {
                    "id": identifier,
                    "title": title,
                    "body": "\n".join(body_lines),
                    "url": url,
                    "published": published,
                    "modified": modified,
                    "severity": rating.group(1).lower()
                    if rating
                    else TEAMVIEWER_PRIORITY.get(priority.lower()),
                    "scope": "official_bulletin_catalog_metadata",
                    "extra": {
                        "cves": cves,
                        "cvss": cvss or None,
                        "vendor_priority": priority or None,
                        "affected_products": products,
                    },
                }
            )
    return sorted(
        rows,
        key=lambda row: max(row["published"], row["modified"] or ""),
        reverse=True,
    )


def html_rows(mode, client, index, limit):
    soup = BeautifulSoup(client.get(index), "html.parser")
    if mode == "apache":
        return apache(soup, index)
    if mode == "teamviewer":
        return teamviewer(soup, index)
    rows = []
    if mode == "clickhouse":
        for heading in soup.select("h2"):
            title = heading.get_text(" ", strip=True)
            if not title.startswith("Fixed in ClickHouse"):
                continue
            body = between(heading, {"h2"})
            date = re.search(r"\b\d{4}-\d{2}-\d{2}\b", title)
            for cve in dict.fromkeys(CVE.findall(body)):
                rows.append(
                    {
                        "id": cve,
                        "title": cve + " " + title,
                        "body": body,
                        "url": index + "#" + heading["id"],
                        "published": date.group() if date else None,
                    }
                )
    elif mode == "pingcap":
        for tr in soup.select("table tr"):
            cells = tr.find_all("td", recursive=False)
            if len(cells) < 8:
                continue
            cves = CVE.findall(cells[3].get_text())
            for cve in dict.fromkeys(cves):
                body = "\n".join(
                    label + ": " + cell.get_text(" ", strip=True)
                    for label, cell in zip(
                        [
                            "Vulnerability",
                            "Component",
                            "Published as displayed",
                            "CVE",
                            "CVSS",
                            "Affected versions",
                            "Fixed versions",
                            "Description",
                        ],
                        cells,
                    )
                )
                rows.append(
                    {
                        "id": cve,
                        "title": cve + " " + cells[0].get_text(" ", strip=True),
                        "body": body,
                        "url": index,
                        "scope": "official_vulnerability_table",
                    }
                )
    elif mode == "zoom":
        for tr in soup.select("tbody tr")[:limit]:
            cells = tr.find_all("td", recursive=False)
            if len(cells) != 6:
                continue
            anchor = cells[0].find("a", href=True)
            if not anchor or not re.fullmatch(r"ZSB-\d+", anchor.get_text(strip=True)):
                continue
            url = urljoin(index, anchor["href"])
            validate_origin(url, ["www.zoom.com"])
            modified = us_date(cells[5].get_text())
            detail = BeautifulSoup(client.get(url, cache_key=modified), "html.parser")
            main = detail.select_one("main.content-max-width")
            if not main or not main.find("h1"):
                raise ValueError("Zoom advisory article missing")
            rows.append(
                {
                    "id": anchor.get_text(strip=True),
                    "title": cells[1].get_text(" ", strip=True),
                    "body": readable(main),
                    "url": url,
                    "published": us_date(cells[4].get_text()),
                    "modified": modified,
                    "severity": cells[2].get_text(strip=True),
                }
            )
    return rows


def collect(slug, state, client=None):
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    index, mode, limit = (
        manifest["source"]["index_url"],
        cfg["adapter"],
        cfg["max_entries"],
    )
    client = client or PublicClient(state)
    if mode == "salesforce":
        rows = salesforce(json.loads(client.get(index)))[:limit]
        archive = salesforce_archive(
            client.get("https://security.salesforce.com/advisory-archives/")
        )
        current = {row["id"] for row in rows}
        rows += [row for row in archive if row["id"] not in current][:10]
        limit = len(rows)
    elif mode == "security_feed":
        # XML tag names are case sensitive: HTML parsing destroys RSS pubDate.
        rows = security_feed(client.get(index, raw=True), index, cfg)
    elif mode == "opencloudos":
        rows = opencloudos(client, index, limit)
    elif mode == "anolis":
        # The public frontend expects a same-origin browser request. Warm its
        # anonymous session first; no customer identity/cookies are imported.
        client.get(index)
        rows = anolis(
            json.loads(
                client.get(
                    "https://anas.openanolis.cn/api/portal/v1/errata/errata/?page_num=1&page_size=50",
                    headers={
                        "User-Agent": "Mozilla/5.0 SecLensCollector/2.6",
                        "Origin": "https://anas.openanolis.cn",
                        "Referer": index,
                        "Accept": "application/json",
                    },
                )
            )
        )
    elif mode == "servicenow":
        rows = public_portal(client, index)
    else:
        rows = html_rows(mode, client, index, limit)
    if not rows:
        raise ValueError("Publisher returned no matching public security records")
    seen, result = set(), []
    hosts = {urlsplit(index).hostname}
    if mode == "salesforce":
        hosts.update(
            {
                "status.salesforce.com",
                "help.salesforce.com",
                "kb.tableau.com",
                "security.salesforce.com",
                "www.salesforce.com",
            }
        )
    for row in rows:
        if row["id"] in seen:
            continue
        seen.add(row["id"])
        validate_origin(row["url"], hosts)
        result.append(
            item(
                slug,
                row["id"],
                row["url"],
                row["title"],
                row["body"],
                row.get("published"),
                severity=row.get("severity"),
                scope=row.get("scope", "official_security_advisory"),
                extra={
                    "primary_source": True,
                    "publisher": manifest["source"]["publisher"],
                    "modified_at": row.get("modified"),
                    "collection_window": f"latest {limit} matching entries; bounded bootstrap",
                    **row.get("extra", {}),
                },
            )
        )
        if len(result) >= limit:
            break
    return result


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    finish(slug, collect(slug, state), state)
