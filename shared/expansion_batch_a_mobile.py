"""Public Xiaomi, vivo and ZTE advisories; no account identity or private API.

The publisher's own anonymous application-routing context is included for ZTE.
Restricted detail records are never requested: only their already public catalog
fields may be returned, with an explicit catalog-metadata content scope.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date, readable
from shared.vendor_research import validate_url

logger = logging.getLogger(__name__)

ZTE_HEADERS = {
    # Public application identifiers in the publisher's shipped JavaScript.
    # No user/account/credential headers are copied or fabricated.
    "X-Lang-Id": "zh_CN",
    "X-Tenant-Id": "10001",
    "X-Request-Source": "SUPPORT",
    "X-Origin-ServiceName": "zte-iccp-isupport-webui",
    "X-App-Id": "130000194292",
}


def revision(value):
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


class PublicClient:
    """One request per second; TLS validation, size and redirect boundaries."""

    def __init__(self):
        self.session = requests.Session()
        self.last = None

    def request(self, method, url, hosts, *, data=None, headers=None):
        for _ in range(6):
            validate_url(url, hosts)
            if self.last is not None:
                time.sleep(max(0, 1 - (time.monotonic() - self.last)))
            self.last = time.monotonic()
            with self.session.request(
                method,
                url,
                json=data,
                headers={
                    "User-Agent": "SecLensCollector/3.0 (+https://seclens.info)",
                    "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
                    **(headers or {}),
                },
                timeout=(8, 30),
                stream=True,
                allow_redirects=False,
            ) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    if method != "GET":
                        raise ValueError("Unexpected redirect of public catalog query")
                    url = urljoin(url, response.headers["Location"])
                    continue
                response.raise_for_status()
                chunks, size = [], 0
                for chunk in response.iter_content(65536):
                    size += len(chunk)
                    if size > 4_000_000:
                        raise ValueError("Public advisory response exceeds size limit")
                    chunks.append(chunk)
                return b"".join(chunks), url
        raise ValueError("Too many publisher redirects")


def read(client, method, url, cfg, *, data=None, headers=None):
    validate_url(url, cfg["allowed_hosts"])
    body, final = client.request(
        method, url, cfg["allowed_hosts"], data=data, headers=headers
    )
    validate_url(final, cfg["allowed_hosts"])
    return body, final


def api(client, method, url, cfg, *, data=None, headers=None):
    body, _ = read(client, method, url, cfg, data=data, headers=headers)
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise TypeError("Official advisory API returned an unexpected structure")
    return payload


def stable_id(value):
    value = str(value)
    if not re.fullmatch(r"\d{1,30}", value):
        raise ValueError("Invalid official advisory identifier")
    return value


def xiaomi_catalog(client, source, cfg):
    result = []
    for page in range(1, cfg.get("max_catalog_pages", 4) + 1):
        data = api(
            client,
            "GET",
            source["catalog_api"] + "?" + urlencode({"page": page, "pageSize": 20}),
            cfg,
        )
        rows, total = data.get("data"), data.get("count")
        if not isinstance(rows, list) or not isinstance(total, int):
            raise TypeError("Xiaomi public catalog structure changed")
        for row in rows:
            ident = stable_id(row["id"])
            result.append(
                {
                    "id": ident,
                    "published_at": row["publishedAt"],
                    "catalog_revision": revision(row),
                    "row": row,
                }
            )
        if page * 20 >= total:
            break
        if not rows:
            raise ValueError("Xiaomi public catalog ended before its stated count")
    if not result:
        raise ValueError("Xiaomi public catalog unexpectedly empty")
    return result


def xiaomi_detail(client, source, cfg, entry):
    row = api(client, "GET", source["catalog_api"] + "/" + entry["id"], cfg)
    if stable_id(row["id"]) != entry["id"]:
        raise ValueError("Xiaomi detail identifier differs from its catalog")
    description = row.get("bugDescription") or row.get("bugDescriptionTl")
    if not description or not row.get("publishedAt"):
        raise ValueError("Xiaomi advisory lacks description or publication date")
    body = "\n\n".join(
        [
            row.get("CVECode", "").strip(),
            description,
            "影响产品与修复版本：\n"
            + json.dumps(
                row.get("affectProductions", []), ensure_ascii=False, indent=2
            ),
            "致谢：\n" + (row.get("thanks") or row.get("thanksTl") or ""),
            "发布与修订记录：\n"
            + json.dumps(row.get("publishHistory", []), ensure_ascii=False, indent=2),
        ]
    )
    return {
        "id": row.get("internalId") or entry["id"],
        "url": source["homepage"].rstrip("/") + "/advisory?cveId=" + entry["id"],
        "title": row.get("title") or row["titleTl"],
        "body": body,
        "published_at": parsed_date(row["publishedAt"], "zh"),
        "scope": "official_product_security_advisory",
        "extra": {
            "cve_id": row.get("CVECode", "").strip(),
            "cvss_score": row.get("CVSSScore"),
            "affected_products": row.get("affectProductions", []),
            "publish_history": row.get("publishHistory", []),
        },
    }


def zte_api(client, method, url, cfg, *, data=None):
    payload = api(client, method, url, cfg, data=data, headers=ZTE_HEADERS)
    code = payload.get("code") or {}
    if code.get("code") != "0000":
        raise ValueError(
            "ZTE anonymous API rejected the public query: "
            + str(code.get("msgId", "unknown"))
        )
    return payload.get("bo")


def zte_catalog(client, source, cfg):
    result = []
    for category in ("personal", "enterprise"):
        for page in range(1, cfg.get("max_catalog_pages", 2) + 1):
            payload = zte_api(
                client,
                "POST",
                source["catalog_api"],
                cfg,
                data={
                    "keyword": "",
                    "publishDateStart": "",
                    "publishDateEnd": "",
                    "sortField": "publishDate",
                    "sortRule": "DESC",
                    "pageNum": page,
                    "pageSize": 25,
                    "disclosureMethod": category,
                },
            )
            if not isinstance(payload, dict) or not isinstance(
                payload.get("rows"), list
            ):
                raise TypeError("ZTE public catalog structure changed")
            rows = payload["rows"]
            for row in rows:
                if row.get("status") != "published":
                    continue
                stable = {
                    key: row.get(key)
                    for key in (
                        "id",
                        "title",
                        "publishDate",
                        "lastUpdatedDate",
                        "publishUpdateDate",
                        "permissionFlag",
                        "vulnerabilityDescription",
                        "vulnerabilityScore",
                    )
                }
                result.append(
                    {
                        "id": stable_id(row["id"]),
                        "published_at": row["publishDate"],
                        "catalog_revision": revision(stable),
                        "row": row,
                    }
                )
            if page * 25 >= int(payload.get("total", 0)):
                break
            if not rows:
                raise ValueError("ZTE public catalog ended before its stated count")
    if not result:
        raise ValueError("ZTE public catalog unexpectedly empty")
    return result


def zte_detail(client, source, cfg, entry):
    row = entry["row"]
    permission = row.get("permissionFlag") is True
    if permission:
        row = zte_api(
            client,
            "GET",
            source["detail_api"] + "?" + urlencode({"id": entry["id"]}),
            cfg,
        )
        if not isinstance(row, dict) or stable_id(row["id"]) != entry["id"]:
            raise ValueError("ZTE public detail identifier changed")
        if not row.get("content"):
            raise ValueError("ZTE public advisory is missing its article body")
        text = readable(BeautifulSoup(row["content"], "html.parser"))
        scope = "official_product_security_advisory"
    else:
        # Public list metadata only. The publisher expressly marks the detail
        # as restricted, so no request to that detail endpoint is made.
        text = "\n\n".join(
            [
                "Public advisory catalog metadata; detailed article access is restricted by the publisher.",
                "通告编号：" + (row.get("textId") or entry["id"]),
                "CVE：" + (row.get("bulletinNo") or ""),
                "漏洞描述："
                + readable(
                    BeautifulSoup(
                        row.get("vulnerabilityDescription") or "", "html.parser"
                    )
                ),
                "漏洞评分：" + (row.get("vulnerabilityScore") or ""),
                "升级方式：" + (row.get("versionUpgradeMethod") or ""),
                "更新记录："
                + readable(BeautifulSoup(row.get("updateRecord") or "", "html.parser")),
            ]
        )
        scope = "official_public_advisory_catalog_metadata"
    return {
        "id": row.get("textId") or entry["id"],
        "url": source["detail_page_prefix"] + entry["id"],
        "title": row["title"],
        "body": text,
        "published_at": parsed_date(row["publishDate"], "zh"),
        "scope": scope,
        "extra": {
            "public_detail_permission": permission,
            "detail_access_restricted": not permission,
            "cve_id": row.get("bulletinNo"),
            "publisher_updated_at": row.get("lastUpdatedDate"),
        },
    }


def vivo_catalog(client, source, cfg):
    body, final = read(client, "GET", source["homepage"], cfg)
    soup = BeautifulSoup(body, "html.parser")
    entries = {}
    for anchor in soup.select('a[href*="/support/security-advisory-detail?id="]'):
        url = validate_url(urljoin(final, anchor["href"]), cfg["allowed_hosts"])
        values = parse_qs(urlsplit(url).query)
        ident = stable_id(values["id"][0])
        text = anchor.get_text(" ", strip=True)
        match = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", text)
        entries[ident] = {
            "id": ident,
            "url": url,
            "title": text,
            "published_at": match.group(1) if match else None,
            "catalog_revision": revision(text),
        }
    if not entries:
        raise ValueError("vivo public advisory catalog missing")
    return list(entries.values())


def vivo_detail(client, source, cfg, entry):
    body, final = read(client, "GET", entry["url"], cfg)
    soup = BeautifulSoup(body, "html.parser")
    content = soup.select_one(".public.container-detail")
    heading = soup.select_one("h1.main-title")
    if content is None or heading is None:
        raise ValueError("vivo advisory article missing or verification page returned")
    text = readable(content)
    date = re.search(
        r"Original release date:\s*(20\d{2}-\d{2}-\d{2})", text, re.IGNORECASE
    )
    if len(text) < 100 or not date:
        raise ValueError(
            "vivo advisory lacks complete body or original publication date"
        )
    return {
        "id": entry["id"],
        "url": final,
        "title": heading.get_text(" ", strip=True),
        "body": text,
        "published_at": parsed_date(date.group(1)),
        "scope": "official_product_security_advisory",
        "extra": {},
    }


def collect(slug, state=None, client=None, *, limit=None):
    """Read-only fetch with staged revisions and bounded repeat detail checks."""
    state = {} if state is None else state
    manifest, checksum, _ = load_manifest_for_slug(slug)
    cfg, source = manifest["collection"], manifest["source"]
    client = client or PublicClient()
    mode = cfg["adapter"]
    functions = {
        "xiaomi": (xiaomi_catalog, xiaomi_detail),
        "zte": (zte_catalog, zte_detail),
        "vivo": (vivo_catalog, vivo_detail),
    }
    discover, detail = functions[mode]
    entries = discover(client, source, cfg)
    entries.sort(key=lambda e: (e.get("published_at") or "", e["id"]), reverse=True)
    previous = (
        state.get("entries", {}) if state.get("manifest_hash") == checksum else {}
    )
    checked = (
        state.get("checked_at", {}) if state.get("manifest_hash") == checksum else {}
    )
    now = time.time()
    pending = [
        e
        for e in entries
        if previous.get(e["id"]) != e["catalog_revision"]
        or now - checked.get(e["id"], 0) >= cfg.get("detail_recheck_seconds", 86400)
    ]
    pending.sort(key=lambda e: e["id"] in previous)
    selected = pending[: limit or cfg.get("max_entries", 10)]
    records, staged = [], {}
    for entry in selected:
        record = detail(client, source, cfg, entry)
        if not record.get("published_at"):
            raise ValueError("Official advisory has no original publication date")
        records.append(
            item(
                slug,
                record["id"],
                record["url"],
                record["title"],
                record["body"],
                record["published_at"],
                scope=record["scope"],
                extra={
                    "primary_source": True,
                    "publisher": source["publisher"],
                    **record["extra"],
                },
            )
        )
        staged[entry["id"]] = entry["catalog_revision"]
    return {
        "items": records,
        "revisions": staged,
        "manifest_hash": checksum,
        "checked_at": {identity: now for identity in staged},
        "eligible": len(entries),
        "backlog": len(pending) > len(selected),
    }


def run(slug):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    result = collect(slug, state)
    delivery = push_incremental(slug, result["items"], state=state)
    if state.get("manifest_hash") != result["manifest_hash"]:
        state["entries"], state["checked_at"] = {}, {}
    state.setdefault("entries", {}).update(result["revisions"])
    state.setdefault("checked_at", {}).update(result["checked_at"])
    state["manifest_hash"] = result["manifest_hash"]
    state["backlog"] = result["backlog"]
    save_state(slug, state)
    logger.info(
        "%s: fetched=%s backlog=%s delivery=%s",
        slug,
        len(result["items"]),
        result["backlog"],
        delivery,
    )
    return delivery
