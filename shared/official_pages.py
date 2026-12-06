"""Lightweight adapters for public vendor pages, patch metadata and CSAF."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from datetime import datetime, timezone
from urllib.parse import unquote, urljoin, urlsplit

import requests
from bs4 import BeautifulSoup

from shared.advisory_collector import envelope
from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import parse_datetime


class PublicClient:
    """One request/second, bounded responses, public detail cache for 24 hours."""

    def __init__(self, state):
        self.state = state
        self.session = requests.Session()
        self.last = None
        self.pages = state.setdefault("pages", {})

    def get(
        self,
        url,
        *,
        cache_key=None,
        cache_id=None,
        params=None,
        method="GET",
        data=None,
        form=None,
        multipart=None,
        headers=None,
        raw=False,
    ):
        key = url + ("?" + json.dumps(params, sort_keys=True) if params else "")
        if raw:
            key += "#raw"
        if cache_id:
            key += "#" + cache_id
        cached = self.pages.get(key)
        if (
            cache_key is not None
            and cached
            and cached.get("key") == cache_key
            and time.time() - cached["at"] < 86400
        ):
            return cached["body"]
        if self.last is not None:
            time.sleep(max(0, 1 - (time.monotonic() - self.last)))
        self.last = time.monotonic()
        response = self.session.request(
            method,
            url,
            params=params,
            json=data if form is None else None,
            data=form,
            files={k: (None, v) for k, v in multipart.items()} if multipart else None,
            headers={"User-Agent": "SecLensCollector/2.3", **(headers or {})},
            timeout=30,
        )
        response.raise_for_status()
        if len(response.content) > 10_000_000:
            raise ValueError("Official document exceeds 10 MB")
        # requests defaults to Latin-1 for several UTF-8 Chinese pages.
        # BeautifulSoup honors their in-document encoding declarations.
        if raw or response.content.lstrip().startswith((b"{", b"[")):
            body = response.content.decode("utf-8-sig")
        else:
            body = str(BeautifulSoup(response.content, "html.parser"))
        if cache_key is not None:
            self.pages[key] = {"key": cache_key, "at": time.time(), "body": body}
        return body


def parsed_date(value, language="en"):
    if result := parse_datetime(
        value, default_tz="Asia/Shanghai" if language == "zh" else "UTC"
    ):
        return result
    for fmt in ("%B %d, %Y", "%d %B %Y"):
        try:
            return (
                datetime.strptime(value.strip(), fmt)
                .replace(tzinfo=timezone.utc)
                .isoformat()
            )
        except ValueError:
            pass
    return None


def readable(node):
    for child in node.select("script, style, nav, button"):
        child.decompose()
    return node.get_text("\n", strip=True)


def item(
    slug,
    identifier,
    url,
    title,
    body,
    published=None,
    *,
    extra=None,
    severity=None,
    scope="advisory",
    topics=None,
):
    manifest, _, _ = load_manifest_for_slug(slug)
    language = manifest.get("language", "en")
    if len(body.strip()) < 40:
        raise ValueError("Official content unexpectedly short")
    result = envelope(
        slug,
        identifier,
        url,
        title,
        body[:100000],
        parsed_date(published, language) if published else None,
        labels=[
            "cve:" + c
            for c in sorted(
                set(re.findall(r"CVE-\d{4}-\d{4,}", title + " " + body, re.I))
            )
        ],
        severity=severity,
        topics=topics or manifest.get("topics"),
        extra={"content_scope": scope, **(extra or {})},
    )
    result["content"]["language"] = language
    return result


def finish(slug, items, state):
    if not items:
        raise ValueError("Official channel contains no matching records")
    result = push_incremental(slug, items, state=state)
    live = {i["source"]["external_id"] for i in items}
    state["records"] = {k: v for k, v in state.get("records", {}).items() if k in live}
    state["pages"] = dict(
        sorted(
            state.get("pages", {}).items(), key=lambda pair: pair[1]["at"], reverse=True
        )[:100]
    )
    save_state(slug, state)
    logging.info("%s: records=%s result=%s", slug, len(items), result)


def run_index(slug):
    """Strict selectors and same-host detail links, configured per vendor."""
    logging.basicConfig(level=logging.INFO)
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    index = manifest["source"]["index_url"]
    state = load_state(slug)
    client = PublicClient(state)
    soup = BeautifulSoup(client.get(index), "html.parser")
    rows = {}
    for anchor in soup.select(cfg["link_selector"]):
        url = urljoin(index, anchor.get("href", ""))
        if urlsplit(url).hostname != urlsplit(index).hostname:
            raise ValueError("Unexpected off-site advisory detail")
        container = (
            anchor.find_parent(cfg["row_tag"])
            if cfg.get("row_tag")
            else anchor.find_parent(class_=cfg["row_class"])
            if cfg.get("row_class")
            else anchor.parent
        )
        title_node = (
            container.select_one(cfg["title_selector"])
            if cfg.get("title_selector")
            else anchor
        )
        title = title_node.get_text(" ", strip=True)
        if cfg.get("match_pattern") and not re.search(
            cfg["match_pattern"], title, re.I
        ):
            continue
        if url in rows:
            continue
        row_text = container.get_text(" ", strip=True)
        published = re.search(r"20\d{2}-\d{2}-\d{2}", row_text)
        rows[url] = (title, published.group() if published else None)
        if len(rows) >= cfg.get("max_entries", 20):
            break
    items = []
    for url, (title, published) in rows.items():
        detail = BeautifulSoup(
            client.get(url, cache_key=title + str(published)), "html.parser"
        )
        content = detail.select_one(cfg["detail_selector"])
        if content is None:
            raise ValueError("Official advisory detail selector missing")
        if cfg.get("detail_title_selector"):
            heading = detail.select_one(cfg["detail_title_selector"])
            if heading is None:
                raise ValueError("Official advisory title missing")
            title = heading.get_text(" ", strip=True)
        body = readable(content)
        if not published:
            announced = detail.find("dt", string=re.compile("Announced", re.I))
            if announced and (date_node := announced.find_next_sibling("dd")):
                published = date_node.get_text(" ", strip=True)
        if not published and cfg.get("date_selector"):
            dates = [
                n.get_text(" ", strip=True) for n in detail.select(cfg["date_selector"])
            ]
            dates = [
                value for value in dates if re.fullmatch(r"20\d{2}-\d{2}-\d{2}", value)
            ]
            published = min(dates) if dates else None
        identifier = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
        items.append(item(slug, identifier, url, title, body, published))
    finish(slug, items, state)


def parse_openssl(body):
    soup = BeautifulSoup(body, "html.parser")
    records = []
    for heading in soup.select("h3[id^='CVE-']")[:30]:
        chunks = []
        for sibling in heading.parent.next_siblings:
            if getattr(sibling, "select_one", None) and sibling.select_one(
                "h3[id^='CVE-']"
            ):
                break
            chunks.append(str(sibling))
        section = BeautifulSoup("".join(chunks), "html.parser")
        grid = section.select_one(".grid")
        fields = {}
        if grid:
            cells = grid.find_all("div", recursive=False)
            fields = {
                cells[n].get_text(" ", strip=True): cells[n + 1].get_text(
                    " ", strip=True
                )
                for n in range(0, len(cells) - 1, 2)
            }
        records.append(
            {
                "id": heading["id"],
                "title": fields.get("Title", heading["id"]),
                "published": fields.get("Published at"),
                "severity": fields.get("Severity"),
                "body": readable(section),
                "affected": fields.get("Affected"),
            }
        )
    if not records:
        raise ValueError("OpenSSL vulnerability sections missing")
    return records


def run_openssl(slug="openssl_security"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    url = "https://openssl-library.org/news/vulnerabilities/"
    rows = parse_openssl(PublicClient(state).get(url))
    finish(
        slug,
        [
            item(
                slug,
                r["id"],
                url + "#" + r["id"],
                r["id"] + ": " + r["title"],
                r["body"],
                r["published"],
                severity=(r["severity"] or "").lower() or None,
                extra={"affected_versions": r["affected"]},
            )
            for r in rows
        ],
        state,
    )


def parse_weaver(body):
    soup = BeautifulSoup(body, "html.parser")
    rows = []
    for card in soup.select(".dl-card"):
        heading = card.select_one("h3")
        if heading is None:
            continue
        title = heading.get_text(" ", strip=True)
        text = readable(card)
        if not re.search("安全|补丁", text):
            continue
        date = re.search(r"20\d{2}-\d{2}-\d{2}", text)
        rows.append(
            {
                "title": title,
                "body": text,
                "published": date.group() if date else None,
                "links": [
                    urljoin(
                        "https://www.weaver.com.cn/cs/securityDownload.html", a["href"]
                    )
                    for a in card.select("a[href]")
                    if a["href"].startswith(("http", "/"))
                ],
            }
        )
    return rows


def run_weaver(slug="weaver_security_patches"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    url = "https://www.weaver.com.cn/cs/securityDownload.html?src=cn"
    rows = parse_weaver(PublicClient(state).get(url))
    finish(
        slug,
        [
            item(
                slug,
                hashlib.sha256(r["title"].encode()).hexdigest()[:24],
                url,
                "泛微安全更新：" + r["title"],
                r["body"],
                r["published"],
                scope="public_patch_metadata",
                extra={"product": r["title"], "download_links": r["links"]},
            )
            for r in rows
        ],
        state,
    )


def parse_sap(body, url):
    soup = BeautifulSoup(body, "html.parser")
    rows = []
    for row in soup.select("table tr"):
        cells = row.find_all(["td", "th"], recursive=False)
        if len(cells) != 4:
            continue
        note = cells[0].get_text(" ", strip=True)
        if not note.isdigit():
            continue
        body = row.get_text("\n", strip=True)
        title = cells[1].get_text(" ", strip=True)
        score = cells[3].get_text(" ", strip=True)
        rows.append(
            item(
                "sap_security_notes",
                note,
                url,
                "SAP " + note + ": " + title,
                body,
                severity=cells[2].get_text(" ", strip=True).lower() or None,
                scope="public_patch_day_summary",
                extra={
                    "note_id": note,
                    "cvss_score": score,
                    "full_note_url": "https://me.sap.com/notes/" + note,
                    "full_note_requires_customer_access": True,
                },
            )
        )
    return rows


def run_sap(slug="sap_security_notes"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    index = (
        "https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html"
    )
    soup = BeautifulSoup(client.get(index), "html.parser")
    months = {datetime(2000, n, 1).strftime("%B").lower(): n for n in range(1, 13)}
    available = {}
    today = datetime.now(timezone.utc)
    for a in soup.select("a[href]"):
        if match := re.search(
            r"/security-notes-news/([a-z]+)-(20\d{2})\.html$", a["href"]
        ):
            month, year = months.get(match[1]), int(match[2])
            day = re.search(r"\d{1,2}", a.get_text())
            if month and day:
                date = datetime(year, month, int(day.group()), tzinfo=timezone.utc)
                if date <= today:
                    available[date] = urljoin(index, a["href"])
    records = {}
    # Parse older month first so repeated/updated notes keep the latest public text.
    for date in sorted(available)[-2:]:
        url = available[date]
        for record in parse_sap(client.get(url), url):
            record["content"]["published_at"] = date.isoformat()
            records[record["source"]["external_id"]] = record
    finish(slug, list(records.values()), state)


def run_openeuler(slug="openeuler_security"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    base = (
        "https://www.openeuler.org/api-cve/cve-security-notice-server/securitynotice/"
    )
    data = json.loads(
        client.get(
            base + "findAll", method="POST", data={"pages": {"page": 1, "size": 30}}
        )
    )
    if not data.get("success") or data.get("code") != 0:
        raise ValueError("openEuler list reported a business error")
    items = []
    for row in data["result"]["securityNoticeList"]:
        identifier = row["securityNoticeNo"]
        params = {"securityNoticeNo": identifier}
        result = json.loads(
            client.get(
                base + "getBySecurityNoticeNo",
                params=params,
                cache_key=row["updateTime"],
            )
        )
        if not result.get("success") or result.get("code") != 0:
            raise ValueError("openEuler detail reported a business error")
        detail = result["result"]
        if detail["securityNoticeNo"] != identifier or not detail["description"]:
            raise ValueError("Incomplete openEuler advisory detail")
        text = (
            detail["description"]
            + "\n\n"
            + json.dumps(
                {
                    key: detail.get(key)
                    for key in [
                        "affectedProduct",
                        "affectedComponent",
                        "packageList",
                        "referenceList",
                    ]
                },
                ensure_ascii=False,
            )
        )
        items.append(
            item(
                slug,
                identifier,
                base + "getBySecurityNoticeNo?securityNoticeNo=" + identifier,
                identifier + ": " + detail["summary"],
                text,
                detail["announcementTime"],
                severity=detail.get("type", "").lower() or None,
                extra={
                    key: detail.get(key)
                    for key in [
                        "affectedProduct",
                        "affectedComponent",
                        "updateTime",
                        "packageList",
                        "referenceList",
                    ]
                },
            )
        )
    finish(slug, items, state)


def run_samr(slug="samr_vehicle_recalls"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    index = "https://www.samrdprc.org.cn/zhxx/jdczh/jdczh/index.html"
    soup = BeautifulSoup(client.get(index), "html.parser")
    tag = soup.select_one("script[querydata][url]")
    if tag is None:
        raise ValueError("SAMR public column definition missing")
    params = json.loads(tag["querydata"].replace("'", '"'))
    response = json.loads(client.get(urljoin(index, tag["url"]), params=params))
    if response.get("success") is not True or str(response.get("code")) != "200":
        raise ValueError("SAMR column returned an error")
    column = BeautifulSoup(response["data"]["html"], "html.parser")
    items = []
    seen = set()
    for a in column.select(".page-content a[href]"):
        path = a["href"]
        if not re.search(r"/zhxx/jdczh/jdczh/art/20\d{2}/art_[a-f0-9]+\.html", path):
            continue
        url = urljoin(index, path)
        if urlsplit(url).hostname != "www.samrdprc.org.cn":
            raise ValueError("Unexpected recall detail host")
        identifier = urlsplit(url).path.rsplit("/", 1)[-1]
        if identifier in seen:
            continue
        seen.add(identifier)
        detail = BeautifulSoup(
            client.get(url, cache_key=a.get_text(" ", strip=True)), "html.parser"
        )
        content = detail.select_one(".content.zw")
        title = detail.select_one("meta[name='ArticleTitle']")
        published = detail.select_one("meta[name='PubDate']")
        if content is None or title is None or published is None:
            raise ValueError("Incomplete SAMR vehicle recall detail")
        body = readable(content)
        if "召回" not in body:
            raise ValueError("SAMR detail is not a recall")
        items.append(
            item(
                slug,
                identifier,
                url,
                title["content"],
                body,
                published["content"],
                topics=["vehicle-safety", "product-recall"],
                extra={
                    "region": "CN",
                    "risk_type": "vehicle_safety_recall",
                    "recall_numbers": sorted(
                        set(re.findall(r"[SE]20\d{2}[A-Z]\d+[A-Z]", body))
                    ),
                    "ota_mentioned": bool(
                        re.search(r"OTA|远程升级|在线升级", body, re.I)
                    ),
                },
            )
        )
    finish(slug, items, state)


def run_siemens(slug="siemens_security"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    feed = json.loads(
        client.get(
            "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"
        )
    )["feed"]
    items = []
    for entry in sorted(feed["entry"], key=lambda r: r["updated"], reverse=True)[:20]:
        url = entry["content"]["src"]
        if not url.startswith("https://cert-portal.siemens.com/productcert/csaf/"):
            raise ValueError("Unexpected CSAF document origin")
        doc = json.loads(client.get(url, cache_key=entry["updated"]))
        document = doc["document"]
        if document["tracking"]["id"] != entry["id"] or not doc.get("vulnerabilities"):
            raise ValueError("Incomplete Siemens CSAF advisory")
        text = "\n\n".join(note.get("text", "") for note in document.get("notes", []))
        text += "\n\n" + json.dumps(doc["vulnerabilities"], ensure_ascii=False)
        items.append(
            item(
                slug,
                entry["id"],
                url,
                document["title"],
                text,
                document["tracking"]["initial_release_date"],
                scope="csaf_advisory",
                extra={
                    "tracking": document["tracking"],
                    "product_tree": doc.get("product_tree", {}),
                    "vulnerabilities": doc["vulnerabilities"],
                    "references": document.get("references", []),
                },
            )
        )
    finish(slug, items, state)


def normalize_citrix(row, result):
    if result.get("status") != "success":
        raise ValueError("Citrix detail returned an error")
    article = result["data"]["articledetails"]
    info = article["articleOtherInfoVO"]
    if (
        article["articleId"] != row["articleId"]
        or info["kbIdFormatted"] != row["articleNumber"]
    ):
        raise ValueError("Citrix article identity mismatch")
    sections = [
        ("Issue / Introduction", info.get("introduction")),
        ("Affected versions", info.get("environment")),
        ("Resolution", article.get("description")),
        ("Additional information", info.get("additionalInfo")),
    ]
    body = "\n\n".join(
        title + ":\n" + readable(BeautifulSoup(html, "html.parser"))
        for title, html in sections
        if html
    )
    published = info.get("firstPublishedDateVal", "")
    try:
        published = datetime.strptime(published, "%m-%d-%Y %H:%M").strftime("%Y-%m-%d")
    except ValueError:
        published = None
    return item(
        "citrix_security",
        row["articleNumber"],
        row["externalUrl"],
        article["articleTitle"],
        body,
        published,
        extra={
            "article_number": row["articleNumber"],
            "updated_at_source": article.get("updatedTime"),
        },
    )


def run_citrix(slug="citrix_security"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    headers = {"domain": "support.citrix.com", "Referer": "https://support.citrix.com/"}
    result = json.loads(
        client.get(
            "https://api-csm.citrix.com/wlkn-reports/cau/ext_data_push/pull",
            method="POST",
            multipart={
                "data": json.dumps(
                    {
                        "offset": 0,
                        "limit": 30,
                        "topicCategory": 11,
                        "trendingCategory": 20,
                    }
                ),
                "dataApiName": "getTrendingArticleList",
            },
            headers=headers,
        )
    )
    if result.get("status") != "success" or not isinstance(result.get("data"), list):
        raise ValueError("Citrix public bulletin list is unavailable")
    items = []
    for row in result["data"]:
        details = json.loads(
            client.get(
                "https://api-csm.citrix.com/es/cau/articles/get_article_details/enduser",
                params={"articleNumber": row["articleNumber"]},
                headers=headers,
                cache_key=row["articleTitle"],
            )
        )
        items.append(normalize_citrix(row, details))
    finish(slug, items, state)


class F5PublicClient:
    """The same anonymous public Knowledge API used by MyF5's public site.

    Framework metadata and public search grants are obtained fresh, without
    a user login, persisted tokens, browser runtime or RSS API keys.
    """

    HOME = "https://my.f5.com/manage/s/new-updated-articles"
    API = "https://my.f5.com/manage/s/sfsites/aura"

    def __init__(self, client):
        self.client = client
        soup = BeautifulSoup(client.get(self.HOME), "html.parser")
        src = next(
            (n["src"] for n in soup.select("script[src]") if "/inline.js?" in n["src"]),
            None,
        )
        match = re.search(r"/l/([^/]+)/inline.js", src or "")
        if not match:
            raise ValueError("MyF5 public framework metadata missing")
        cfg = json.loads(unquote(match[1]))
        self.context = {k: cfg[k] for k in ["mode", "fwuid", "app", "loaded"]}
        self.context.update(dn=[], globals={}, uad=False)

    def action(self, classname, method, params=None, *, cache_id=None, cache_key=None):
        action = {
            "id": "1;a",
            "descriptor": "aura://ApexActionController/ACTION$execute",
            "callingDescriptor": "UNKNOWN",
            "params": {
                "namespace": "",
                "classname": classname,
                "method": method,
                "cacheable": method == "getArticlesFromUrls",
                "isContinuation": False,
            },
        }
        if params is not None:
            action["params"]["params"] = params
        result = json.loads(
            self.client.get(
                self.API,
                method="POST",
                form={
                    "message": json.dumps({"actions": [action]}),
                    "aura.context": json.dumps(self.context),
                    "aura.pageURI": "/manage/s/new-updated-articles",
                    "aura.token": "null",
                },
                headers={"Referer": self.HOME},
                cache_id=cache_id,
                cache_key=cache_key,
            )
        )
        returned = result.get("actions", [{}])[0]
        if returned.get("state") != "SUCCESS":
            raise ValueError("MyF5 public Knowledge request failed")
        return returned["returnValue"]["returnValue"]


def run_f5(slug="f5_security"):
    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    public = F5PublicClient(client)
    config = public.action("HeadlessController", "getHeadlessConfiguration")
    config = json.loads(config) if isinstance(config, str) else config
    organization = config["organizationId"]
    if not re.fullmatch(r"[a-z0-9]+", organization):
        raise ValueError("Unexpected public search organization")
    records = []
    for offset in range(0, 500, 100):
        response = json.loads(
            client.get(
                "https://" + organization + ".org.coveo.com/rest/search/v2",
                method="POST",
                data={
                    "aq": "@f5_updated_published_date >= now-7d OR @f5_original_published_date >= now-7d",
                    "pipeline": "QPL_XS_KBArticles",
                    "searchHub": "HUB_XS_New_Updated_Articles",
                    "sortCriteria": "@f5_updated_published_date descending",
                    "numberOfResults": 100,
                    "firstResult": offset,
                    "fieldsToInclude": [
                        "f5_original_published_date",
                        "f5_updated_published_date",
                        "uri",
                    ],
                    "facets": [
                        {
                            "field": "f5_document_type",
                            "facetId": "f5_document_type",
                            "type": "specific",
                            "currentValues": [
                                {"value": "Security Advisory", "state": "selected"}
                            ],
                        }
                    ],
                },
                headers={"Authorization": "Bearer " + config["accessToken"]},
            )
        )
        batch = response["results"]
        records.extend(batch)
        if len(records) >= response["totalCount"]:
            break
        if not batch:
            raise ValueError("Incomplete MyF5 public search results")
    else:
        raise ValueError("MyF5 weekly window exceeds capacity; checkpoint retained")
    items = []
    for record in records:
        match = re.search(r"\b(K\d+)\b", record["title"])
        if not match:
            raise ValueError("MyF5 article identity missing")
        identifier = match[1]
        raw = record["raw"]
        result = public.action(
            "SiteArticleDetailController",
            "getArticlesFromUrls",
            {"urlNames": identifier},
            cache_id=identifier,
            cache_key=str(raw["f5_updated_published_date"]),
        )
        # Vendor-specific public detail shape is validated by normalize_f5.
        items.append(normalize_f5(record, result))
    finish(slug, items, state)


def run_vmware(slug="vmware_security_updates"):
    from shared.feed_collector import parse_feed

    logging.basicConfig(level=logging.INFO)
    state = load_state(slug)
    client = PublicClient(state)
    feed_url = "https://blogs.vmware.com/security/feed/"
    # PublicClient is for HTML; preserve XML namespaces by fetching the feed directly.
    response = client.session.get(feed_url, timeout=30)
    response.raise_for_status()
    items = [
        item(
            slug,
            "blog:" + e["id"],
            e["url"],
            e["title"],
            e["feed_body"],
            e["published_at"],
            scope="feed_summary",
            topics=["security-research"],
        )
        for e in parse_feed(response.text, feed_url)[:20]
    ]
    base = "https://api.github.com/repos/vmware/vcf-security-and-compliance-guidelines/contents/security-advisories"
    directory = json.loads(client.get(base))
    if not isinstance(directory, list):
        raise ValueError("VMware public guidance index missing")
    entries = sorted(
        [
            e
            for e in directory
            if e["type"] == "dir" and re.fullmatch(r"vmsa-20\d{2}-\d{4}", e["name"])
        ],
        key=lambda e: e["name"],
        reverse=True,
    )[:5]
    if not entries:
        raise ValueError("VMware VMSA guidance missing")
    for entry in entries:
        url = (
            "https://raw.githubusercontent.com/vmware/vcf-security-and-compliance-guidelines/main/security-advisories/"
            + entry["name"]
            + "/README.md"
        )
        body = client.get(url, cache_key=entry["sha"])
        items.append(
            item(
                slug,
                "guidance:" + entry["name"],
                "https://github.com/vmware/vcf-security-and-compliance-guidelines/tree/main/security-advisories/"
                + entry["name"],
                "VMware " + entry["name"].upper() + " remediation guidance",
                body,
                scope="official_remediation_guidance",
                extra={"complete_vmsa_index": False, "guidance_revision": entry["sha"]},
            )
        )
    finish(slug, items, state)


def normalize_f5(record, result):
    if not isinstance(result, list) or len(result) != 1 or not result[0].get("article"):
        raise ValueError("MyF5 public advisory detail missing")
    wrapper = result[0]
    article = wrapper["article"]
    identifier = re.search(r"\b(K\d+)\b", record["title"])[1]
    if article.get("CCN_Restricted__c") or article.get("PublishStatus") != "Online":
        raise ValueError("MyF5 document is not a public published advisory")
    if article.get("Content_Type__c") != "Security Advisory":
        raise ValueError("MyF5 public search returned another document type")
    if article["UrlName"] != identifier and not wrapper.get("isItRedirectedAricle"):
        raise ValueError("MyF5 advisory identity mismatch")
    body = readable(BeautifulSoup(article.get("Details__c", ""), "html.parser"))
    return item(
        "f5_security",
        identifier,
        "https://my.f5.com/manage/s/article/" + article["UrlName"],
        article["Title"],
        body,
        article.get("DEVC_FirstPublishedDate__c") or article.get("FirstPublishedDate"),
        extra={
            "article_number": identifier,
            "canonical_article": article["UrlName"],
            "last_published_at": article.get("DEVC_LastPublishedDate__c")
            or article.get("LastPublishedDate"),
            "public_document_type": article["Content_Type__c"],
        },
    )
