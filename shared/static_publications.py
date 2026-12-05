"""Read public document catalogs and declarative SSR data without a browser.

The Nuxt decoder interprets only literals, containers and the serializer's
immediate constant function. It never executes downloaded JavaScript.
"""

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urljoin, urlsplit

from bs4 import BeautifulSoup

from shared.official_pages import readable


def literal_node(node, bindings=None, depth=0):
    bindings = {} if bindings is None else bindings
    if depth > 90:
        raise ValueError("Publisher literal exceeds nesting limit")

    def descend(child, env=bindings):
        return literal_node(child, env, depth + 1)

    kind = node.type
    if kind == "Literal":
        value = node.value
        if value is not None and type(value) not in {str, int, float, bool}:
            raise ValueError("Unsupported publisher literal")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("Non-finite publisher literal")
        return value
    if kind == "Identifier":
        if node.name not in bindings:
            raise ValueError("Publisher literal references an unbound variable")
        return bindings[node.name]
    if kind == "ArrayExpression":
        return [
            descend(child) if child is not None else None for child in node.elements
        ]
    if kind == "ObjectExpression":
        result = {}
        for prop in node.properties:
            if prop.type != "Property" or prop.kind != "init" or prop.computed:
                raise ValueError("Executable property in publisher data")
            key = (
                prop.key.name if prop.key.type == "Identifier" else str(prop.key.value)
            )
            if key in result:
                raise ValueError("Publisher data contains duplicate object keys")
            result[key] = descend(prop.value)
        return result
    if kind == "UnaryExpression":
        value = descend(node.argument)
        if node.operator == "!":
            return not value
        if node.operator == "void" and value == 0:
            return None
        if node.operator == "-" and type(value) in {int, float}:
            return -value
        raise ValueError("Unsupported operator in publisher data")
    if kind == "CallExpression":
        function = node.callee
        if (
            function.type != "FunctionExpression"
            or len(function.body.body) != 1
            or function.body.body[0].type != "ReturnStatement"
        ):
            raise ValueError("Executable call in publisher data")
        if len(node.arguments) > len(function.params) or any(
            p.type != "Identifier" for p in function.params
        ):
            raise ValueError("Unsupported publisher serializer parameters")
        values = [descend(a) for a in node.arguments] + [None] * (
            len(function.params) - len(node.arguments)
        )
        env = {
            **bindings,
            **{p.name: value for p, value in zip(function.params, values, strict=True)},
        }
        return descend(function.body.body[0].argument, env)
    raise ValueError("Executable expression in publisher data: " + kind)


def nuxt_data(source):
    import esprima

    if len(source) > 1_500_000:
        raise ValueError("Publisher SSR literal exceeds 1.5 MB")
    program = esprima.parseScript(source)
    assignments = [
        s.expression
        for s in program.body
        if s.type == "ExpressionStatement"
        and s.expression.type == "AssignmentExpression"
    ]
    assignments = [
        a
        for a in assignments
        if a.left.type == "MemberExpression"
        and not a.left.computed
        and a.left.object.type == "Identifier"
        and a.left.object.name == "window"
        and a.left.property.name == "__NUXT__"
    ]
    if len(assignments) != 1:
        raise ValueError("Expected one public Nuxt data assignment")
    return literal_node(assignments[0].right)


def qax(manifest, client):
    source = manifest["source"]
    soup = BeautifulSoup(client.get(source["index_url"]), "html.parser")
    scripts = [
        s.get_text()
        for s in soup.select("script")
        if "window.__NUXT__=" in s.get_text()
    ]
    if len(scripts) != 1:
        raise ValueError("QiAnXin public research data missing")
    data = nuxt_data(scripts[0])["data"][0]["tagAllList"][2]
    if data.get("success") is not True:
        raise ValueError("QiAnXin research list rejected the request")
    rows = []
    for row in data["msg"]:
        if not re.search(r"[\u4e00-\u9fff]", row["title"]) or re.search(
            "周报|月报|转载|译文", row["title"]
        ):
            continue
        url = row.get("permlink") or "https://ti.qianxin.com/blog/articles/" + quote(
            row["readableId"], safe="-_"
        )
        parts = urlsplit(url)
        pdf = bool(
            re.fullmatch(r"/uploads/20\d{2}/\d{2}/\d{2}/[a-f0-9]+\.pdf", parts.path)
        )
        if (
            parts.scheme != "https"
            or parts.hostname != "ti.qianxin.com"
            or not (parts.path.startswith("/blog/articles/") or pdf)
            or ".." in parts.path.split("/")
        ):
            raise ValueError("Unexpected research article path")
        body = readable(BeautifulSoup(row.get("content") or "", "html.parser"))
        full = len(body) >= 40 and not pdf
        rows.append(
            {
                "id": row["_id"],
                "title": row["title"],
                "author": row.get("author"),
                "body": body if full else row["abstract"],
                "published": row["publish_time"],
                "scope": "publisher_original_research_content"
                if full
                else "publisher_original_research_abstract",
                "url": url,
            }
        )
    return rows


def qualcomm(manifest, client):
    source, cfg = manifest["source"], manifest["collection"]
    collection = json.loads(client.get(source["data_url"]))
    identifier = collection["collectionId"]
    if (
        not str(identifier).isdigit()
        or collection.get("collectionType") != "SecurityBulletin"
    ):
        raise ValueError("Unexpected Qualcomm public collection")
    product = "PDC" + str(identifier)
    navigation = json.loads(
        client.get(
            "https://docs.qualcomm.com/search/product/navigation/"
            + product
            + "?productId="
            + product
            + "&urlState="
        )
    )
    paths = []

    def walk(nodes):
        for node in nodes:
            path = node.get("path", "")
            match = re.fullmatch(
                product + r"/(20\d{2}) Security Bulletins/([A-Za-z]+)/?", path
            )
            if match:
                month = datetime.strptime(match[2], "%B").month
                paths.append(((int(match[1]), month), path.rstrip("/")))
            walk(node.get("children", []))

    for facet in navigation:
        if facet.get("name") == "pkDocumentPath":
            walk(facet["facetValues"])
    if not paths:
        raise ValueError("Qualcomm monthly security bulletin paths missing")
    rows = []
    for _, path in sorted(paths, reverse=True)[: cfg["max_entries"]]:
        query = {
            "start": 0,
            "rows": 25,
            "searchText": "",
            "sortFields": [{"field": "score", "order": "desc"}],
            "filterFields": [{"field": "pkDocumentPath", "values": [path]}],
            "filterFieldsQuery": [],
            "IsFacetSearch": False,
            "IsCustomSearch": False,
            "IsProductContext": False,
        }
        data = json.loads(
            client.get(
                "https://docs.qualcomm.com/bundle/publicresource/globalsearch",
                method="POST",
                # The public document UI sends a JSON string as text/plain.
                # application/json is rejected by this endpoint with HTTP 500.
                form=json.dumps(query),
                headers={
                    "Content-Type": "text/plain",
                    "Accept": "application/json, text/plain, */*",
                    "Referer": "https://docs.qualcomm.com/securitybulletin/",
                },
            )
        )
        if not data.get("resources"):
            raise ValueError("Qualcomm public monthly document list is empty")
        for doc in data["resources"]:
            if any(
                doc.get(k)
                for k in [
                    "requiresVerification",
                    "requiresAuthorization",
                    "isLocked",
                    "isLockedForAggrements",
                    "missingClickthroughAgreements",
                ]
            ):
                raise ValueError(
                    "Qualcomm document requires additional access; not fetched"
                )
            filename = urlsplit(doc["url"]).path.rsplit("/", 1)[-1]
            if not re.fullmatch(
                r"[a-z]+-20\d{2}-bulletin\.html", filename
            ) or not re.fullmatch(r"[A-Z0-9-]+", doc["dcn"]):
                raise ValueError("Unexpected Qualcomm public document path")
            url = (
                "https://docs.qualcomm.com/bundle/publicresource/"
                + doc["dcn"]
                + "/topics/"
                + filename
            )
            body = client.get(
                url,
                params={
                    "urlState": "",
                    "page": "",
                    "previewId": "null",
                    "orgId": "",
                    "productId": "",
                    "specState": "",
                    "pimProductId": "",
                },
                headers={"Referer": doc["url"]},
                cache_key=doc["revision"] + doc["publishedOn"],
            )
            rows.append(
                {
                    "id": doc["dcn"],
                    "title": doc["title"],
                    "body": readable(BeautifulSoup(body, "html.parser")),
                    "url": doc["url"],
                    "published": doc["publishedOn"],
                }
            )
    return rows


def seeyon(manifest, client):
    source, cfg = manifest["source"], manifest["collection"]
    data = json.loads(
        client.get(
            source["data_url"],
            method="POST",
            data={"typeId": 243, "keyWord": "", "page": 1, "size": cfg["max_entries"]},
        )
    )
    if data.get("code") != 200 or not isinstance(
        data.get("data", {}).get("list"), list
    ):
        raise ValueError("Seeyon public security patch list rejected the request")
    rows = []
    # Public advisory facts only: never copy audit staff names or patch downloads.
    fields = [
        "title",
        "code",
        "typeName",
        "version",
        "affectedVersions",
        "vulnerabilityType",
        "workaround",
        "severityLevel",
        "vulnerabilityDescription",
        "vulnerabilityImpact",
        "releaseTime",
        "updateRecord",
    ]
    for entry in data["data"]["list"]:
        if entry.get("approvalStatus") != 3:
            continue
        rows.append(
            {
                "id": str(entry["id"]),
                "title": entry["title"],
                "url": source["index_url"],
                "published": None,
                "modified": entry.get("updateTime"),
                "body": json.dumps(
                    {k: entry.get(k) for k in fields}, ensure_ascii=False, indent=2
                ),
            }
        )
    return rows


def cac(manifest, client):
    source, cfg = manifest["source"], manifest["collection"]
    soup = BeautifulSoup(client.get(source["index_url"]), "html.parser")
    links = {}
    for link in soup.select("li h5 a[href]"):
        url = urljoin(source["index_url"], link["href"])
        if urlsplit(url).hostname != "www.cac.gov.cn":
            raise ValueError("CAC article leaves the original publisher")
        links.setdefault(url, link.get_text(" ", strip=True))
    rows = []
    for url, title in list(links.items())[:20]:
        if re.search("专家解读|一图读懂|精彩剧透", title):
            continue
        detail = BeautifulSoup(client.get(url, cache_key=title), "html.parser")
        byline, body = detail.select_one("#source"), detail.select_one("#BodyLabel")
        if byline is None or body is None:
            raise ValueError("CAC publisher attribution or body missing")
        # CAC republishes outside material too. Only accept its own byline.
        if byline.get_text("", strip=True).replace(" ", "") != "来源：中国网信网":
            continue
        date = detail.select_one("#pubtime")
        published = None
        if date:
            published = (
                datetime.strptime(
                    re.sub(r"\s+", "", date.get_text()), "%Y年%m月%d日%H:%M"
                )
                .replace(tzinfo=timezone(timedelta(hours=8)))
                .isoformat()
            )
        rows.append(
            {
                "id": url,
                "url": url,
                "title": title,
                "published": published,
                "body": readable(body),
            }
        )
        if len(rows) >= cfg["max_entries"]:
            break
    return rows
