"""Publisher-specific public APIs and memory-bounded catalog downloads."""

from __future__ import annotations

import csv
import html
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

from shared.official_pages import readable


def clean(value):
    return readable(BeautifulSoup(html.unescape(value or ""), "html.parser"))


def public_api(manifest, client):
    source, cfg = manifest["source"], manifest["collection"]
    mode, index = cfg["adapter"], source["index_url"]
    body = client.get(
        source["data_url"],
        method=cfg.get("method", "GET"),
        data=cfg.get("request_json"),
        form=cfg.get("request_form"),
        headers=cfg.get("request_headers"),
    )
    data = json.loads(body)
    rows = []
    if mode == "h3c":
        if data.get("success") is not True or data.get("status") != 200:
            raise ValueError("H3C public API rejected the request")
        for row in data["response"]["data"]:
            if row.get("IsPublish") != 1:
                continue
            fields = {
                k: row.get(k)
                for k in [
                    "Bulletin_ID",
                    "Bulletin_Title",
                    "CVE_Codes",
                    "CVSS_Num",
                    "STRFirst_PublishTime",
                    "STRLastUpdateTime",
                ]
            }
            fields["description"] = clean(row.get("Flaw_Description"))
            fields["mitigations"] = clean(row.get("Aviod_Steps"))
            rows.append(
                {
                    "id": row["Bulletin_ID"],
                    "title": row["Bulletin_Title"],
                    "body": json.dumps(fields, ensure_ascii=False, indent=2),
                    "published": row.get("STRFirst_PublishTime"),
                    "modified": row.get("STRLastUpdateTime"),
                    "url": index,
                }
            )
    elif mode == "sangfor":
        if data.get("code") != 0:
            raise ValueError("Sangfor public API rejected the request")
        for row in data["rows"]["records"]:
            if row.get("statusFlow") != 5 or row.get("viewRange") != 0:
                continue
            sections = json.loads(row["contentDetail"])
            text = "\n\n".join(
                s.get("name", "") + "\n" + clean(s.get("richText")) for s in sections
            )
            rows.append(
                {
                    "id": row["dataId"],
                    "title": row["title"],
                    "body": text,
                    "published": row.get("publishTime"),
                    "modified": row.get("updateDate"),
                    "url": urljoin(index, row["url"]),
                }
            )
    elif mode == "kylin":
        if data.get("resultCode") != "0":
            raise ValueError("Kylin public API rejected the request")
        for row in data["obj"]["data"]:
            rows.append(
                {
                    "id": row["cve_id_info"]["cve"],
                    "title": row["all_title"],
                    "body": json.dumps(row, ensure_ascii=False, indent=2),
                    "published": row.get("cve_publicdate"),
                    "modified": row.get("cve_updatedate"),
                    "url": index,
                }
            )
    elif mode == "ruijie":
        if data.get("code") != 200:
            raise ValueError("Ruijie public API rejected the request")
        for row in data["data"]["list"][: cfg["max_entries"]]:
            detail = json.loads(
                client.get(
                    cfg["detail_api"] + str(row["id"]),
                    cache_key=row["title"] + str(row.get("publishTime")),
                )
            )
            if detail.get("code") != 200 or not isinstance(detail.get("data"), str):
                raise ValueError("Ruijie public advisory detail missing")
            rows.append(
                {
                    "id": str(row["id"]),
                    "title": row["title"],
                    "body": clean(detail["data"]),
                    "url": urljoin(index, row["rootlist"]),
                    "published": row.get("publishTime"),
                }
            )
    elif mode == "yonyou":
        if data.get("code") != 0:
            raise ValueError("Yonyou public API rejected the request")
        for row in data["data"]["list"][: cfg["max_entries"]]:
            detail = json.loads(
                client.get(
                    cfg["detail_api"] + str(row["id"]),
                    cache_key=row["notice"] + str(row.get("publishTime")),
                )
            )
            if detail.get("code") != 0 or detail["data"].get("id") != row["id"]:
                raise ValueError("Yonyou public advisory identity mismatch")
            fields = detail["data"]
            text = "\n\n".join(
                k + "\n" + clean(fields.get(k))
                for k in ["description", "versions", "solution"]
            )
            rows.append(
                {
                    "id": str(row["id"]),
                    "title": row["notice"],
                    "body": text,
                    "url": index + "#/noticeInfo?id=" + str(row["id"]),
                    "published": fields.get("publishTime"),
                }
            )
    elif mode == "uniontech":
        if data.get("status") != "success":
            raise ValueError("Uniontech public API rejected the request")
        for group in data["rows"]:
            if not isinstance(group, list):
                raise TypeError("Unexpected Uniontech advisory group")
            for row in group:
                fields = {
                    k: row.get(k)
                    for k in [
                        "utsa_id",
                        "vul_id",
                        "cwe_id",
                        "source",
                        "os",
                        "score",
                        "pub_time",
                        "arch",
                        "repair_method",
                        "os_major_version",
                        "os_minor_version",
                        "level",
                    ]
                }
                rows.append(
                    {
                        "id": row["utsa_id"],
                        "title": row["utsa_id"]
                        + " — "
                        + row["source"]
                        + " "
                        + row["vul_id"],
                        "body": json.dumps(fields, ensure_ascii=False, indent=2),
                        "url": index,
                        "published": row.get("pub_time"),
                    }
                )
    elif mode == "suse":
        for row in data["results"]:
            if row.get("category") != "security":
                continue
            rows.append(
                {
                    "id": row["announcement_id"],
                    "title": row["title"],
                    "body": json.dumps(row, ensure_ascii=False, indent=2),
                    "published": row.get("release_date"),
                    "url": urljoin(index, "announcement/" + row["path"]),
                }
            )
    elif mode == "wordpress":
        if not isinstance(data, list):
            raise ValueError("Unexpected original publisher article list")
        for row in data:
            title = clean(row["title"]["rendered"])
            if row.get("status") != "publish" or not re.search(
                cfg["match_pattern"], title
            ):
                continue
            if re.search(cfg["exclude_pattern"], title):
                continue
            rows.append(
                {
                    "id": str(row["id"]),
                    "title": title,
                    "body": title + "\n\n" + clean(row["excerpt"]["rendered"]),
                    "published": row["date_gmt"] + "Z",
                    "modified": row["modified_gmt"] + "Z",
                    "url": row["link"],
                }
            )
    elif mode == "checkpoint":
        if not isinstance(data, list):
            raise ValueError("Unexpected Check Point product advisory list")
        for row in sorted(
            data,
            key=lambda r: r.get("updated") or r.get("published") or 0,
            reverse=True,
        ):
            if row.get("enable") is not True:
                continue
            rows.append(
                {
                    "id": row["skId"],
                    "title": row["cveId"] + " — " + row["summary"],
                    "body": json.dumps(row, ensure_ascii=False, indent=2),
                    "url": row["url"],
                    "published": datetime.fromtimestamp(
                        row["published"] / 1000, timezone.utc
                    ).isoformat()
                    if row.get("published") is not None
                    else None,
                    "modified": datetime.fromtimestamp(
                        row["updated"] / 1000, timezone.utc
                    ).isoformat()
                    if row.get("updated") is not None
                    else None,
                }
            )
    elif mode == "opengauss":
        if data.get("code") != "200":
            raise ValueError(
                "openGauss public API rejected the request or returned no data"
            )
        for row in data["body"][: cfg["max_entries"]]:
            identifier = row["gaussSaNum"]
            if not re.fullmatch(r"openGauss-SA-20\d{2}-\d+", identifier):
                raise ValueError("Unexpected openGauss advisory identity")
            detail = json.loads(
                client.get(
                    cfg["detail_api"] + identifier,
                    cache_key=row["releaseDate"] + row["summary"],
                    headers=cfg.get("request_headers"),
                )
            )
            if (
                str(detail.get("errno")) != "200"
                or detail.get("body", {}).get("gaussSaNum") != identifier
            ):
                raise ValueError(
                    "openGauss advisory detail failed identity verification"
                )
            rows.append(
                {
                    "id": identifier,
                    "title": identifier + " — " + row["summary"],
                    "body": json.dumps(detail["body"], ensure_ascii=False, indent=2),
                    "url": index + "detail/?id=" + identifier,
                    "published": row["releaseDate"],
                }
            )
    elif mode == "ibm":
        grouped = {}
        for row in data["results"]["top_records"]:
            identifier = str(row["nid"])
            if not identifier.isdigit():
                raise ValueError("Unexpected IBM security bulletin identity")
            grouped.setdefault(identifier, []).append(row)
        for identifier, entries in grouped.items():
            rows.append(
                {
                    "id": identifier,
                    "title": clean(entries[0]["title"]),
                    "body": json.dumps(entries, ensure_ascii=False, indent=2),
                    "url": "https://www.ibm.com/support/pages/node/" + identifier,
                    "published": entries[0].get("field_pub_date"),
                }
            )
    return rows


def trendmicro(manifest, client):
    source = manifest["source"]
    text = client.get(source["index_url"])
    match = re.search(r"const currentClaimsKBData\s*=\s*(\[[\s\S]*?\])\s*;", text)
    if not match:
        raise ValueError("Trend Micro public advisory index data missing")
    # Parse the publisher's static data literal; never execute remote JavaScript.
    literal = re.sub(r"`([^`]*)`", lambda m: json.dumps(m[1]), match[1])
    literal = re.sub(r",\s*([}\]])", r"\1", literal)
    data = json.loads(literal)
    if not isinstance(data, list) or not data:
        raise ValueError("Trend Micro public advisory index is empty")
    rows = []
    for entry in sorted(data, key=lambda e: e["lastUpdatedDate"], reverse=True):
        identifier = entry["articlepublicnumber"]
        if not re.fullmatch(r"KA-\d+", identifier):
            raise ValueError("Unexpected Trend Micro public bulletin identity")
        rows.append(
            {
                "id": identifier,
                "title": entry["title"],
                "body": json.dumps(entry, ensure_ascii=False, indent=2),
                "url": "https://success.trendmicro.com/en-US/solution/" + identifier,
                "published": entry["firstPublishedDate"].replace("/", "-"),
                "modified": entry["lastUpdatedDate"].replace("/", "-"),
            }
        )
    return rows


def aruba(manifest, client, fetch):
    source, cfg = manifest["source"], manifest["collection"]
    index = source["data_url"]
    changes = list(csv.reader(io.StringIO(fetch(index).decode("utf-8-sig"))))
    if not changes or any(len(row) != 2 for row in changes):
        raise ValueError("Aruba CSAF changes catalog is malformed")
    rows = []
    for path, updated in sorted(changes, key=lambda r: r[1], reverse=True)[
        : cfg["max_entries"]
    ]:
        if not re.fullmatch(r"20\d{2}/[a-z0-9_-]+\.json", path):
            raise ValueError("Unexpected Aruba CSAF document path")
        url = urljoin(index, path)
        data = json.loads(client.get(url, cache_key=updated))
        doc = data["document"]
        if doc["tracking"].get("status") not in {"interim", "final"}:
            raise ValueError("Aruba advisory is not a released publication")
        rows.append(
            {
                "id": doc["tracking"]["id"],
                "title": doc["title"],
                "body": json.dumps(data, ensure_ascii=False, indent=2),
                "url": url,
                "published": doc["tracking"].get("initial_release_date"),
                "modified": updated,
            }
        )
    return rows


def intel_csaf(manifest, client, fetch):
    source, cfg = manifest["source"], manifest["collection"]
    listing = json.loads(fetch(source["data_url"]))
    if not isinstance(listing, list) or not listing:
        raise ValueError("Intel official advisory directory is empty")
    files = [
        r
        for r in listing
        if re.fullmatch(r"INTEL-SA-\d+\.JSON", r["name"]) and r.get("type") == "file"
    ]
    rows = []
    for entry in sorted(
        files, key=lambda e: int(re.search(r"\d+", e["name"])[0]), reverse=True
    )[: cfg["max_entries"]]:
        url = entry["download_url"]
        if not url.startswith(
            "https://raw.githubusercontent.com/intel/security-center/main/advisories/"
        ):
            raise ValueError("Unexpected Intel advisory download host")
        data = json.loads(client.get(url, cache_key=entry["sha"]))
        doc = data["document"]
        if doc["tracking"].get("status") not in {"interim", "final"}:
            raise ValueError("Intel advisory has not been released")
        identifier = entry["name"].removesuffix(".JSON")
        if doc["tracking"]["id"].upper() != identifier:
            raise ValueError("Intel CSAF advisory identity mismatch")
        rows.append(
            {
                "id": identifier,
                "title": doc["title"],
                "body": json.dumps(data, ensure_ascii=False, indent=2),
                "published": doc["tracking"].get("initial_release_date"),
                "modified": doc["tracking"].get("current_release_date"),
                "url": "https://www.intel.com/content/www/us/en/security-center/advisory/"
                + identifier.lower()
                + ".html",
            }
        )
    return rows


class LimitedReader:
    def __init__(self, raw, limit):
        self.raw, self.limit, self.count = raw, limit, 0

    def read(self, size=-1):
        chunk = self.raw.read(size)
        self.count += len(chunk)
        if self.count > self.limit:
            raise ValueError("AlmaLinux streaming catalog exceeds 100 MB")
        return chunk


def alma(manifest):
    import ijson

    cfg, source = manifest["collection"], manifest["source"]
    selected = {}
    with requests.get(
        source["data_url"],
        stream=True,
        timeout=(10, 90),
        headers={"User-Agent": "SecLensCollector/2.5"},
    ) as response:
        response.raise_for_status()
        response.raw.decode_content = True
        stream = LimitedReader(response.raw, 100_000_000)
        for row in ijson.items(stream, "item", use_float=True):
            if row.get("type") != "security" or row.get("status") != "final":
                continue
            identifier = row["updateinfo_id"]
            if not re.fullmatch(r"ALSA-20\d{2}:[A-Z]?\d+", identifier):
                raise ValueError("Unexpected AlmaLinux advisory identity")
            updated = (
                row.get("updated_date", {}).get("$date") or row["issued_date"]["$date"]
            )
            if identifier not in selected or updated > selected[identifier][0]:
                selected[identifier] = (updated, row)
            if len(selected) > cfg["max_entries"] * 2:
                selected = dict(
                    sorted(selected.items(), key=lambda p: p[1][0], reverse=True)[
                        : cfg["max_entries"]
                    ]
                )
    if not selected:
        raise ValueError("AlmaLinux catalog contains no final security advisories")
    rows = []
    for identifier, (updated, row) in sorted(
        selected.items(), key=lambda p: p[1][0], reverse=True
    )[: cfg["max_entries"]]:
        fields = {
            k: row.get(k)
            for k in [
                "updateinfo_id",
                "title",
                "summary",
                "description",
                "severity",
                "references",
                "solution",
            ]
        }
        packages = row.get("pkglist", {}).get("packages", [])
        fields["package_count"] = len(packages)
        fields["package_sample"] = [
            {k: p.get(k) for k in ["name", "version", "release", "arch"]}
            for p in packages[:40]
        ]
        rows.append(
            {
                "id": identifier,
                "title": row["title"],
                "url": source["index_url"],
                "body": json.dumps(fields, ensure_ascii=False, indent=2),
                "published": datetime.fromtimestamp(
                    row["issued_date"]["$date"] / 1000, timezone.utc
                ).isoformat(),
                "modified": datetime.fromtimestamp(
                    updated / 1000, timezone.utc
                ).isoformat(),
            }
        )
    return rows


def cve_program(manifest, state, fetch):
    source, cfg = manifest["source"], manifest["collection"]
    releases = json.loads(fetch(source["data_url"]))
    if not isinstance(releases, list) or not releases:
        raise ValueError("CVE Program release list is empty")
    releases = [r for r in releases if not r.get("draft") and not r.get("prerelease")]
    old = state.get("release_tag")
    pending = []
    for release in releases:
        if release["tag_name"] == old:
            break
        pending.append(release)
        if not old:
            break
    else:
        if old:
            raise ValueError(
                "CVE release backlog exceeds public release page; checkpoint retained"
            )
    if not pending:
        return None
    records = {}
    for release in reversed(pending):
        assets = [
            a
            for a in release["assets"]
            if re.fullmatch(r"20\d{2}-\d{2}-\d{2}_delta_CVEs_at_\d{4}Z\.zip", a["name"])
        ]
        if len(assets) != 1 or assets[0]["size"] > 40_000_000:
            raise ValueError("CVE delta release asset is missing or too large")
        asset = assets[0]
        if not asset["browser_download_url"].startswith(
            "https://github.com/CVEProject/cvelistV5/releases/download/"
        ):
            raise ValueError("Unexpected CVE release asset host")
        with zipfile.ZipFile(
            io.BytesIO(fetch(asset["browser_download_url"], limit=40_000_000))
        ) as archive:
            if len(archive.infolist()) > 20000:
                raise ValueError("CVE delta archive has too many members")
            if sum(e.file_size for e in archive.infolist()) > 60_000_000:
                raise ValueError("CVE delta archive expands beyond safe capacity")
            for info in archive.infolist():
                if info.is_dir() or not re.search(
                    r"(?:^|/)CVE-\d{4}-\d{4,}\.json$", info.filename
                ):
                    continue
                if info.file_size > 1_000_000:
                    raise ValueError("CVE record exceeds safe uncompressed size")
                data = json.loads(archive.read(info))
                meta = data["cveMetadata"]
                identifier = meta["cveId"]
                if (
                    not re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier)
                    or info.filename.rsplit("/", 1)[-1] != identifier + ".json"
                ):
                    raise ValueError(
                        "CVE record identity does not match archive member"
                    )
                if meta["state"] not in {"PUBLISHED", "REJECTED"}:
                    continue
                cna = data["containers"]["cna"]
                description = next(
                    (
                        x["value"]
                        for x in cna.get("descriptions", [])
                        if x.get("lang") == "en"
                    ),
                    "",
                )
                title = (
                    cna.get("title")
                    or description[:350]
                    or "CVE record " + meta["state"]
                )
                records[identifier] = {
                    "id": identifier,
                    "title": identifier + " — " + title,
                    "body": json.dumps(data, ensure_ascii=False, indent=2),
                    "published": meta.get("datePublished"),
                    "modified": meta.get("dateUpdated"),
                    "url": "https://www.cve.org/CVERecord?id=" + identifier,
                }
    rows = sorted(records.values(), key=lambda r: r["modified"] or "", reverse=True)
    if not old:
        rows = rows[: cfg["max_entries"]]
    elif len(rows) > 5000:
        raise ValueError("CVE release batch exceeds safe capacity; checkpoint retained")
    state["_pending_release_tag"] = releases[0]["tag_name"]
    return rows
