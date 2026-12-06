"""NVD last-modified windows; acknowledge a complete window before advancing."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone

import requests

from shared.advisory_collector import envelope
from shared.delivery import load_state, push_incremental, save_state

SLUG = "nvd_vulnerabilities"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_LIMIT = 2000
MAX_WINDOW_PROBES = 16
logger = logging.getLogger(__name__)


def utc(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def nvd_time(value):
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "")
    )


def cpe_products(value):
    products = set()
    if isinstance(value, dict):
        if value.get("vulnerable") and value.get("criteria", "").startswith("cpe:2.3:"):
            parts = value["criteria"].split(":")
            if len(parts) >= 5:
                products.add((parts[3], parts[4]))
        for child in value.values():
            products.update(cpe_products(child))
    elif isinstance(value, list):
        for child in value:
            products.update(cpe_products(child))
    return products


def normalize(row):
    cve = row["cve"]
    description = next(
        (d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"),
        cve["id"],
    )
    products = sorted(cpe_products(cve.get("configurations", [])))
    metrics = cve.get("metrics", {})
    metric = next(
        (
            entries[0]
            for key in [
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ]
            if (entries := metrics.get(key))
        ),
        {},
    )
    severity = metric.get("cvssData", {}).get("baseSeverity") or metric.get(
        "baseSeverity"
    )
    references = cve.get("references", [])
    body = description + "\n\nReferences:\n" + "\n".join(r["url"] for r in references)
    body += "\n\nAffected CPE configurations:\n" + json.dumps(
        cve.get("configurations", []), ensure_ascii=False
    )
    return envelope(
        SLUG,
        cve["id"],
        "https://nvd.nist.gov/vuln/detail/" + cve["id"],
        cve["id"] + ": " + description,
        body,
        cve["published"] + "Z",
        severity=severity.lower() if severity else None,
        labels=["cve:" + cve["id"], "nvd"]
        + sorted({("vendor:" + vendor)[:100] for vendor, _ in products})[:30]
        + sorted({("product:" + product)[:100] for _, product in products})[:30],
        extra={
            "last_modified": cve["lastModified"],
            "vulnerability_status": cve.get("vulnStatus"),
            "metrics": metrics,
            "weaknesses": cve.get("weaknesses", []),
            "products": [
                {"vendor": vendor, "product": product} for vendor, product in products
            ],
            "configurations": cve.get("configurations", []),
            "references": references,
        },
    )


def run():
    logging.basicConfig(level=logging.INFO)
    state = load_state(SLUG)
    # Delay for index propagation; each completed window is overlapped next time.
    available = datetime.now(timezone.utc) - timedelta(minutes=5)
    committed = (
        utc(state["modified_through"])
        if state.get("modified_through")
        else available - timedelta(hours=1)
    )
    start = committed - timedelta(minutes=5)
    end = min(available, committed + timedelta(hours=6))
    if end <= committed:
        logger.info("NVD: no new indexing window")
        return
    last_request = None
    for _ in range(MAX_WINDOW_PROBES):
        if last_request is not None:
            time.sleep(max(0, 6.2 - (time.monotonic() - last_request)))
        last_request = time.monotonic()
        response = requests.get(
            API,
            params={
                "lastModStartDate": nvd_time(start),
                "lastModEndDate": nvd_time(end),
                "resultsPerPage": PAGE_LIMIT,
                "startIndex": 0,
            },
            headers={"User-Agent": "SecLensCollector/2.2 (NVD)"},
            timeout=45,
        )
        response.raise_for_status()
        data = response.json()
        total = data["totalResults"]
        if total <= PAGE_LIMIT:
            rows = data["vulnerabilities"]
            if (
                data["startIndex"] != 0
                or len(rows) != total
                or len({r["cve"]["id"] for r in rows}) != total
            ):
                raise RuntimeError("Incomplete NVD window; watermark retained")
            break
        # Split the time interval instead of skipping truncated pages. There is
        # never a page-offset cursor against a changing last-modified index.
        # Keep the complete overlap while shrinking only the new time range.
        # Halving relative to start can move end behind the committed watermark
        # before even checking a small, valid forward window.
        end = committed + (end - committed) / 2
        if end <= committed:
            raise RuntimeError("NVD overlap exceeds capacity; watermark retained")
    else:
        raise RuntimeError("NVD window remains too large; watermark retained")
    items = [normalize(row) for row in rows]
    result = push_incremental(SLUG, items, state=state)
    state["modified_through"] = end.isoformat()
    live = {item["source"]["external_id"] for item in items}
    state["records"] = {k: v for k, v in state.get("records", {}).items() if k in live}
    state["last_window"] = {
        "start": start.isoformat(),
        "end": end.isoformat(),
        "count": len(rows),
    }
    save_state(SLUG, state)
    logger.info("NVD: window=%s result=%s", state["last_window"], result)
