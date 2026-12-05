"""Public repository advisories and vendor-maintained curl security records."""

from __future__ import annotations

import json
import logging

import requests

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import now_utc_iso, parse_datetime


def envelope(
    slug,
    identifier,
    url,
    title,
    body,
    published,
    *,
    extra=None,
    severity=None,
    labels=None,
    topics=None,
):
    manifest, digest, version = load_manifest_for_slug(slug)
    if not identifier or not title or not body:
        raise ValueError("Security record is missing identity or content")
    return {
        "source": {
            "source_slug": slug,
            "external_id": identifier,
            "origin_url": url,
            "manifest": manifest,
            "manifest_hash": digest,
            "manifest_version": version,
        },
        "content": {
            "title": title[:500],
            "summary": body[:1000],
            "body_text": body,
            "published_at": parse_datetime(published),
            "language": "en",
        },
        "severity": severity,
        "labels": ["official-source"] + (labels or []),
        "topics": topics or ["security-advisory", "vulnerability"],
        "extra": extra or {},
        "fetched_at": now_utc_iso(),
    }


def normalize_github(slug, row):
    if row.get("state") != "published":
        raise ValueError("Expected a published repository security advisory")
    cve = row.get("cve_id")
    return envelope(
        slug,
        row["ghsa_id"],
        row["html_url"],
        row["summary"],
        row.get("description") or row["summary"],
        row["published_at"],
        severity=row.get("severity"),
        labels=["open-source", "ghsa:" + row["ghsa_id"]]
        + (["cve:" + cve] if cve else []),
        extra={
            "cve_id": cve,
            "ghsa_id": row["ghsa_id"],
            "updated_at": row["updated_at"],
            "withdrawn_at": row.get("withdrawn_at"),
            "affected": row.get("vulnerabilities", []),
            "cvss": row.get("cvss_severities") or row.get("cvss"),
            "cwe_ids": row.get("cwe_ids", []),
        },
    )


def run_github(slug):
    logging.basicConfig(level=logging.INFO)
    manifest, _, _ = load_manifest_for_slug(slug)
    state = load_state(slug)
    headers = {
        "User-Agent": "SecLensCollector/2.2",
        "Accept": "application/vnd.github+json",
    }
    if state.get("etag"):
        headers["If-None-Match"] = state["etag"]
    base = manifest["source"]["api_url"]
    params = {
        "sort": "updated",
        "direction": "desc",
        "state": "published",
        "per_page": 100 if state.get("updated_through") else 20,
    }
    rows = []
    first_etag = None
    for page in range(1, 6):
        response = requests.get(
            base, params={**params, "page": page}, headers=headers, timeout=30
        )
        if response.status_code == 304 and page == 1:
            logging.info("%s: unchanged", slug)
            return
        # In particular, rate limiting is a visible failure, never an empty success.
        response.raise_for_status()
        if len(response.content) > 10_000_000:
            raise ValueError("Repository advisory page exceeds 10 MB")
        batch = response.json()
        if not isinstance(batch, list):
            raise ValueError("Unexpected repository advisory response")
        if page == 1:
            first_etag = response.headers.get("ETag")
        rows.extend(batch)
        if (
            not state.get("updated_through")
            or any(r["updated_at"] <= state["updated_through"] for r in batch)
            or not response.links.get("next")
        ):
            break
        headers.pop("If-None-Match", None)
    else:
        raise RuntimeError("Repository backlog exceeds five pages; checkpoint retained")
    if not rows and not state.get("updated_through"):
        raise ValueError("Unverified empty repository advisory channel")
    # Older entries only establish the overlap boundary, not a recurring history replay.
    pending = [
        r
        for r in rows
        if not state.get("updated_through")
        or r["updated_at"] >= state["updated_through"]
    ]
    items = [normalize_github(slug, r) for r in pending]
    result = push_incremental(slug, items, state=state)
    if rows:
        state["updated_through"] = max(r["updated_at"] for r in rows)
    state["etag"] = first_etag
    # Retain the boundary records for equal-timestamp updates, with bounded history.
    live = {r["ghsa_id"] for r in rows}
    state["records"] = {k: v for k, v in state.get("records", {}).items() if k in live}
    save_state(slug, state)
    logging.info("%s: records=%s result=%s", slug, len(items), result)


def normalize_curl(row):
    info = row["database_specific"]
    body = row.get("details") or row["summary"]
    body += "\n\nAffected versions and fixes:\n" + json.dumps(
        row.get("affected", []), ensure_ascii=False
    )
    return envelope(
        "curl_security",
        row["id"],
        info["www"],
        row["summary"],
        body,
        row.get("published"),
        severity=info.get("severity", "").lower() or None,
        labels=["open-source", "product:curl"]
        + ["cve:" + c for c in row.get("aliases", [])],
        extra={
            "affected": row.get("affected", []),
            "modified": row.get("modified"),
            "cwe": info.get("CWE"),
            "aliases": row.get("aliases", []),
        },
    )


def run_curl():
    logging.basicConfig(level=logging.INFO)
    response = requests.get(
        "https://curl.se/docs/vuln.json",
        timeout=30,
        headers={"User-Agent": "SecLensCollector/2.2"},
    )
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list) or not rows:
        raise ValueError("Unexpected empty curl vulnerability catalog")
    result = push_incremental("curl_security", [normalize_curl(r) for r in rows])
    logging.info("curl_security: catalog=%s result=%s", len(rows), result)
