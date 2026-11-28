"""Consume the official OSV modified-record index with a durable cursor."""

from __future__ import annotations

import csv
import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.time_helpers import now_utc_iso, parse_datetime

SLUG = "osv_vulnerabilities"
INDEX_URL = "https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv"
BASE_URL = "https://storage.googleapis.com/osv-vulnerabilities/"


def changed_records(lines, cursor: tuple[str, str], ecosystems: set[str] | None = None) -> list[tuple[str, str]]:
    records = set()
    for row in csv.reader(lines):
        if len(row) != 2:
            raise ValueError("Unexpected OSV index row")
        timestamp = parse_datetime(row[0])
        if timestamp is None:
            raise ValueError("Invalid OSV modification time")
        key = (timestamp, row[1])
        if timestamp < cursor[0]:
            break  # Official index is ordered newest first.
        if ecosystems is not None and row[1].split("/", 1)[0] not in ecosystems:
            continue
        if key > cursor:
            records.add(key)
        if len(records) > 10000:
            raise RuntimeError(
                "OSV backlog exceeds safety limit; narrow the initial lookback"
            )
    return sorted(records)


def normalize(record: dict) -> dict:
    manifest, digest, version = load_manifest_for_slug(SLUG)
    identifier = record["id"]
    if len(identifier) > 512:
        raise ValueError("OSV identifier too long")
    return {
        "source": {
            "source_slug": SLUG,
            "external_id": identifier,
            "origin_url": "https://osv.dev/vulnerability/" + quote(identifier, safe=""),
            "manifest": manifest,
            "manifest_hash": digest,
            "manifest_version": version,
        },
        "content": {
            "title": (record.get("summary") or identifier)[:500],
            "summary": (record.get("details") or "")[:20000],
            "published_at": parse_datetime(record.get("published")),
            "language": "en",
        },
        "labels": ["open-source", "osv"],
        "topics": ["vulnerability"],
        "fetched_at": now_utc_iso(),
        "extra": {
            "aliases": record.get("aliases", []),
            "affected": record.get("affected", []),
            "modified": record.get("modified"),
            "withdrawn": record.get("withdrawn"),
        },
    }


def main():
    logging.basicConfig(level=logging.INFO)
    state = load_state(SLUG)
    initial = (
        datetime.now(timezone.utc)
        - timedelta(hours=int(os.environ.get("OSV_INITIAL_LOOKBACK_HOURS", "24")))
    ).isoformat()
    cursor = tuple(state.get("cursor", [initial, ""]))
    headers = {"User-Agent": "SecLensCollector/2.1 (osv_vulnerabilities)"}
    with requests.get(INDEX_URL, headers=headers, stream=True, timeout=30) as response:
        response.raise_for_status()
        response.encoding = "utf-8"
        ecosystems = set(os.environ.get("OSV_ECOSYSTEMS", "PyPI,npm,Go,Maven").split(","))
        records = changed_records(response.iter_lines(decode_unicode=True), cursor, ecosystems)
    limit = max(1, min(500, int(os.environ.get("OSV_MAX_RECORDS", "100"))))
    with requests.Session() as session:
        for timestamp, path in records[:limit]:
            if path.startswith("/") or ".." in path.split("/"):
                raise ValueError("Invalid OSV object path")
            response = session.get(
                BASE_URL + quote(path, safe="/") + ".json", headers=headers, timeout=30
            )
            response.raise_for_status()
            item = normalize(response.json())
            result = push_incremental(SLUG, [item], state=state, session=session)
            state["cursor"] = [timestamp, path]
            # Cursor already establishes history; keep record hashes bounded.
            state["records"] = {
                item["source"]["external_id"]: state["records"][
                    item["source"]["external_id"]
                ]
            }
            save_state(SLUG, state)
            logging.info("OSV %s: %s", item["source"]["external_id"], result)
    logging.info("OSV changed=%s processed=%s", len(records), min(len(records), limit))


if __name__ == "__main__":
    main()
