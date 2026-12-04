"""CNNVD Announcement Database Collector (standalone).

Fetches vulnerability announcement information from China National Vulnerability
Database (CNNVD) warning/announcement section.

The current CNNVD web API requires an anonymous request signature. The public
frontend obtains it from ``/cnnvdweb/tourist/sign``; see
``shared/cnnvd_signing.py`` for the protocol details.

Usage:
    export SECLENS_URL="https://your-seclens-server.com"
    export SECLENS_TOKEN="your-api-token"
    python collector.py

Schedule: recommended every 1 hour (3600s)
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import requests
from bs4 import BeautifulSoup

try:
    from shared.cnnvd_signing import BASE_URL, CNNVDAPIError, CNNVDSigner
    from shared.manifest import load_manifest_for_slug
    from shared.time_helpers import now_utc_iso, parse_first
except ModuleNotFoundError:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
    from shared.cnnvd_signing import BASE_URL, CNNVDAPIError, CNNVDSigner
    from shared.manifest import load_manifest_for_slug
    from shared.time_helpers import now_utc_iso, parse_first

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SECLENS_URL = os.environ.get("SECLENS_URL", "").rstrip("/")
SECLENS_TOKEN = os.environ.get("SECLENS_TOKEN", "")

SOURCE_SLUG = "cnnvd_announcement"
LIST_API_PATH = "/cnnvdweb/homePage/vulWarnList"
DETAIL_API_PATH = "/cnnvdweb/homePage/vulWarnDetail"
DETAIL_PAGE_URL = BASE_URL + "/frontend/warnDetail?id={warn_id}"
USER_AGENT = "SeclensCollector/2.0 (cnnvd_announcement)"
REQUEST_TIMEOUT = 30
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}")
MANIFEST, MANIFEST_HASH, MANIFEST_VERSION = load_manifest_for_slug(SOURCE_SLUG)

DEFAULT_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    "Origin": BASE_URL,
    "Referer": BASE_URL + "/frontend/warn",
    "User-Agent": USER_AGENT,
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(SOURCE_SLUG)


# ---------------------------------------------------------------------------
# Fetch Parameters
# ---------------------------------------------------------------------------


@dataclass
class FetchParams:
    """Parameters for fetching CNNVD announcement data."""

    page_index: int = 1
    page_size: int = 20
    keyword: str = ""
    report_type: int = 1
    begin_time: str = ""
    end_time: str = ""
    date_type: str = ""


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------


def html_to_text(value: str | None) -> str:
    """Convert an API HTML fragment to trimmed plain text."""
    if not value:
        return ""
    if "<" not in value:
        return value.strip()
    return BeautifulSoup(value, "html.parser").get_text(" ", strip=True).strip()


def build_body_text(detail: dict | None, item: dict) -> str:
    """Merge the available announcement fields into readable plain text."""
    detail = detail or {}
    content = html_to_text(detail.get("content") or detail.get("contentStr"))
    if not content:
        content = html_to_text(item.get("content") or item.get("contentStr"))

    technical = html_to_text(detail.get("technicalDetail"))
    fixes = html_to_text(detail.get("fixes"))
    detection = html_to_text(detail.get("detectionRule"))
    poc = html_to_text(detail.get("pocContent"))

    sections: list[str] = []
    if content:
        sections.append(content)
    if technical and technical != content:
        sections.append("技术分析：\n" + technical)
    if poc:
        sections.append("PoC：\n" + poc)
    if fixes:
        sections.append("修补措施：\n" + fixes)
    if detection:
        sections.append("检测规则：\n" + detection)
    return "\n\n".join(sections)


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------


class CNNVDAnnouncementCollector:
    """Fetch and normalize CNNVD announcement data."""

    def __init__(self, session: requests.Session | None = None) -> None:
        self.session = session or requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self.signer = CNNVDSigner(self.session, timeout=REQUEST_TIMEOUT)
        self.cache_file = Path(__file__).parent / ".cursor"
        self._last_stats: dict[str, int] = {
            "items_processed": 0,
            "items_skipped_cache": 0,
            "items_created": 0,
        }

    def _load_cache(self) -> set:
        """Load processed announcement IDs from the cursor file."""
        if self.cache_file.exists():
            try:
                with open(self.cache_file, encoding="utf-8") as f:
                    data = json.load(f)
                    return set(data.get("warn_ids", []))
            except (json.JSONDecodeError, KeyError):
                return set()
        return set()

    def _save_cache(self, warn_ids: set) -> None:
        """Atomically save acknowledged IDs without truncating the old cursor."""
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.cache_file.parent,
                prefix=f".{self.cache_file.name}.",
                delete=False,
            ) as stream:
                temporary = Path(stream.name)
                json.dump({"warn_ids": sorted(warn_ids)}, stream, ensure_ascii=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.cache_file)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def _is_processed(self, warn_id: str | None) -> bool:
        if not warn_id:
            return False
        return warn_id in self._load_cache()

    def mark_processed(self, warn_ids: Sequence[str]) -> None:
        """Record announcement IDs as delivered. Call only after ingest success."""
        cache = self._load_cache()
        cache.update(warn_id for warn_id in warn_ids if warn_id)
        if cache:
            self._save_cache(cache)

    def fetch_list(self, params: FetchParams) -> Sequence[dict]:
        """Fetch announcement list from CNNVD."""
        payload = {
            "pageIndex": params.page_index,
            "pageSize": params.page_size,
            "keyword": params.keyword,
            "reportType": params.report_type,
            "beginTime": params.begin_time,
            "endTime": params.end_time,
            "dateType": params.date_type,
            "begin": None,
            "end": None,
        }

        try:
            body = self.signer.post_json(LIST_API_PATH, payload)
        except CNNVDAPIError as exc:
            raise RuntimeError(f"CNNVD announcement list failed: {exc}") from exc

        data = body.get("data")
        if not data:
            return []

        records = data.get("records", [])
        if not isinstance(records, list):
            return []

        return records

    def fetch_detail(self, warn_id: str) -> dict | None:
        """Fetch announcement detail. Returns None when the detail call fails."""
        try:
            body = self.signer.post_form(DETAIL_API_PATH, {"warnId": warn_id})
        except (CNNVDAPIError, requests.RequestException) as exc:
            logger.warning("Failed to fetch announcement detail %s: %s", warn_id, exc)
            return None

        data = body.get("data")
        return data if isinstance(data, dict) else None

    def normalize(self, item: dict) -> dict | None:
        """Normalize announcement data to a bulletin dict.

        Returns None for items already recorded in the cursor. The cursor is
        advanced by ``mark_processed`` only after the server acknowledges the
        ingest, so a failed push cannot permanently skip an item.
        """
        fetched_at = now_utc_iso()

        warn_id = item.get("id") or item.get("warnId")
        warn_name = item.get("warnName", "")
        publish_time = item.get("publishTime")

        if not warn_id:
            logger.warning("Skipping CNNVD announcement without id: %r", warn_name)
            return None
        if self._is_processed(warn_id):
            return None

        detail_data = self.fetch_detail(warn_id) if warn_id else None
        body_text = build_body_text(detail_data, item)

        detail_publish_time = (detail_data or {}).get("publishTime")
        published_at = parse_first(
            [
                (detail_publish_time, "detail.publishTime"),
                (publish_time, "item.publishTime"),
            ],
            default_tz="Asia/Shanghai",
        )

        plain_content = html_to_text(
            (detail_data or {}).get("content") or item.get("content")
        )
        summary = (plain_content or html_to_text(warn_name))[:200]

        labels = ["cnnvd", "cnnvd_announcement"]
        cves = set(CVE_PATTERN.findall(warn_name or ""))
        cves.update(CVE_PATTERN.findall(body_text or ""))
        labels.extend(f"cve:{cve}" for cve in sorted(cves))

        topics = ["official_bulletin", "vulnerability_alert", "cnnvd_announcement"]

        extra: dict[str, object] = {
            "warn_id": warn_id,
            "warn_name": warn_name,
            "publish_time": publish_time,
            "views": item.get("viewsNum"),
            "detail_fetched": detail_data is not None,
        }
        if detail_data:
            extra["detail_field_lengths"] = {
                field: len(str(detail_data.get(field) or ""))
                for field in (
                    "content",
                    "technicalDetail",
                    "pocContent",
                    "fixes",
                    "detectionRule",
                )
            }

        raw = {"list": dict(item)}
        if detail_data:
            raw["detail"] = detail_data

        return {
            "source": {
                "source_slug": SOURCE_SLUG,
                "external_id": warn_id,
                "origin_url": DETAIL_PAGE_URL.format(warn_id=warn_id),
                "manifest": MANIFEST,
                "manifest_hash": MANIFEST_HASH,
                "manifest_version": MANIFEST_VERSION,
            },
            "content": {
                "title": warn_name,
                "summary": summary if summary else warn_name[:200],
                "body_text": body_text,
                "published_at": published_at,
                "language": "zh-CN",
            },
            "severity": "info",
            "fetched_at": fetched_at,
            "labels": labels,
            "topics": topics,
            "extra": extra,
            "raw": raw,
        }

    def collect(self, params: FetchParams | None = None) -> list[dict]:
        """Collect and normalize CNNVD announcement data.

        The cursor is intentionally not advanced here: delivery must confirm
        success first via ``mark_processed``.
        """
        params = params or FetchParams()
        items = self.fetch_list(params)
        bulletins: list[dict] = []
        total_processed = 0
        skipped_from_cache = 0

        for item in items:
            total_processed += 1
            bulletin = self.normalize(item)
            if bulletin is None:
                skipped_from_cache += 1
                continue
            bulletins.append(bulletin)

        self._last_stats = {
            "items_processed": total_processed,
            "items_skipped_cache": skipped_from_cache,
            "items_created": len(bulletins),
        }
        return bulletins


# ---------------------------------------------------------------------------
# Push
# ---------------------------------------------------------------------------


def push_to_seclens(bulletins: list[dict]) -> dict:
    """Submit bulletins to the SecLens Ingest API."""
    endpoint = f"{SECLENS_URL}/v1/ingest/bulletins"
    logger.info("Pushing %d bulletins to %s", len(bulletins), endpoint)

    resp = requests.post(
        endpoint,
        json=bulletins,
        headers={
            "Authorization": f"Bearer {SECLENS_TOKEN}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        timeout=REQUEST_TIMEOUT,
    )
    resp.raise_for_status()
    result = resp.json()
    logger.info(
        "Server response: accepted=%s, duplicates=%s",
        result.get("accepted"),
        result.get("duplicates"),
    )

    acknowledged = int(result.get("accepted", 0)) + int(result.get("duplicates", 0))
    if acknowledged != len(bulletins):
        raise RuntimeError(
            f"Incomplete ingest acknowledgement: sent {len(bulletins)}, acknowledged {acknowledged}"
        )
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    if not SECLENS_URL:
        logger.error("SECLENS_URL environment variable is required")
        sys.exit(1)
    if not SECLENS_TOKEN:
        logger.error("SECLENS_TOKEN environment variable is required")
        sys.exit(1)

    collector = CNNVDAnnouncementCollector()
    bulletins = collector.collect()

    if not bulletins:
        logger.info("No items to push")
        return

    result = push_to_seclens(bulletins)
    collector.mark_processed(
        [bulletin["source"]["external_id"] for bulletin in bulletins]
    )
    logger.info(
        "Done: fetched=%d accepted=%s duplicates=%s",
        len(bulletins),
        result.get("accepted", 0),
        result.get("duplicates", 0),
    )


if __name__ == "__main__":
    main()
