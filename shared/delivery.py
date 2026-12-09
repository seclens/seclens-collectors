"""Incremental delivery checkpoints, committed only after server acknowledgement."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]


def load_state(slug: str) -> dict:
    path = ROOT / ".state" / f"{slug}.json"
    if not path.exists():
        return {}
    # Corrupt state is an operational error, not permission to replay everything.
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(slug: str, state: dict) -> None:
    path = ROOT / ".state" / f"{slug}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(
        json.dumps(state, ensure_ascii=False, sort_keys=True), encoding="utf-8"
    )
    temp.replace(path)


def fingerprint(item: dict) -> str:
    stable = {k: v for k, v in item.items() if k != "fetched_at"}
    return hashlib.sha256(
        json.dumps(stable, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def push_incremental(
    slug: str,
    items: list[dict],
    *,
    state: dict | None = None,
    session=None,
    batch_size: int = 50,
) -> dict:
    state = load_state(slug) if state is None else state
    seen = state.setdefault("records", {})
    pending = [
        (item, fingerprint(item))
        for item in items
        if seen.get(item["source"]["external_id"]) != fingerprint(item)
    ]
    url = os.environ.get("SECLENS_URL", "").rstrip("/")
    token = os.environ.get("SECLENS_TOKEN", "")
    if not url or not token:
        raise RuntimeError("SECLENS_URL and SECLENS_TOKEN are required")
    session = session or requests
    accepted = duplicates = 0
    for offset in range(0, len(pending), batch_size):
        batch = pending[offset : offset + batch_size]
        for attempt in range(3):
            response = None
            try:
                response = session.post(
                    url + "/v1/ingest/bulletins",
                    json=[x[0] for x in batch],
                    headers={
                        "Authorization": "Bearer " + token,
                        "User-Agent": f"SecLensCollector/2.1 ({slug})",
                    },
                    timeout=45,
                )
                response.raise_for_status()
                break
            except requests.RequestException:
                status = response.status_code if response is not None else 0
                if attempt == 2 or (400 <= status < 500 and status != 429):
                    raise
                retry_after = (
                    response.headers.get("Retry-After", "")
                    if response is not None
                    else ""
                )
                delay = (
                    min(60, int(retry_after)) if retry_after.isdigit() else 2**attempt
                )
                time.sleep(delay)
        result = response.json()
        # A malformed or partial acknowledgement must not advance the checkpoint.
        batch_accepted = result.get("accepted") if isinstance(result, dict) else None
        batch_duplicates = (
            result.get("duplicates") if isinstance(result, dict) else None
        )
        if any(
            type(count) is not int or count < 0
            for count in (batch_accepted, batch_duplicates)
        ):
            raise RuntimeError("Invalid ingest acknowledgement")
        if batch_accepted + batch_duplicates != len(batch):
            raise RuntimeError("Incomplete ingest acknowledgement")
        accepted += batch_accepted
        duplicates += batch_duplicates
        for item, digest in batch:
            seen[item["source"]["external_id"]] = digest
        save_state(slug, state)
    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "unchanged": len(items) - len(pending),
    }
