"""ABB's public ROLIE/CSAF channel, independent of legacy PDF login redirects."""

from __future__ import annotations

import hashlib
import json
import logging

from shared.delivery import load_state, push_incremental, save_state
from shared.expansion_batch_b import Client, publisher_url
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date

SLUG = "abb_security"
logger = logging.getLogger(__name__)


def collect(slug=SLUG, state=None, client=None, *, limit=None):
    state = state or {}
    client = client or Client()
    manifest, manifest_hash, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    body, _, _, _ = client.get(manifest["source"]["feed_url"], cfg["allowed_hosts"])
    feed = json.loads(body)["feed"]
    if not feed.get("entry"):
        raise ValueError("ABB public CSAF feed contains no advisories")
    previous = (
        state.get("entries", {}) if state.get("manifest_hash") == manifest_hash else {}
    )
    pending = []
    for entry in sorted(feed["entry"], key=lambda e: e["updated"], reverse=True):
        if entry["content"].get("type") != "application/json":
            raise ValueError("Unexpected ABB advisory content format")
        url = publisher_url(entry["content"]["src"], cfg["allowed_hosts"])
        revision = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()
        ).hexdigest()
        if previous.get(entry["id"]) != revision:
            pending.append((entry, url, revision))
    selected = pending[: limit or cfg["max_entries"]]
    records, revisions = [], {}
    for entry, url, revision in selected:
        body, final, _, _ = client.get(url, cfg["allowed_hosts"])
        doc = json.loads(body)
        if not doc.get("document") or not doc.get("vulnerabilities"):
            raise ValueError(
                "ABB advisory is not a populated CSAF vulnerability document"
            )
        document = doc["document"]
        published = parsed_date(document["tracking"]["initial_release_date"])
        if not published:
            raise ValueError("ABB initial release date missing")
        records.append(
            item(
                slug,
                entry["id"],
                final,
                document["title"],
                json.dumps(doc, ensure_ascii=False, indent=2),
                published,
                scope="official_csaf_document",
                extra={
                    "primary_source": True,
                    "content_type": "security-advisory",
                    "publisher": "ABB / B&R PSIRT",
                    "updated_at": entry["updated"],
                    "csaf_tracking_id": document["tracking"]["id"],
                },
            )
        )
        revisions[entry["id"]] = revision
    return {
        "items": records,
        "revisions": revisions,
        "manifest_hash": manifest_hash,
        "eligible": len(feed["entry"]),
        "backlog": len(pending) > len(selected),
    }


def run(slug=SLUG):
    state = load_state(slug)
    result = collect(slug, state)
    receipt = push_incremental(slug, result["items"], state=state)
    if state.get("manifest_hash") != result["manifest_hash"]:
        state["entries"] = {}
    state.setdefault("entries", {}).update(result["revisions"])
    state["manifest_hash"] = result["manifest_hash"]
    state["backlog"] = result["backlog"]
    save_state(slug, state)
    logger.info(
        "ABB: records=%s backlog=%s receipt=%s",
        len(result["items"]),
        result["backlog"],
        receipt,
    )
    return receipt
