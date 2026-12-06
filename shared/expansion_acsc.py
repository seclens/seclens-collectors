"""ASD/ACSC's explicitly linked official GitHub policy publication mirrors.

This channel collects complete publisher release notes, not the full OSCAL
catalog and not the still-unreachable cyber.gov.au alerts/advisories channel.
"""

from __future__ import annotations

import json
import logging
from urllib.parse import urlsplit

from shared.delivery import load_state, push_incremental, save_state
from shared.manifest import load_manifest_for_slug
from shared.official_pages import item, parsed_date
from shared.vendor_research import PublisherClient, validate_url

logger = logging.getLogger(__name__)

SLUG = "acsc_security_publications"
REPOSITORIES = ("ism-oscal", "e4eit-oscal")
OWNER = "AustralianCyberSecurityCentre"


def normalize_release(repo, release):
    if repo not in REPOSITORIES:
        raise ValueError("Unconfigured ACSC publication repository")
    if release.get("draft"):
        return None
    url = validate_url(release["html_url"], ["github.com"])
    expected = f"/{OWNER}/{repo}/releases/tag/"
    if not urlsplit(url).path.startswith(expected):
        raise ValueError("Release is outside the official ACSC repository")
    published = parsed_date(release.get("published_at") or "")
    if not published:
        raise ValueError("Official release publication date is missing")
    body = release.get("body") or ""
    if len(body.strip()) < 40 or len(body) > 100_000:
        raise ValueError("Official release notes are empty or exceed size limit")
    label = "ISM" if repo == "ism-oscal" else "E4EIT"
    return item(
        SLUG,
        f"{repo}:{release['id']}",
        url,
        f"ASD / ACSC {label} {release.get('name') or release['tag_name']}",
        body,
        published,
        scope="official_security_standard_release_notes",
        extra={
            "primary_source": True,
            "publisher": "Australian Signals Directorate / ACSC",
            "repository": f"{OWNER}/{repo}",
            "release_tag": release["tag_name"],
            "publisher_updated_at": release.get("updated_at"),
            "prerelease": bool(release.get("prerelease")),
            "official_mirror_reference": (
                "https://www.cyber.gov.au/ism/oscal"
                if repo == "ism-oscal"
                else "https://www.cyber.gov.au/e4eit/oscal"
            ),
            "coverage_status": "extra_policy_channel",
            "original_alert_channel_status": "blocked_network_timeout",
            "full_oscal_catalog_included": False,
            "body_format": "publisher_markdown",
        },
    )


def collect(slug=SLUG, state=None, client=None, *, limit=None):
    if slug != SLUG:
        raise ValueError("This adapter only collects official ACSC publications")
    manifest, _, _ = load_manifest_for_slug(slug)
    cfg = manifest["collection"]
    client = client or PublisherClient()
    result = []
    for repo in REPOSITORIES:
        url = f"https://api.github.com/repos/{OWNER}/{repo}/releases?per_page=10"
        body, final, _, status = client.get(
            url, cfg["allowed_hosts"], headers={"Accept": "application/vnd.github+json"}
        )
        validate_url(final, cfg["allowed_hosts"])
        if status != 200:
            raise ValueError("Official ACSC repository request failed")
        releases = json.loads(body)
        if not isinstance(releases, list) or not releases:
            raise ValueError("Official ACSC release catalog is empty or invalid")
        for release in releases:
            if record := normalize_release(repo, release):
                result.append(record)
    if not result:
        raise ValueError("No original ACSC release notes were verified")
    result.sort(key=lambda row: row["content"]["published_at"], reverse=True)
    return {"items": result[:limit] if limit else result}


def run(slug=SLUG):
    logging.basicConfig(level=logging.INFO)
    records = collect(slug)["items"]
    state = load_state(slug)
    result = push_incremental(slug, records, state=state)
    save_state(slug, state)
    logger.info("%s: publications=%s delivery=%s", slug, len(records), result)
    return result
