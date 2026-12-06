import copy
import json
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import expansion_batch_c as batch
from shared.manifest import load_manifest_for_slug

SLUG = "rails_security_announcements"


def xml(ids):
    return (
        "<rss><channel>"
        + "".join(
            "<item><guid>"
            + key
            + "</guid><title>CVE-2026-12345 disclosure "
            + key
            + "</title><link>https://discuss.rubyonrails.org/t/"
            + key
            + "/</link><pubDate>Tue, 01 Dec 2026 00:00:00 GMT</pubDate>"
            + "<description>Maintainer disclosure with affected versions and specific remediation instructions.</description></item>"
            for key in ids
        )
        + "</channel></rss>"
    ).encode()


class Client:
    def __init__(self, body):
        self.body = body

    def get(self, url, hosts, **kwargs):
        return self.body, url, {}, 200


def test_publisher_identity_not_cve_preserves_multiple_disclosures():
    result = batch.collect(SLUG, client=Client(xml(["one", "two"])))
    assert len(result["items"]) == 2
    assert {row["source"]["external_id"] for row in result["items"]} == {"one", "two"}
    assert all(
        row["content"]["published_at"].startswith("2026-12-01")
        for row in result["items"]
    )
    assert all(
        row["extra"]["content_scope"] == "official_publisher_feed_content"
        for row in result["items"]
    )


def test_feed_backlog_drains_beyond_initial_batch(monkeypatch):
    manifest, checksum, version = load_manifest_for_slug(SLUG)
    manifest = copy.deepcopy(manifest)
    manifest["collection"]["max_entries"] = 1
    monkeypatch.setattr(
        batch, "load_manifest_for_slug", lambda _: (manifest, checksum, version)
    )
    first = batch.collect(SLUG, client=Client(xml(["one", "two"])))
    state = {"manifest_hash": checksum, "entries": first["revisions"]}
    second = batch.collect(SLUG, state, client=Client(xml(["one", "two"])))
    assert first["backlog"] is True and second["backlog"] is False
    assert (
        first["items"][0]["source"]["external_id"]
        != second["items"][0]["source"]["external_id"]
    )


def test_partial_ack_never_advances_publisher_checkpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    monkeypatch.setattr(batch, "PublisherClient", lambda: Client(xml(["one", "two"])))
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 1, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        batch.run(SLUG)
    assert not (tmp_path / ".state" / (SLUG + ".json")).exists()


def test_complete_ack_then_restart_sends_no_duplicate_publications(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    monkeypatch.setattr(batch, "PublisherClient", lambda: Client(xml(["one", "two"])))
    posts = []

    def post(*a, **kwargs):
        posts.extend(kwargs["json"])
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": len(kwargs["json"]), "duplicates": 0},
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    batch.run(SLUG)
    batch.run(SLUG)
    assert len(posts) == 2
    saved = json.loads((tmp_path / ".state" / (SLUG + ".json")).read_text())
    assert set(saved["entries"]) == {"one", "two"}


def test_feed_cannot_redirect_publication_to_foreign_publisher():
    manifest, _, _ = load_manifest_for_slug(SLUG)
    with pytest.raises(ValueError, match="outside"):
        batch.feed_entries(
            xml(["one"]).replace(b"discuss.rubyonrails.org", b"attacker.test"),
            manifest["source"]["data_url"],
            manifest["collection"],
        )


def test_empty_maintainer_advisory_api_is_not_claimed_verified():
    with pytest.raises(ValueError, match="empty channel"):
        batch.github_entries(b"[]", {"allowed_hosts": ["github.com"]})


def test_unpublished_advisory_is_rejected():
    with pytest.raises(ValueError, match="unpublished"):
        batch.github_entries(b'[{"state":"draft"}]', {"allowed_hosts": ["github.com"]})


def test_openssh_short_html_does_not_merge_neighbor_advisories():
    body = b"<ul><li><p><b>February 18, 2025</b><br>ssh client.<br>Issue A.<br>Original client vulnerability with detailed remediation.<li><p><b>February 18, 2025</b><br>sshd server.<br>Issue B.<br>Original server vulnerability with separate remediation.</ul>"
    rows = batch.openssh_entries(body, "https://www.openssh.org/security.html", {})
    assert len(rows) == 2 and rows[0]["id"] != rows[1]["id"]
    assert "Issue B" not in rows[0]["body"]


def test_openbsd_security_only_and_stable_anchor_identity():
    body = b'<ul><li id="p001_fix"><strong>001: RELIABILITY FIX: October 26, 2025</strong>Reliability only.<li id="p002_sec"><strong>002: SECURITY FIX: October 28, 2025</strong>Security repair with affected software, impact and patch instructions.</ul>'
    rows = batch.openbsd_entries(body, "https://www.openbsd.org/errata78.html", {})
    assert len(rows) == 1
    assert rows[0]["id"].endswith("#p002_sec")
    assert rows[0]["published_at"].startswith("2025-10-28")


def test_missing_publisher_date_does_not_become_fetch_date():
    manifest, _, _ = load_manifest_for_slug(SLUG)
    with pytest.raises(ValueError, match="date missing"):
        batch.source_record(
            SLUG,
            manifest,
            {
                "id": "one",
                "url": "https://discuss.rubyonrails.org/t/one/",
                "title": "One",
                "body": "Original maintainer security disclosure with affected versions and mitigation.",
            },
        )


def test_go_published_date_is_not_replaced_by_index_modified_date():
    index = [{"id": "GO-2026-0001", "modified": "2026-12-01T00:00:00Z"}]
    record = {
        "id": "GO-2026-0001",
        "summary": "Original Go vulnerability",
        "details": "Full maintainer disclosure and fixed package versions.",
        "published": "2026-01-02T00:00:00Z",
        "modified": "2026-12-01T00:00:00Z",
        "affected": [],
    }

    class GoClient:
        def get(self, url, hosts, **kwargs):
            return (
                json.dumps(index if url.endswith("vulns.json") else record).encode(),
                url,
                {},
                200,
            )

    result = batch.collect("go_vulnerability_database", client=GoClient())
    item = result["items"][0]
    assert item["content"]["published_at"].startswith("2026-01-02")
    assert item["extra"]["modified"].startswith("2026-12-01")


def test_php_atom_enclosure_hash_is_not_used_as_announcement_url():
    body = b"""<feed xmlns="http://www.w3.org/2005/Atom" xmlns:php="http://php.net/ns/releases">
    <entry><id>http://php.net/releases/8_2_36.php</id><title>PHP 8.2.36</title>
    <published>2026-11-19T00:00:00Z</published><php:tag>security</php:tag>
    <link rel="enclosure" href="/distributions/php.tar.gz"><php:sha256>archivehash</php:sha256></link>
    <summary>Official release announcement</summary></entry>
    <entry><id>http://php.net/releases/8_6_0.php</id><title>PHP 8.6.0</title><php:tag>release</php:tag></entry></feed>"""
    rows = batch.php_entries(body, {"allowed_hosts": ["php.net"]})
    assert len(rows) == 1
    assert rows[0]["url"] == "https://php.net/releases/8_2_36.php"
    assert "archivehash" not in rows[0]["url"]


def test_swiss_new_site_ssr_preserves_dates_and_explicit_teaser_scope():
    table = [
        {"title": 1, "slug": 2, "description": 3, "metaInfo": 4},
        "Security warning",
        "/en/warnung-java-en",
        "Original publisher warning describing a vulnerability and the required security update.",
        {"date": 5},
        "2026-11-17T16:24:00Z",
    ]
    body = (
        '<script id="__NUXT_DATA__" type="application/json">'
        + json.dumps(table)
        + "</script>"
    ).encode()
    cfg = {"allowed_hosts": ["www.bacs.admin.ch"], "path_pattern": r"^/en/warnung-"}
    rows = batch.swiss_entries(body, "https://www.bacs.admin.ch/en", cfg)
    assert len(rows) == 1
    assert rows[0]["published_at"].startswith("2026-11-17")
    assert rows[0]["scope"] == "official_publisher_news_teaser"
    table[2] = "https://attacker.test/en/warnung-java-en"
    body = (
        '<script id="__NUXT_DATA__" type="application/json">'
        + json.dumps(table)
        + "</script>"
    ).encode()
    with pytest.raises(ValueError, match="no dated"):
        batch.swiss_entries(body, "https://www.bacs.admin.ch/en", cfg)


def test_ollama_release_fallback_filters_security_notes_and_prereleases():
    rows = [
        {
            "id": 1,
            "html_url": "https://github.com/ollama/ollama/releases/tag/v1",
            "tag_name": "v1",
            "published_at": "2026-08-11T13:23:33Z",
            "body": "Security: mitigates a malicious model vulnerability and adds a boundary check.",
        },
        {"id": 2, "body": "Adds a new language model."},
        {"id": 3, "prerelease": True, "body": "Security fix preview."},
    ]
    result = batch.release_entries(
        json.dumps(rows).encode(),
        {"allowed_hosts": ["github.com"], "security_pattern": r"\bsecurity\b"},
    )
    assert [r["id"] for r in result] == ["1"]
    assert result[0]["scope"] == "official_release_security_notes"


def test_certbr_current_monthly_dataset_is_not_given_a_fabricated_publish_date():
    data = b"month|php_asns|php_hosts\n2026-10|2513|17123\n2026-11|2350|14557\n"
    rows = batch.certbr_entries(
        data, "https://stats.cert.br/data/vulns/summary_stats.txt", {}
    )
    result = batch.source_record(
        "cert_br_statistics", load_manifest_for_slug("cert_br_statistics")[0], rows[1]
    )
    assert result["content"]["published_at"] is None
    assert result["extra"]["reporting_period"] == "2026-11"
    assert result["extra"]["measurements"]["php_hosts"] == 14557
    assert result["extra"]["content_scope"] == "official_monthly_exposure_measurement"
    assert "security-advisory" not in result["topics"]
    with pytest.raises(ValueError, match="count"):
        batch.certbr_entries(
            b"month|php_asns|php_hosts\n2026-11|NaN|14557\n",
            "https://stats.cert.br/",
            {},
        )
