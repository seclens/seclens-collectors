import json
from datetime import date, timedelta
from types import SimpleNamespace

import pytest
from bs4 import BeautifulSoup

from shared import delivery
from shared import primary_channels as primary

CFG = {"allowed_hosts": ["publisher.test"], "path_pattern": r"^/research/"}


def test_reused_atom_id_never_overwrites_another_article_and_survives_feed_rotation():
    import copy

    original = "https://publisher.test/research/second"
    rows = [
        {"id": original, "url": "https://publisher.test/research/first.html"},
        {"id": original, "url": original + ".html"},
    ]
    state = {}
    fixed = primary.resolve_identities(copy.deepcopy(rows), state)
    assert fixed[1]["id"] == original
    assert fixed[0]["id"] == rows[0]["url"]
    assert len({e["id"] for e in fixed}) == 2
    assert (
        primary.resolve_identities(copy.deepcopy(rows[:1]), state)[0]["id"]
        == fixed[0]["id"]
    )
    assert primary.resolve_identities(copy.deepcopy(rows), state) == fixed
    # A legitimate different Atom ID and canonical URL remains unchanged.
    other = [
        {
            "id": "stable-publisher-id",
            "url": "https://publisher.test/research/other.html",
        }
    ]
    assert primary.resolve_identities(other, state)[0]["id"] == "stable-publisher-id"


def test_visible_publication_date_precedes_cms_republication_timestamp():
    soup = BeautifulSoup(
        '<meta name="PubDate" content="2026-09-17"><publishtime>2026-09-15</publishtime>',
        "html.parser",
    )
    assert (
        primary.declared_date(
            soup, {"date_selector": "publishtime", "date_meta": "PubDate"}
        )
        == "2026-09-15"
    )


def test_author_research_page_preserves_old_publication_date():
    soup = BeautifulSoup(
        '<div class="published">Date Published August 14, 2025</div>', "html.parser"
    )
    assert (
        primary.declared_date(
            soup,
            {
                "date_selector": ".published",
                "date_pattern": r"Date Published\s+(.+)",
                "date_format": "%B %d, %Y",
            },
        )
        == "2025-08-14"
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://aggregator.test/research/one",
        "https://publisher.test/news/one",
        "https://user@publisher.test/research/one",
        "https://publisher.test:8443/research/one",
    ],
)
def test_provenance_rejects_foreign_publisher_or_wrong_stream(url):
    with pytest.raises(ValueError, match="outside"):
        primary.checked_url(url, CFG)


def test_feed_retains_author_and_original_abstract_over_placeholder():
    xml = '<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>one</id><title>Draft</title><link href="http://publisher.test/research/one"/><author><name>Research Team</name></author><summary>Original issuer abstract.</summary><content>Read more.</content></entry></feed>'
    row = primary.feed_records(
        xml, "https://publisher.test/feed", {**CFG, "prefer_summary": True}
    )[0]
    assert row["authors"] == ["Research Team"]
    assert row["feed_body"] == "Original issuer abstract."
    assert row["url"] == "https://publisher.test/research/one"
    with pytest.raises(ValueError, match="author"):
        primary.feed_records(
            xml,
            "https://publisher.test/feed",
            {**CFG, "required_author": "Other Publisher"},
        )


def epss_row(**overrides):
    return {
        "cve": "CVE-2026-12345",
        "epss": "0.5",
        "percentile": "0.95",
        "date": date.today().isoformat(),
        **overrides,
    }


def payload(rows):
    return {"status": "OK", "status-code": 200, "data": rows}


@pytest.mark.parametrize(
    "row",
    [
        epss_row(epss="NaN"),
        epss_row(percentile="1.1"),
        epss_row(cve="INVALID"),
        epss_row(date=(date.today() - timedelta(days=10)).isoformat()),
    ],
)
def test_risk_model_rejects_invalid_or_stale_measurements(row):
    with pytest.raises(ValueError):
        primary.normalize_epss(payload([row]))


def test_risk_measurements_do_not_claim_confirmed_exploitation():
    record = primary.normalize_epss(payload([epss_row()]))[0]
    assert record["extra"]["primary_source"] is True
    assert record["extra"]["epss"] == 0.5
    assert record["extra"]["content_scope"] == "risk_model_measurement"
    assert "not confirmation" in record["content"]["body_text"]
    assert "vulnerability-prioritization" in record["topics"]
    assert "security-advisory" not in record["topics"]
    with pytest.raises(ValueError):
        primary.normalize_epss(payload([epss_row(), epss_row()]))


def test_primary_cache_and_checkpoint_do_not_advance_on_partial_ack(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    records = primary.normalize_epss(payload([epss_row()]))
    with pytest.raises(RuntimeError, match="Incomplete"):
        primary.finish("first_epss", records, {"pages": {"cached": {"at": 1}}})
    assert delivery.load_state("first_epss") == {}


def test_notice_preserves_original_date_attachment_links_and_scope(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setattr(
        primary,
        "load_manifest_for_slug",
        lambda _: (
            {
                "source": {
                    "index_url": "https://publisher.test/index",
                    "publisher": "Standards Issuer",
                    "primary_basis": "issuer",
                },
                "collection": {
                    **CFG,
                    "link_selector": "a",
                    "max_entries": 1,
                    "detail_selector": "article",
                    "date_meta": "PubDate",
                    "content_scope": "issuer_standard_notice",
                },
            },
            None,
            None,
        ),
    )
    # Envelope metadata comes from the real tc260 manifest; only the network/index configuration is substituted.
    docs = {
        "https://publisher.test/index": '<a href="/research/notice">Draft</a>',
        "https://publisher.test/research/notice": '<meta name="PubDate" content="2024-07-08 09:00:00"><h1>Original draft</h1><article><p>Original issuer standard consultation notice with enough content.</p><a href="/draft.pdf">Draft PDF</a></article>',
    }
    monkeypatch.setattr(primary.PublicClient, "get", lambda self, url, **kw: docs[url])
    captured = []
    monkeypatch.setattr(
        primary, "finish", lambda slug, rows, state: captured.extend(rows)
    )
    primary.run_publications("tc260_notices")
    row = captured[0]
    assert row["content"]["published_at"] == "2024-07-08T01:00:00+00:00"
    assert row["extra"]["attachment_text_extracted"] is False
    assert row["extra"]["document_links"] == ["https://publisher.test/draft.pdf"]
    assert row["extra"]["primary_basis"] == "issuer"
    docs["https://publisher.test/research/notice"] = (
        "<h1>Blocked or incomplete page</h1>"
    )
    with pytest.raises(ValueError, match="selector"):
        primary.run_publications("tc260_notices")


def test_new_channels_have_explicit_original_publisher_metadata():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    all_enabled = set(
        json.loads((root / "profiles/jp02.example.json").read_text())["enabled"]
    )
    # This test covers the original 12-channel batch, independent of later additions.
    enabled = {
        "certcc_vulnerability_notes",
        "citizenlab_research",
        "projectzero_research",
        "zdi_disclosures",
        "ncsc_reports",
        "nist_csrc_drafts",
        "amnesty_securitylab",
        "fbi_ic3_alerts",
        "enisa_publications",
        "tc260_notices",
        "first_epss",
        "qax_xlab_research",
    }
    assert enabled <= all_enabled
    for slug in enabled:
        manifest = json.loads(
            (root / "collectors" / slug / "manifest.json").read_text()
        )
        assert manifest["source"]["publisher"] and manifest["source"]["primary_basis"]
        assert manifest["collection"]["content_scope"]
