import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import requests

from shared import advisory_collector as advisory
from shared import delivery, feed_collector
from shared import nvd_collector as nvd
from shared import tesla_collector as tesla
from shared.manifest import load_manifest_for_slug


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://example.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    return tmp_path


def response(data, *, etag="etag", links=None):
    return SimpleNamespace(
        status_code=200,
        content=json.dumps(data).encode(),
        json=lambda: data,
        headers={"ETag": etag},
        links=links or {},
        raise_for_status=lambda: None,
    )


def gh(identifier="GHSA-test", updated="2026-12-01T00:00:00Z"):
    return {
        "ghsa_id": identifier,
        "cve_id": "CVE-2026-12345",
        "state": "published",
        "html_url": "https://github.com/owner/repo/security/advisories/" + identifier,
        "summary": "Vulnerability",
        "description": "Full mitigation and version details",
        "published_at": "2026-11-30T00:00:00Z",
        "updated_at": updated,
        "vulnerabilities": [
            {"vulnerable_version_range": "< 2", "patched_versions": "2"}
        ],
    }


def test_github_failure_retains_validator_and_watermark(runtime, monkeypatch):
    slug = "redis_security_advisories"
    before = {"etag": "old", "updated_through": "2026-11-01T00:00:00Z"}
    delivery.save_state(slug, before)
    monkeypatch.setattr(advisory.requests, "get", lambda *a, **kw: response([gh()]))
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **kw: response({"accepted": 0, "duplicates": 0}),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        advisory.run_github(slug)
    assert delivery.load_state(slug) == before


def test_github_changed_records_and_pagination(runtime, monkeypatch):
    slug = "redis_security_advisories"
    delivery.save_state(slug, {"updated_through": "2026-11-01T00:00:00Z"})
    pages = [
        response([gh()], links={"next": {"url": "next"}}),
        response([gh("GHSA-old", "2026-10-01T00:00:00Z")]),
    ]
    monkeypatch.setattr(advisory.requests, "get", lambda *a, **kw: pages.pop(0))
    posted = []

    def post(*a, **kw):
        posted.extend(kw["json"])
        return response({"accepted": len(kw["json"]), "duplicates": 0})

    monkeypatch.setattr(delivery.requests, "post", post)
    advisory.run_github(slug)
    assert len(posted) == 1 and not pages
    assert posted[0]["extra"]["affected"][0]["patched_versions"] == "2"
    assert "cve:CVE-2026-12345" in posted[0]["labels"]
    assert delivery.load_state(slug)["updated_through"] == "2026-12-01T00:00:00Z"


def test_github_throttle_is_failure(runtime, monkeypatch):
    def limited(*a, **kw):
        raise requests.HTTPError("403 rate limited")

    monkeypatch.setattr(advisory.requests, "get", limited)
    with pytest.raises(requests.HTTPError):
        advisory.run_github("redis_security_advisories")
    assert delivery.load_state("redis_security_advisories") == {}


def test_github_empty_bootstrap_is_not_a_verified_channel(runtime, monkeypatch):
    monkeypatch.setattr(advisory.requests, "get", lambda *a, **kw: response([]))
    with pytest.raises(ValueError, match="empty"):
        advisory.run_github("redis_security_advisories")


def cve():
    return {
        "cve": {
            "id": "CVE-2026-12345",
            "published": "2026-12-01T00:00:00.000",
            "lastModified": "2026-12-02T00:00:00.000",
            "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                                }
                            ]
                        }
                    ]
                }
            ],
        }
    }


def test_nvd_dense_window_splits_before_confirming(runtime, monkeypatch):
    queries = []

    def get(*a, **kw):
        queries.append(kw["params"])
        return response(
            {
                "totalResults": 2001 if len(queries) == 1 else 1,
                "startIndex": 0,
                "vulnerabilities": [cve()],
            }
        )

    monkeypatch.setattr(nvd.requests, "get", get)
    monkeypatch.setattr(nvd.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **kw: response({"accepted": 1, "duplicates": 0}),
    )
    nvd.run()
    assert queries[0]["lastModStartDate"] == queries[1]["lastModStartDate"]
    assert queries[1]["lastModEndDate"] < queries[0]["lastModEndDate"]
    assert delivery.load_state(nvd.SLUG)["last_window"]["count"] == 1
    assert nvd.normalize(cve())["extra"]["products"] == [
        {"vendor": "vendor", "product": "product"}
    ]


def test_nvd_dense_burst_near_watermark_keeps_overlap_and_makes_progress(runtime, monkeypatch):
    from datetime import timedelta

    committed = datetime.now(timezone.utc) - timedelta(hours=12)
    delivery.save_state(nvd.SLUG, {"modified_through": committed.isoformat()})
    queries = []

    def get(*args, **kwargs):
        params = kwargs["params"]
        queries.append(params)
        end = nvd.utc(params["lastModEndDate"] + "Z")
        assert end > committed
        return response(
            {
                "totalResults": 2001 if end > committed + timedelta(seconds=1) else 1,
                "startIndex": 0,
                "vulnerabilities": [cve()],
            }
        )

    monkeypatch.setattr(nvd.requests, "get", get)
    monkeypatch.setattr(nvd.time, "sleep", lambda _: None)
    monkeypatch.setattr(delivery.requests, "post", lambda *a, **kw: response({"accepted": 1, "duplicates": 0}))
    nvd.run()
    state = delivery.load_state(nvd.SLUG)
    assert committed < nvd.utc(state["modified_through"]) <= committed + timedelta(seconds=1)
    assert len(queries) > 8
    assert len({p["lastModStartDate"] for p in queries}) == 1


@pytest.mark.parametrize("bad_fetch", [True, False])
def test_nvd_partial_fetch_or_ack_never_advances(runtime, monkeypatch, bad_fetch):
    before = {
        "modified_through": datetime.now(timezone.utc).replace(hour=0).isoformat()
    }
    delivery.save_state(nvd.SLUG, before)
    monkeypatch.setattr(
        nvd.requests,
        "get",
        lambda *a, **kw: response(
            {
                "totalResults": 2 if bad_fetch else 1,
                "startIndex": 0,
                "vulnerabilities": [cve()],
            }
        ),
    )
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **kw: response({"accepted": 0, "duplicates": 0}),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        nvd.run()
    assert delivery.load_state(nvd.SLUG) == before


def recall():
    return {
        "NHTSACampaignNumber": "24V935000",
        "Make": "TESLA",
        "Summary": "TPMS warning light",
        "Consequence": "Crash risk",
        "Remedy": "OTA patch",
        "ReportReceivedDate": "17/12/2024",
        "overTheAirUpdate": True,
        "Component": "TPMS",
    }


def test_tesla_deduplicates_models_and_labels_safety(runtime, monkeypatch):
    monkeypatch.setattr(tesla, "MODELS", {"MODEL 3": 2026, "MODEL Y": 2026})
    monkeypatch.setattr(tesla.time, "sleep", lambda _: None)
    monkeypatch.setattr(
        tesla.requests.Session,
        "get",
        lambda *a, **kw: response({"Count": 1, "results": [recall()]}),
    )
    posted = []

    def post(*a, **kw):
        posted.extend(kw["json"])
        return response({"accepted": len(kw["json"]), "duplicates": 0})

    monkeypatch.setattr(delivery.requests, "post", post)
    tesla.run()
    assert len(posted) == 1
    item = posted[0]
    from datetime import datetime, timezone

    expected_years = len(range(2026, datetime.now(timezone.utc).year + 2))
    assert len(item["extra"]["queried_vehicles"]) == 2 * expected_years
    assert item["topics"] == ["vehicle-safety", "product-recall"]
    assert "vulnerability" not in item["topics"]
    assert item["extra"]["region"] == "US" and item["extra"]["ota_update"]


def test_tesla_incomplete_round_has_no_ingest(runtime, monkeypatch):
    monkeypatch.setattr(tesla, "MODELS", {"MODEL Y": 2026})
    monkeypatch.setattr(tesla.time, "sleep", lambda _: None)
    calls = []

    def get(*a, **kw):
        calls.append(1)
        if len(calls) == 2:
            raise requests.ReadTimeout("offline")
        return response({"Count": 1, "results": [recall()]})

    monkeypatch.setattr(tesla.requests.Session, "get", get)
    monkeypatch.setattr(
        delivery.requests, "post", lambda *a, **kw: pytest.fail("Incomplete round")
    )
    with pytest.raises(requests.ReadTimeout):
        tesla.run()
    assert delivery.load_state(tesla.SLUG) == {}


def test_feed_cap_filter_and_category(runtime, monkeypatch):
    slug = "nginx_security_blog"
    manifest, _, _ = load_manifest_for_slug(slug)
    manifest["collection"]["max_entries"] = 1
    manifest["collection"]["match_pattern"] = "security|TLS"
    monkeypatch.setattr(
        feed_collector,
        "load_manifest_for_slug",
        lambda _: (manifest, "abcdefgh", "1.0.0"),
    )
    xml = (
        "<rss><channel>"
        + "".join(
            f"<item><title>{title}</title><link>https://example.test/{i}</link><description>Content</description></item>"
            for i, title in enumerate(["Marketing", "TLS guidance", "Security patch"])
        )
        + "</channel></rss>"
    )
    resp = response({})
    resp.text = xml
    resp.content = xml.encode()
    monkeypatch.setattr(feed_collector.requests, "get", lambda *a, **kw: resp)
    posts = []

    def post(*a, **kw):
        posts.extend(kw["json"])
        return response({"accepted": len(kw["json"]), "duplicates": 0})

    monkeypatch.setattr(delivery.requests, "post", post)
    feed_collector.run_feed(slug)
    assert len(posts) == 1 and posts[0]["content"]["title"] == "TLS guidance"
    assert posts[0]["topics"] == ["security-research", "enterprise-infrastructure"]


def test_tesla_only_exact_successful_empty_400_is_allowed():
    empty = response(
        {"Count": 0, "Message": "Results returned successfully", "results": []}
    )
    empty.status_code = 400

    def fail():
        raise requests.HTTPError("400 error")

    empty.raise_for_status = fail
    assert tesla.recall_rows(empty) == []
    denied = response({"Count": 0, "Message": "Access denied", "results": []})
    denied.status_code = 400
    denied.raise_for_status = fail
    with pytest.raises(requests.HTTPError):
        tesla.recall_rows(denied)
    empty.status_code = 403
    with pytest.raises(requests.HTTPError):
        tesla.recall_rows(empty)
