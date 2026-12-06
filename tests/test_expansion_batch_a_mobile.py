import copy
import json
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import expansion_batch_a_mobile as mobile
from shared.manifest import load_manifest_for_slug


def advisory(identity):
    return {
        "id": identity,
        "internalId": "MiSVD-2025-" + str(identity),
        "title": "小米产品漏洞 " + str(identity),
        "CVECode": "CVE-2024-45361",
        "CVSSScore": 6.5,
        "bugDescription": "原始厂商发布的漏洞描述，包含受影响组件以及漏洞导致的影响。",
        "publishedAt": "2025-03-27T06:48:51Z",
        "affectProductions": [
            {"name": "Mi Connect", "affectedVersion": "3.1", "repairedVersion": "3.2"}
        ],
        "publishHistory": [
            {"revisedAt": "2025-07-14T11:47:09Z", "revisedContents": "更新致谢"}
        ],
    }


class Client:
    def __init__(self, identities=(558, 554)):
        self.identities = identities
        self.calls = []

    def request(self, method, url, hosts, **kwargs):
        self.calls.append((method, url, kwargs))
        if "?page=" in url:
            rows = [advisory(identity) for identity in self.identities]
            data = {"data": rows, "count": len(rows)}
        else:
            data = advisory(int(url.rsplit("/", 1)[1]))
        return json.dumps(data, ensure_ascii=False).encode(), url


def test_xiaomi_retains_original_date_affected_versions_and_separate_same_cve():
    result = mobile.collect("xiaomi_security", client=Client())
    assert len(result["items"]) == 2
    assert len({row["source"]["external_id"] for row in result["items"]}) == 2
    assert all(
        row["content"]["published_at"].startswith("2025-03-27")
        for row in result["items"]
    )
    assert all(
        row["extra"]["affected_products"][0]["repairedVersion"] == "3.2"
        for row in result["items"]
    )
    assert all("cveId=" in row["source"]["origin_url"] for row in result["items"])


def test_bounded_xiaomi_history_drains_before_rechecking_existing_records(monkeypatch):
    manifest, checksum, version = load_manifest_for_slug("xiaomi_security")
    manifest = copy.deepcopy(manifest)
    manifest["collection"]["max_entries"] = 1
    monkeypatch.setattr(
        mobile, "load_manifest_for_slug", lambda _: (manifest, checksum, version)
    )
    first = mobile.collect("xiaomi_security", client=Client())
    state = {
        "manifest_hash": checksum,
        "entries": first["revisions"],
        "checked_at": first["checked_at"],
    }
    second = mobile.collect("xiaomi_security", state, client=Client())
    assert first["backlog"] is True and second["backlog"] is False
    assert (
        first["items"][0]["source"]["external_id"]
        != second["items"][0]["source"]["external_id"]
    )


@pytest.mark.parametrize("partial", [True, False])
def test_mobile_checkpoint_requires_complete_ack(tmp_path, monkeypatch, partial):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    monkeypatch.setattr(mobile, "PublicClient", Client)
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {
                "accepted": 1 if partial else len(k["json"]),
                "duplicates": 0,
            },
        ),
    )
    if partial:
        with pytest.raises(RuntimeError, match="Incomplete"):
            mobile.run("xiaomi_security")
        assert not (tmp_path / ".state/xiaomi_security.json").exists()
    else:
        mobile.run("xiaomi_security")
        state = json.loads((tmp_path / ".state/xiaomi_security.json").read_text())
        assert set(state["entries"]) == {"558", "554"}
        assert set(state["checked_at"]) == {"558", "554"}


def test_restricted_zte_detail_is_never_requested_and_metadata_scope_is_explicit():
    class NoRequests:
        def request(self, *args, **kwargs):
            pytest.fail("A detail request must not be made for a restricted advisory")

    source = {
        "detail_page_prefix": "https://support.zte.com.cn/bulletin/detail/",
        "detail_api": "https://support.zte.com.cn/api",
    }
    row = {
        "permissionFlag": False,
        "title": "Enterprise advisory",
        "textId": "SA-202611-1",
        "publishDate": "2026-11-27 08:31:04",
        "vulnerabilityDescription": "<p>Already public catalog description.</p>",
        "bulletinNo": "CVE-2026-16723",
    }
    record = mobile.zte_detail(
        NoRequests(), source, {}, {"id": "2270654002910993904", "row": row}
    )
    assert record["scope"] == "official_public_advisory_catalog_metadata"
    assert record["extra"]["detail_access_restricted"] is True
    assert record["published_at"].startswith("2026-11-27T00:31:04")


def test_zte_public_application_context_contains_no_user_credentials():
    assert "X-App-Id" in mobile.ZTE_HEADERS
    assert not {"X-Operator-Id", "X-Auth-Value", "Authorization", "Cookie"} & set(
        mobile.ZTE_HEADERS
    )


def test_zte_auth_error_is_not_treated_as_public_content():
    class Rejected:
        def request(self, *args, **kwargs):
            return (
                b'{"code":{"code":"0401","msgId":"RetCode.ToLogin"},"bo":null}',
                args[1],
            )

    with pytest.raises(ValueError, match="rejected"):
        mobile.zte_api(
            Rejected(),
            "GET",
            "https://support.zte.com.cn/api",
            {"allowed_hosts": ["support.zte.com.cn"]},
        )


def test_vivo_correct_div_container_and_original_date():
    html = b'<main><div class="public container-detail"><h1 class="main-title">vivo original advisory</h1><p>Original release date: 2026-11-27</p><p>Original description of affected software, security impact, versions and remediation instructions.</p><p>Updated 2026-12-01</p></div></main>'

    class Vivo:
        def request(self, *args, **kwargs):
            return html, args[1]

    record = mobile.vivo_detail(
        Vivo(),
        {},
        {"allowed_hosts": ["www.vivo.com"]},
        {
            "id": "29",
            "url": "https://www.vivo.com/en/support/security-advisory-detail?id=29",
        },
    )
    assert record["published_at"].startswith("2026-11-27")
    assert "remediation" in record["body"]


def test_vivo_empty_verification_page_is_a_failure():
    class Challenge:
        def request(self, *args, **kwargs):
            return b"<html><title>Verification required</title></html>", args[1]

    with pytest.raises(ValueError, match="verification page"):
        mobile.vivo_detail(
            Challenge(),
            {},
            {"allowed_hosts": ["www.vivo.com"]},
            {
                "id": "29",
                "url": "https://www.vivo.com/en/support/security-advisory-detail?id=29",
            },
        )


def test_mobile_catalog_identifier_cannot_escape_its_publisher_path():
    with pytest.raises(ValueError, match="identifier"):
        mobile.stable_id("../../private")
