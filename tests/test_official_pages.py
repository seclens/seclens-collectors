import json
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from shared import delivery, official_pages as pages


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://example.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    return tmp_path


def test_public_cache_decodes_chinese_and_separates_documents(monkeypatch):
    calls = []

    def request(*args, **kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            content=(
                '<meta charset="utf-8"><p>安全公告 ' + str(len(calls)) + "</p>"
            ).encode(),
            raise_for_status=lambda: None,
        )

    monkeypatch.setattr(pages.requests.Session, "request", request)
    monkeypatch.setattr(pages.time, "sleep", lambda _: None)
    client = pages.PublicClient({})
    one = client.get("https://example.test/api", cache_id="one", cache_key="v1")
    assert "安全公告" in one
    assert client.get("https://example.test/api", cache_id="one", cache_key="v1") == one
    two = client.get("https://example.test/api", cache_id="two", cache_key="v1")
    assert two != one and len(calls) == 2
    assert client.get("https://example.test/api", cache_id="one", cache_key="v2") != one


def test_incomplete_ack_never_persists_public_cache_or_delivery_cursor(
    runtime, monkeypatch
):
    state = {"pages": {"public": {"body": "cached", "at": 0}}}
    record = pages.item(
        "kingbase_security",
        "one",
        "https://example.test/one",
        "Advisory",
        "Official mitigation text. " * 4,
    )
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        pages.finish("kingbase_security", [record], state)
    assert delivery.load_state("kingbase_security") == {}


def test_openssl_sections_do_not_mix_cves():
    html = "".join(
        f'<a><h3 id="CVE-2026-{i}">CVE-2026-{i}</h3></a><div class="grid"><div>Title</div><div>Title {i}</div><div>Affected</div><div>before {i}</div><div>Published at</div><div>1 December 2026</div></div><p>Detailed mitigation for {i}.</p>'
        for i in [11111, 22222]
    )
    records = pages.parse_openssl(html)
    assert len(records) == 2
    assert "22222" not in records[0]["body"]
    assert records[0]["affected"] == "before 11111"
    assert pages.parsed_date(records[0]["published"]).startswith("2026-12-01")


def test_sap_public_summary_keeps_versions_and_access_boundary():
    html = "<table><tr><td>Note#</td><td>Title</td><td>Priority</td><td>CVSS</td></tr><tr><td>1234567</td><td>CVE-2026-12345 Product X, versions before 2.0</td><td>Critical</td><td>10.0</td></tr></table>"
    records = pages.parse_sap(html, "https://support.sap.com/month.html")
    assert len(records) == 1
    assert records[0]["extra"]["full_note_requires_customer_access"] is True
    assert records[0]["extra"]["content_scope"] == "public_patch_day_summary"
    assert "versions before 2.0" in records[0]["content"]["body_text"]
    assert records[0]["severity"] == "critical"


def test_weaver_is_patch_metadata_without_invented_cves():
    rows = pages.parse_weaver(
        '<div class="dl-card"><h3>E-cology 10.0</h3><p>最新安全补丁，请务必核对产品版本和安装说明。</p><p>更新时间：2026-11-22</p></div>'
    )
    assert len(rows) == 1 and rows[0]["published"] == "2026-11-22"
    record = pages.item(
        "weaver_security_patches",
        "ecology10",
        "https://www.weaver.com.cn/",
        rows[0]["title"],
        rows[0]["body"],
        scope="public_patch_metadata",
    )
    assert not any(label.startswith("cve:") for label in record["labels"])


def citrix_result():
    return {
        "status": "success",
        "data": {
            "articledetails": {
                "articleId": 1,
                "articleTitle": "Citrix bulletin",
                "description": "<p>Upgrade to fixed version 2.0. CVE-2026-12345.</p>",
                "updatedTime": "11-30-2026 12:18",
                "articleOtherInfoVO": {
                    "kbIdFormatted": "CTX1",
                    "introduction": "<p>Remote attacker issue.</p>",
                    "environment": "<p>Product version 1.0 is affected.</p>",
                    "firstPublishedDateVal": "11-30-2026 04:18",
                },
            }
        },
    }


def test_citrix_contains_impact_versions_and_resolution():
    row = {
        "articleId": 1,
        "articleNumber": "CTX1",
        "externalUrl": "https://support.citrix.com/article/CTX1",
    }
    record = pages.normalize_citrix(row, citrix_result())
    assert (
        "version 1.0" in record["content"]["body_text"]
        and "fixed version 2.0" in record["content"]["body_text"]
    )
    assert "cve:CVE-2026-12345" in record["labels"]
    assert record["content"]["published_at"].startswith("2026-11-30")
    row["articleId"] = 2
    with pytest.raises(ValueError, match="identity"):
        pages.normalize_citrix(row, citrix_result())


def f5_detail():
    return [
        {
            "article": {
                "UrlName": "K123",
                "Title": "CVE-2026-12345",
                "PublishStatus": "Online",
                "Content_Type__c": "Security Advisory",
                "CCN_Restricted__c": False,
                "Details__c": "<p>Affected version 1.0. Fixed version 2.0. Mitigation guidance.</p>",
                "FirstPublishedDate": "2026-12-01T00:00:00Z",
            }
        }
    ]


@pytest.mark.parametrize(
    "field,value",
    [
        ("CCN_Restricted__c", True),
        ("PublishStatus", "Draft"),
        ("Content_Type__c", "Manual"),
        ("UrlName", "K999"),
    ],
)
def test_f5_rejects_restricted_unpublished_or_mismatched_details(field, value):
    detail = f5_detail()
    detail[0]["article"][field] = value
    with pytest.raises(ValueError):
        pages.normalize_f5({"title": "K123: advisory"}, detail)


def test_f5_full_detail_preserves_versions_and_no_internal_owner_metadata():
    detail = f5_detail()
    detail[0]["article"]["OwnerId"] = "not-to-ingest"
    record = pages.normalize_f5({"title": "K123: advisory"}, detail)
    assert "Fixed version 2.0" in record["content"]["body_text"]
    assert "not-to-ingest" not in json.dumps(record)
    assert record["extra"]["content_scope"] == "advisory"


def test_f5_refreshes_anonymous_framework_context_without_persisting_grant():
    cfg = {
        "mode": "PROD",
        "fwuid": "fresh-build",
        "app": "siteforce:communityApp",
        "loaded": {},
    }
    calls = []

    class Client:
        def get(self, url, **kwargs):
            calls.append((url, kwargs))
            if len(calls) == 1:
                return (
                    '<script src="/manage/s/sfsites/l/'
                    + quote(json.dumps(cfg), safe="")
                    + '/inline.js?a=1"></script>'
                )
            return json.dumps(
                {
                    "actions": [
                        {
                            "state": "SUCCESS",
                            "returnValue": {"returnValue": "public-result"},
                        }
                    ]
                }
            )

    client = pages.F5PublicClient(Client())
    assert (
        client.action("HeadlessController", "getHeadlessConfiguration")
        == "public-result"
    )
    form = calls[1][1]["form"]
    assert (
        json.loads(form["aura.context"])["fwuid"] == "fresh-build"
        and form["aura.token"] == "null"
    )
    assert "Authorization" not in calls[1][1]["headers"]


def test_openeuler_business_failure_never_reaches_detail_or_ingest(
    runtime, monkeypatch
):
    monkeypatch.setattr(
        pages.PublicClient,
        "get",
        lambda *a, **k: json.dumps({"success": False, "code": 5111}),
    )
    monkeypatch.setattr(
        pages, "finish", lambda *a: pytest.fail("Business error cannot succeed")
    )
    with pytest.raises(ValueError, match="business error"):
        pages.run_openeuler()
    assert delivery.load_state("openeuler_security") == {}


def test_empty_html_placeholder_does_not_become_a_healthy_channel(runtime, monkeypatch):
    monkeypatch.setattr(
        pages.PublicClient, "get", lambda *a, **k: "<html>Loading...</html>"
    )
    monkeypatch.setattr(
        pages,
        "push_incremental",
        lambda *a, **k: pytest.fail("No data must not be posted"),
    )
    with pytest.raises(ValueError, match="no matching records"):
        pages.run_index("kingbase_security")


def test_samr_classifies_real_recall_as_vehicle_safety(runtime, monkeypatch):
    index = "<script querydata=\"{'parseType':'bulidstatic'}\" url=\"/api/public\"></script>"
    column = {
        "success": True,
        "code": "200",
        "data": {
            "html": '<div class="page-content"><a href="/zhxx/jdczh/jdczh/art/2026/art_abc123.html">汽车召回</a></div>'
        },
    }
    article = '<meta name="ArticleTitle" content="某厂商召回部分汽车"><meta name="PubDate" content="2026-11-20 14:56"><div class="content zw">某厂商召回部分汽车，通过OTA在线升级修复软件问题。召回编号S2026M0100V，请用户及时完成免费更新。</div>'
    replies = [index, json.dumps(column), article]
    monkeypatch.setattr(pages.PublicClient, "get", lambda *a, **k: replies.pop(0))
    captured = []
    monkeypatch.setattr(
        pages, "finish", lambda slug, records, state: captured.extend(records)
    )
    pages.run_samr()
    assert (
        captured[0]["extra"]["region"] == "CN" and captured[0]["extra"]["ota_mentioned"]
    )
    assert captured[0]["topics"] == ["vehicle-safety", "product-recall"]
    assert captured[0]["extra"]["recall_numbers"] == ["S2026M0100V"]


@pytest.mark.parametrize(
    "slug,index,detail,expected",
    [
        (
            "kingbase_security",
            '<ul><li><a href="/service/details_514_441.html">Kingbase-security-2024-0007</a></li><li>2024-07-08</li></ul>',
            '<div class="ctn1"><div class="con">Official advisory with affected versions, fixes, and CVE-2024-12345.</div></div>',
            "2024-07-07T16:00:00+00:00",
        ),
        (
            "postgresql_security",
            '<a href="/support/security/CVE-2026-12345/">CVE-2026-12345</a>',
            '<div id="pgContentWrap"><h1>CVE-2026-12345</h1><p>PostgreSQL official affected versions and mitigation.</p><table><tbody><tr><td>18</td><td>18.7</td><td>2026-11-12</td></tr></tbody></table></div>',
            "2026-11-12T00:00:00+00:00",
        ),
    ],
)
def test_vendor_publication_dates_are_not_replaced_with_collection_time(
    runtime, monkeypatch, slug, index, detail, expected
):
    replies = [index, detail]
    monkeypatch.setattr(pages.PublicClient, "get", lambda *a, **kw: replies.pop(0))
    captured = []
    monkeypatch.setattr(
        pages, "finish", lambda slug, records, state: captured.extend(records)
    )
    pages.run_index(slug)
    assert captured[0]["content"]["published_at"] == expected
