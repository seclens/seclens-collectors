"""Contracts of anonymous publisher catalogs, pagination and provenance."""

import copy
import json

import pytest

from shared import bytedance_publications as byte
from shared.manifest import load_manifest_for_slug

BODY = "Official security remediation information with affected components and upgrade instructions."


class Client:
    def __init__(self, data):
        self.data = data
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        key = (
            (url, tuple(sorted(kwargs["params"].items())))
            if kwargs.get("params")
            else url
        )
        if isinstance(key, str) and key.endswith("?lang=zh") and key not in self.data:
            key = key[:-8]
        value = self.data[key]
        return value if isinstance(value, str) else json.dumps(value)


def notice(identifier, category=187, title="CVE-2026-12345 vulnerability"):
    return {
        "Id": identifier,
        "TypeId": category,
        "Title": title,
        "Content": BODY,
        "PublishedTime": "2026-12-01 12:00:00",
    }


def notice_result(rows, total):
    return {"ResponseMetadata": {}, "Result": {"NoticeList": rows, "Total": total}}


def key(category, offset=0):
    return byte.VOLC_API, tuple(
        sorted({"Type": category, "Limit": 100, "Offset": offset}.items())
    )


def test_security_announcements_follow_all_pages_and_keep_same_cve_reports():
    client = Client(
        {
            key(187): notice_result([notice(1)], 2),
            key(187, 1): notice_result([notice(2)], 2),
            key(189): notice_result(
                [notice(3, 189, "供应链投毒紧急处置"), notice(4, 189, "账单系统升级")],
                2,
            ),
        }
    )
    items = byte.collect("volcengine_security", client=client)
    assert len(items) == 3
    assert len({x["source"]["external_id"] for x in items}) == 3
    assert items[0]["source"]["origin_url"].endswith("/187/1")
    assert items[0]["content"]["published_at"].startswith("2026-12-01T04:00:00")
    assert all(
        x["extra"]["content_scope"] == "official_security_advisory" for x in items
    )
    assert client.calls[0][1]["headers"]["x-use-bff-version"] == "1"


def test_ai_security_reports_are_registered_separately():
    client = Client({key(208): notice_result([notice(20, 208, "AI 安全态势月报")], 1)})
    items = byte.collect("volcengine_security_reports", client=client)
    assert (
        len(items) == 1
        and items[0]["source"]["source_slug"] == "volcengine_security_reports"
    )
    assert items[0]["extra"]["content_type"] == "research"


@pytest.mark.parametrize(
    "bad",
    [
        {"ResponseMetadata": {"Error": {"Code": "UnauthorizedAccess"}}},
        notice_result([], 1),
        notice_result([notice(1, 188)], 1),
        notice_result([notice(1)], 5001),
    ],
)
def test_invalid_or_incomplete_notice_responses_fail(bad):
    manifest, _, _ = load_manifest_for_slug("volcengine_security_reports")
    manifest = copy.deepcopy(manifest)
    manifest["collection"]["categories"] = [187]
    with pytest.raises(ValueError):
        byte.volc_notices(manifest, Client({key(187): bad}))


def gatsby(page, total=2, pages=2, path=None):
    return {
        "path": "/techs/" if page == 1 else f"/techs/{page}/",
        "result": {
            "pageContext": {"currentPage": page, "numPages": pages, "total": total},
            "data": {
                "allMarkdownRemark": {
                    "edges": [
                        {
                            "node": {
                                "id": str(page),
                                "frontmatter": {
                                    "slug": path or "/techs/research-" + str(page),
                                    "title": "Original security research " + str(page),
                                    "date": "2024-12-23",
                                },
                                "html": "<p>" + BODY + "</p>",
                            }
                        }
                    ]
                }
            },
        },
    }


def test_research_uses_the_whole_official_gatsby_catalog_and_keeps_historical_dates():
    client = Client(
        {
            byte.BYTE_DATA + "/techs/page-data.json": gatsby(1),
            byte.BYTE_DATA + "/techs/2/page-data.json": gatsby(2),
        }
    )
    items = byte.collect("bytedance_security_research", client=client)
    assert len(items) == 2
    assert all(
        x["content"]["published_at"].startswith("2024-12-22T16:00:00") for x in items
    )
    assert all(x["content"]["body_text"] == BODY for x in items)
    assert all(
        x["source"]["origin_url"].startswith("https://security.bytedance.com/techs/")
        for x in items
    )


@pytest.mark.parametrize(
    "path",
    [
        "https://outside.test/article",
        "//outside.test/techs/a",
        "/techs/%2e%2e",
        "/news/a",
    ],
)
def test_research_rejects_outside_or_wrong_category_paths(path):
    with pytest.raises(ValueError, match="official article path"):
        byte.byte_research(
            {}, Client({byte.BYTE_DATA + "/techs/page-data.json": gatsby(1, path=path)})
        )


def test_research_refuses_repeated_first_page_in_place_of_page_two():
    with pytest.raises(ValueError, match="identity mismatch"):
        byte.byte_research(
            {},
            Client(
                {
                    byte.BYTE_DATA + "/techs/page-data.json": gatsby(1),
                    byte.BYTE_DATA + "/techs/2/page-data.json": gatsby(1),
                }
            ),
        )


def test_velinux_fixes_fetch_official_remediation_and_do_not_invent_publication_dates():
    manifest, _, _ = load_manifest_for_slug("volcengine_velinux_security")
    index = manifest["source"]["index_url"]
    url = "https://docs.volcengine.com/docs/6396/123"
    client = Client(
        {
            index: f'<div class="volc-doceditor"><a href="{url}">CVE-2026-12345 修复说明</a></div>',
            url: f'<div class="volc-doceditor"><p>{BODY}</p></div>',
        }
    )
    items = byte.collect("volcengine_velinux_security", client=client)
    assert len(items) == 1 and items[0]["content"]["published_at"] is None
    assert items[0]["content"]["body_text"] == BODY
    assert items[0]["extra"]["content_scope"] == "official_security_remediation"


def test_velinux_catalog_rejects_unrelated_hosts_without_requesting_them():
    manifest = {"source": {"index_url": "https://docs.volcengine.com/docs/test"}}
    client = Client(
        {
            manifest["source"][
                "index_url"
            ]: '<div class="volc-doceditor"><a href="https://outside.test/">CVE-2026-12345</a></div>'
        }
    )
    with pytest.raises(ValueError, match="official documentation"):
        byte.velinux_fixes(manifest, client)
    assert len(client.calls) == 1


def test_bytesrc_public_metadata_preserves_outbound_links_without_fetching_them():
    endpoint = "https://src.bytedance.com/api/v2/public/announcement"
    client = Client(
        {
            (endpoint, (("page", 1), ("page_size", 100))): {
                "code": 0,
                "total": 1,
                "data": [
                    {
                        "id": 31,
                        "title": "ByteSRC official testing requirements",
                        "link": "https://mp.weixin.qq.com/s/example",
                        "create_time": "2026-04-27 14:57:37",
                        "summary": "",
                    }
                ],
            }
        }
    )
    items = byte.collect("bytesrc_announcements", client=client)
    assert len(items) == 1 and len(client.calls) == 1
    assert items[0]["source"]["origin_url"] == "https://mp.weixin.qq.com/s/example"
    assert items[0]["extra"]["content_scope"] == "official_announcement_metadata"
    assert items[0]["extra"]["detail_fetched"] is False
    assert (
        items[0]["extra"]["publisher_catalog"]
        == "https://src.bytedance.com/announcement"
    )


def test_bytesrc_unexpected_outbound_host_stops_collection():
    endpoint = "https://src.bytedance.com/api/v2/public/announcement"
    client = Client(
        {
            (endpoint, (("page", 1), ("page_size", 100))): {
                "code": 0,
                "total": 1,
                "data": [
                    {
                        "id": 31,
                        "title": "Notice",
                        "link": "https://outside.test/private",
                        "create_time": "2026-04-27 14:57:37",
                    }
                ],
            }
        }
    )
    with pytest.raises(ValueError, match="outbound publication"):
        byte.collect("bytesrc_announcements", client=client)
    assert len(client.calls) == 1


def test_velinux_migrated_numeric_url_uses_only_official_canonical_body():
    manifest, _, _ = load_manifest_for_slug("volcengine_velinux_security")
    index = manifest["source"]["index_url"]
    old = "https://docs.volcengine.com/docs/6396/123"
    canonical = "https://docs.volcengine.com/docs/ecs/kernel-fix"
    client = Client(
        {
            index: f'<div class="volc-doceditor"><a href="{old}">CVE-2026-12345 修复说明</a></div>',
            old: f'<link rel="canonical" href="{canonical}">',
            canonical: f'<div class="volc-doceditor">{BODY}</div>',
        }
    )
    rows = byte.collect("volcengine_velinux_security", client=client)
    assert rows[0]["content"]["body_text"] == BODY
    assert rows[0]["source"]["origin_url"] == old
    client.data[old] = (
        '<link rel="canonical" href="https://outside.test/docs/elsewhere">'
    )
    with pytest.raises(ValueError, match="outside the publisher"):
        byte.collect("volcengine_velinux_security", client=client)
    assert all(url != "https://outside.test/docs/elsewhere" for url, _ in client.calls)


def test_dynamic_velinux_document_retains_only_verified_catalog_metadata():
    manifest, _, _ = load_manifest_for_slug("volcengine_velinux_security")
    index = manifest["source"]["index_url"]
    url = "https://docs.volcengine.com/docs/ecs/fix-cve"
    client = Client(
        {
            index: f'<div class="volc-doceditor"><a href="{url}">CVE-2026-12345 修复说明</a></div>',
            url: f'<title>CVE-2026-12345 修复说明--云服务器-火山引擎</title><link rel="canonical" href="{url}"><nav>NOT ARTICLE CONTENT</nav>',
        }
    )
    rows = byte.collect("volcengine_velinux_security", client=client)
    assert rows[0]["extra"]["content_scope"] == "official_security_remediation_metadata"
    assert rows[0]["extra"]["detail_fetched"] is False
    assert "NOT ARTICLE CONTENT" not in rows[0]["content"]["body_text"]
    client.data[url] = "<title>Please wait</title>"
    with pytest.raises(ValueError):
        byte.collect("volcengine_velinux_security", client=client)
