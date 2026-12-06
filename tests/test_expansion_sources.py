import io
import json
from types import SimpleNamespace

import pytest
from bs4 import BeautifulSoup

from shared import delivery
from shared import expanded_catalogs as catalogs
from shared import expansion_sources as expansion
from shared import static_publications as static
from shared.official_pages import item


class Client:
    def __init__(self, data):
        self.data = data
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        value = self.data[url]
        return value if isinstance(value, str) else json.dumps(value)


def test_qualcomm_public_contract_and_locked_documents_are_rejected():
    index = "https://docs.qualcomm.com/"
    catalog = index + "bundle/publicresource/globalsearch"
    client = Client(
        {
            index: {"collectionId": "20903", "collectionType": "SecurityBulletin"},
            index + "search/product/navigation/PDC20903?productId=PDC20903&urlState=": [
                {
                    "name": "pkDocumentPath",
                    "facetValues": [
                        {
                            "path": "PDC20903/2026 Security Bulletins/November/",
                            "children": [],
                        }
                    ],
                }
            ],
            catalog: {"resources": [{"requiresAuthorization": True}]},
        }
    )
    with pytest.raises(ValueError, match="additional access"):
        static.qualcomm(
            {"source": {"data_url": index}, "collection": {"max_entries": 3}}, client
        )
    assert len(client.calls) == 3
    _, request = client.calls[-1]
    assert request["headers"]["Content-Type"] == "text/plain"
    assert json.loads(request["form"])["filterFields"][0]["values"] == [
        "PDC20903/2026 Security Bulletins/November"
    ]


def test_seeyon_retains_public_risk_fields_and_omits_internal_staff():
    client = Client(
        {
            "https://publisher.test/api": {
                "code": 200,
                "data": {
                    "list": [
                        {
                            "id": 123,
                            "title": "SSO login vulnerability",
                            "approvalStatus": 3,
                            "affectedVersions": "V9.0-V11.0",
                            "releaseTime": "2026年11月",
                            "proofReader": "staff-name",
                            "packageId": "private-package",
                        }
                    ]
                },
            }
        }
    )
    rows = static.seeyon(
        {
            "source": {
                "data_url": "https://publisher.test/api",
                "index_url": "https://publisher.test/",
            },
            "collection": {"max_entries": 10},
        },
        client,
    )
    assert rows[0]["published"] is None
    assert "V9.0-V11.0" in rows[0]["body"] and "2026年11月" in rows[0]["body"]
    assert (
        "staff-name" not in rows[0]["body"] and "private-package" not in rows[0]["body"]
    )


def test_cac_skips_republished_articles_instead_of_labelling_them_original():
    index = "https://www.cac.gov.cn/"
    client = Client(
        {
            index: '<li><h5><a href="/one">Original notice</a></h5></li><li><h5><a href="/two">Reprinted story</a></h5></li>',
            index
            + "one": '<span id="source">来源：中国网信网</span><span id="pubtime">2026年08月06日 17:00</span><div id="BodyLabel">Original security notice</div>',
            index
            + "two": '<span id="source">来源：新华社</span><div id="BodyLabel">Reprinted news</div>',
        }
    )
    rows = static.cac(
        {"source": {"index_url": index}, "collection": {"max_entries": 8}}, client
    )
    assert [r["title"] for r in rows] == ["Original notice"]
    assert rows[0]["published"] == "2026-08-06T17:00:00+08:00"


def test_struts_sorts_bulletin_numbers_rather_than_unrelated_cms_page_ids():
    index = "https://cwiki.apache.org/confluence/display/WW/Security+Bulletins"
    old = "https://cwiki.apache.org/confluence/spaces/WW/pages/999999/S2-004"
    new = "https://cwiki.apache.org/confluence/spaces/WW/pages/111/S2-099"
    detail = '<div id="main-content"><p>Real advisory content with affected versions and the prescribed fix.</p></div>'
    rows = expansion.collect(
        "apache_struts_security",
        {},
        Client(
            {
                index: f'<a href="{old}">S2-004</a><a href="{new}">S2-099</a>',
                old: detail,
                new: detail,
            }
        ),
    )
    assert rows[0]["source"]["origin_url"] == new


def test_kubernetes_json_feed_uses_its_published_summary_as_title(monkeypatch):
    feed = {
        "version": "https://jsonfeed.org/version/1.1",
        "items": [
            {
                "id": "CVE-2026-12345",
                "summary": "Kubernetes official security disclosure",
                "url": "https://github.com/kubernetes/kubernetes/issues/12345",
                "content_text": "A real security issue affects a component; upgrade to the vendor-fixed version.",
                "date_published": "2026-11-05T10:00:00Z",
            }
        ],
    }
    monkeypatch.setattr(expansion, "fetch", lambda _: json.dumps(feed))
    result = expansion.collect("kubernetes_security", {})
    assert result[0]["content"]["title"] == feed["items"][0]["summary"]
    assert result[0]["source"]["external_id"] == "CVE-2026-12345"
    assert result[0]["extra"]["primary_source"] is True


@pytest.mark.parametrize(
    "url",
    [
        "https://localhost/article",
        "https://publisher.test:8443/article",
        "https://user:password@publisher.test/article",
        "file:///etc/passwd",
    ],
)
def test_origin_rejects_foreign_hosts_credentials_and_nonpublic_ports(url):
    with pytest.raises(ValueError):
        expansion.validate_origin(url, ["publisher.test"])


def test_foreign_feed_url_is_rejected_before_fetching_a_text_detail(monkeypatch):
    calls = []

    def fetch(url, **kwargs):
        calls.append(url)
        return b"<rss><channel><item><title>FreeBSD-SA-26:01.test</title><link>https://localhost/private</link></item></channel></rss>"

    monkeypatch.setattr(expansion, "fetch", fetch)
    with pytest.raises(ValueError):
        expansion.collect("freebsd_security", {})
    assert len(calls) == 1


def test_android_year_directory_is_not_mistaken_for_an_old_only_index():
    index = "https://source.android.com/docs/security/bulletin/asb-overview"
    current = "https://source.android.com/docs/security/bulletin/2026/2026-11-01"
    old = "https://source.android.com/docs/security/bulletin/2025-12-01"
    client = Client(
        {
            index: '<a href="/docs/security/bulletin/2026/2026-11-01">November</a><a href="/docs/security/bulletin/2025-12-01">December</a>',
            current: "<article><h1>November 2026 Bulletin Stay organized with collections</h1><p>Official Android vulnerability and fixed version information, published by the maintainer.</p></article>",
            old: "<article><h1>December 2025 Bulletin</h1><p>Official historical Android vulnerability and fixed version information.</p></article>",
        }
    )
    rows = expansion.collect("android_security_bulletins", {}, client)
    assert rows[0]["source"]["origin_url"] == current
    assert rows[0]["content"]["title"] == "November 2026 Bulletin"
    assert "2025" in rows[1]["content"]["title"]


def test_empty_image_link_and_empty_detail_heading_do_not_erase_a_real_title():
    index = "https://www.solarwinds.com/trust-center/security-advisories"
    url = index + "/cve-2026-12345"
    client = Client(
        {
            index: '<table><a href="'
            + url
            + '"><img src="cover.png"></a><a href="'
            + url
            + '">Official advisory title</a></table>',
            url: "<main><h1></h1><p>This is the actual vendor security advisory, including affected versions and fixes.</p></main>",
        }
    )
    rows = expansion.collect("solarwinds_security", {}, client)
    assert rows[0]["content"]["title"] == "Official advisory title"


def test_tomcat_keeps_each_cve_and_its_own_explanation():
    soup = BeautifulSoup(
        '<div class="text"><p><strong>High: First vulnerability</strong> CVE-2026-11111</p><p>First affected versions and first fix.</p><p><strong>Medium: Second vulnerability</strong> CVE-2026-22222</p><p>Second affected versions and second fix.</p></div>',
        "html.parser",
    )
    rows = expansion.tomcat(soup, {}, "https://tomcat.apache.org/security-11.html")
    assert [r["id"] for r in rows] == ["CVE-2026-11111", "CVE-2026-22222"]
    assert "second fix" not in rows[0]["body"]
    assert "second fix" in rows[1]["body"]


def test_tomcat_preserves_unreleased_fixed_build_context():
    soup = BeautifulSoup(
        '<h3>not yet released Fixed in Apache Tomcat 11.0.30</h3><div class="text"><p><strong>High: CVE-2026-12345</strong></p><p>Affects: 11.0.0 to 11.0.29</p></div>',
        "html.parser",
    )
    row = expansion.tomcat(soup, {}, "https://tomcat.apache.org/security-11.html")[0]
    assert "not yet released Fixed in Apache Tomcat 11.0.30" in row["body"]


def test_tomcat_retains_old_branch_only_cves_beyond_newest_branch_window(monkeypatch):
    manifest, _, _ = expansion.load_manifest_for_slug("apache_tomcat_security")
    manifest = json.loads(json.dumps(manifest))
    manifest["collection"]["max_entries"] = 1
    monkeypatch.setattr(
        expansion, "load_manifest_for_slug", lambda _: (manifest, "", "")
    )

    def page(cve, text):
        return f'<div class="text"><p><strong>High: Vulnerability {cve}</strong></p><p>{text}</p></div>'

    urls = manifest["collection"]["index_urls"]
    client = Client(
        {
            urls[0]: page(
                "CVE-2026-11111",
                "Tomcat 11 affected and fixed version details from its publisher.",
            ),
            urls[1]: page(
                "CVE-2026-22222",
                "Tomcat 10 exclusive vulnerability with affected and fixed versions.",
            ),
            urls[2]: page(
                "CVE-2026-11111",
                "Tomcat 9 affected and fixed versions for the shared vulnerability.",
            ),
        }
    )
    rows = expansion.collect("apache_tomcat_security", {}, client)
    assert [r["source"]["external_id"] for r in rows] == [
        "CVE-2026-11111",
        "CVE-2026-22222",
    ]
    assert "Tomcat 11" in rows[0]["content"]["body_text"]
    assert "Tomcat 9" in rows[0]["content"]["body_text"]
    assert "Tomcat 10 exclusive" in rows[1]["content"]["body_text"]


def test_aria_security_table_skips_headers_and_preserves_fixed_versions():
    soup = BeautifulSoup(
        '<div role="row"><div role="columnheader">CVE</div></div><div role="row"><div role="cell">CVE-2026-12345</div><div role="cell">Fixed in MariaDB 11.8.1; older supported branches need their listed patches.</div></div>',
        "html.parser",
    )
    rows = expansion.table_rows(
        soup,
        {"row_selector": "[role=row]", "aria_table": True},
        "https://mariadb.com/docs/server/security/cve/community-server",
    )
    assert len(rows) == 1 and "11.8.1" in rows[0]["body"]


@pytest.mark.parametrize(
    "mode,payload",
    [
        ("h3c", {"status": 500, "success": False}),
        ("sangfor", {"code": 401}),
        ("kylin", {"resultCode": "403"}),
        ("ruijie", {"code": 401}),
        ("yonyou", {"code": 500}),
        ("uniontech", {"status": "error"}),
        ("opengauss", {"code": "4002", "body": []}),
    ],
)
def test_http_200_business_failures_are_not_empty_successes(mode, payload):
    manifest = {
        "source": {
            "index_url": "https://publisher.test/",
            "data_url": "https://publisher.test/api",
        },
        "collection": {"adapter": mode},
    }
    with pytest.raises(ValueError):
        catalogs.public_api(manifest, Client({"https://publisher.test/api": payload}))


def test_sangfor_uses_displayed_publication_date_instead_of_site_migration_date():
    manifest = {
        "source": {
            "index_url": "https://publisher.test/",
            "data_url": "https://publisher.test/api",
        },
        "collection": {"adapter": "sangfor"},
    }
    payload = {
        "code": 0,
        "rows": {
            "records": [
                {
                    "statusFlow": 5,
                    "viewRange": 0,
                    "dataId": "one",
                    "title": "Vendor advisory",
                    "url": "/advisory/one",
                    "publishTime": "2025-02-25 18:00:00",
                    "onlineTime": "2026-11-13 08:51:19",
                    "contentDetail": json.dumps(
                        [
                            {
                                "name": "Fix",
                                "richText": "&lt;p&gt;Upgrade affected versions to the public security fix.&lt;/p&gt;",
                            }
                        ]
                    ),
                }
            ]
        },
    }
    row = catalogs.public_api(
        manifest, Client({"https://publisher.test/api": payload})
    )[0]
    assert row["published"].startswith("2025-02-25")
    assert "<p>" not in row["body"] and "Upgrade affected" in row["body"]


def test_checkpoint_missing_dates_remain_unknown_and_products_are_retained():
    manifest = {
        "source": {
            "index_url": "https://support.checkpoint.com/security-advisories",
            "data_url": "https://publisher.test/api",
        },
        "collection": {"adapter": "checkpoint"},
    }
    payload = [
        {
            "enable": True,
            "skId": "sk12345",
            "summary": "Security issue",
            "cveId": "CVE-2026-12345",
            "url": "https://support.checkpoint.com/results/sk/sk12345",
            "published": None,
            "updated": None,
            "products": [{"name": "Firewall", "affected": "R82 below fixed take"}],
        }
    ]
    row = catalogs.public_api(
        manifest, Client({"https://publisher.test/api": payload})
    )[0]
    assert row["published"] is None and row["modified"] is None
    assert "R82 below fixed take" in row["body"]


def test_alma_streaming_reader_rejects_excess_bytes():
    reader = catalogs.LimitedReader(io.BytesIO(b"123456"), 3)
    with pytest.raises(ValueError, match="streaming catalog"):
        reader.read(4)


def test_alma_accepts_publisher_alphanumeric_advisory_numbers(monkeypatch):
    entry = {
        "type": "security",
        "status": "final",
        "updateinfo_id": "ALSA-2025:A004",
        "updated_date": {"$date": 1735689600000},
        "issued_date": {"$date": 1735689600000},
        "title": "Security update",
        "pkglist": {"packages": []},
    }

    class Response:
        raw = io.BytesIO(json.dumps([entry]).encode())

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def raise_for_status(self):
            pass

    monkeypatch.setattr(catalogs.requests, "get", lambda *a, **k: Response())
    rows = catalogs.alma(
        {
            "source": {
                "data_url": "https://errata.almalinux.org/errata.json",
                "index_url": "https://errata.almalinux.org/",
            },
            "collection": {"max_entries": 2},
        }
    )
    assert rows[0]["id"] == "ALSA-2025:A004"


def test_nuxt_static_serializer_decodes_shared_constants_and_missing_undefined():
    data = static.nuxt_data(
        'window.__NUXT__=(function(a,b,c){return {data:[{title:a,ok:!0,missing:c}],count:b};})("Research",2);'
    )
    assert data == {
        "data": [{"title": "Research", "ok": True, "missing": None}],
        "count": 2,
    }


@pytest.mark.parametrize(
    "expression",
    [
        'fetch("https://attacker.test")',
        '(function(){throw "side effect";return {};})()',
        "({get data(){return 1;}})",
        "({data:process.env})",
        'new Function("return 1")()',
    ],
)
def test_ssr_decoder_rejects_executable_or_external_expressions(expression):
    with pytest.raises(ValueError):
        static.nuxt_data("window.__NUXT__=" + expression + ";")


def test_trendmicro_static_index_is_parsed_without_executing_javascript():
    script = 'const currentClaimsKBData = [{"kbId":"one","title":`Vendor security bulletin`,"lastUpdatedDate":"2026/11/25","firstPublishedDate":"2026/10/20","articlepublicnumber":"KA-123456",},];'
    manifest = {"source": {"index_url": "https://publisher.test/"}}
    row = catalogs.trendmicro(manifest, Client({"https://publisher.test/": script}))[0]
    assert row["id"] == "KA-123456" and row["published"] == "2026-10-20"


def test_release_cursor_stays_old_when_a_later_batch_fails_and_retry_completes(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    slug = "cve_program_records"
    delivery.save_state(slug, {"release_tag": "old", "records": {}})
    records = [
        item(
            slug,
            "CVE-2026-" + str(10000 + n),
            "https://www.cve.org/CVERecord?id=CVE-2026-" + str(10000 + n),
            "Published CVE record " + str(n),
            "Original CNA description with affected versions and original references.",
        )
        for n in range(61)
    ]

    def collect(source, state):
        state["_pending_release_tag"] = "new"
        return records

    monkeypatch.setattr(expansion, "collect", collect)
    calls = []

    def post(url, **kwargs):
        calls.append(len(kwargs["json"]))
        count = len(kwargs["json"]) if len(calls) != 2 else 0
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": count, "duplicates": 0},
        )

    monkeypatch.setattr(delivery.requests, "post", post)
    with pytest.raises(RuntimeError, match="Incomplete ingest acknowledgement"):
        expansion.run(slug)
    after = delivery.load_state(slug)
    assert after["release_tag"] == "old" and len(after["records"]) == 50
    assert "_pending_release_tag" not in after
    expansion.run(slug)
    final = delivery.load_state(slug)
    assert final["release_tag"] == "new" and len(final["records"]) == 61
    assert calls == [50, 11, 11]


def test_unexpected_empty_public_document_remains_a_failure():
    with pytest.raises(ValueError, match="no matching"):
        expansion.normalize("sophos_security", [], {}, {}, "https://www.sophos.com/")
