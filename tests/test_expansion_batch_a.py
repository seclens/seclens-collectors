"""Regressions for publisher catalogs, provenance, dates and failed delivery."""

import copy
import json

import pytest

from shared import expansion_batch_a as batch
from shared.manifest import load_manifest_for_slug


def config(slug):
    return copy.deepcopy(load_manifest_for_slug(slug)[0]["collection"])


@pytest.mark.parametrize(
    ("value", "language", "expected"),
    [
        ("发布时间：2026年3月9日", "zh", "2026-03-08T16:00:00+00:00"),
        ("Release Date: 4 Dec 2026", "en", "2026-12-04T00:00:00+00:00"),
        ("2026-12-03 17:14:54 UTC+8", "en", "2026-12-03T09:14:54+00:00"),
        ("Nov 20, 2026", "en", "2026-11-20T00:00:00+00:00"),
        ("No publication date supplied", "en", None),
    ],
)
def test_publisher_dates_preserve_calendar_and_explicit_offset(
    value, language, expected
):
    assert batch.date_in(value, language) == expected


def test_cloud_catalog_separates_title_from_date_and_keeps_repeated_cve():
    cfg = config("ctyun_security")
    html = """<div id="notice-list">
    <a class="item" href="/notice/detail/1"><div class="titleItem">CVE-2026-12345 第一则公告</div><div class="dateItem">2026-11-13 09:31:52</div></a>
    <a class="item" href="/notice/detail/2"><div class="titleItem">CVE-2026-12345 后续公告</div><div class="dateItem">2026-11-14 09:31:52</div></a>
    </div>"""
    rows = batch.html_candidates(
        html, "https://www.ctyun.cn/notice/security", cfg, "zh"
    )
    assert len(rows) == 2
    assert rows[0]["title"] == "CVE-2026-12345 第一则公告"
    assert rows[0]["published_at"] == "2026-11-13T01:31:52+00:00"


def test_challenge_or_empty_catalog_is_an_error():
    with pytest.raises(ValueError, match="no matching"):
        batch.html_candidates(
            "<html>Enable JavaScript to continue</html>",
            "https://www.ctyun.cn/",
            config("ctyun_security"),
        )


def test_untrusted_catalog_link_never_causes_off_publisher_fetch():
    cfg = config("ctyun_security")
    cfg["link_pattern"] = "notice/detail"
    with pytest.raises(ValueError, match="outside"):
        batch.html_candidates(
            '<div id="notice-list"><a class="item" href="https://evil.example/notice/detail/1">Unauthorised link</a></div>',
            "https://www.ctyun.cn/",
            cfg,
        )


def test_document_sections_keep_independent_announcements_and_original_fragments():
    html = """<div class="post"><h2 id="first">CVE-2026-12345 安全公告</h2>
    <p>2026-11-18 官方发布的漏洞说明，包括受影响版本以及升级修复建议，请使用最新安全版本。</p>
    <h2 id="second">CVE-2026-12345 修复补充</h2>
    <p>2026-11-19 官方发布的另一则说明，针对不同部署环境提供独立的漏洞缓解方法。</p></div>"""
    rows = batch.html_sections(
        html,
        "https://cloud.baidu.com/doc/SVW/s/test",
        config("baidu_cloud_security"),
        "zh",
    )
    assert [r["id"] for r in rows] == ["first", "second"]
    assert rows[0]["url"].endswith("#first")
    assert "另一则" not in rows[0]["body"]


def test_honor_catalog_uses_public_path_and_ignores_commented_records():
    html = """<script>var data={allNewsData:[
    // {title:'Obsolete', time:'2020.1.1', pageUrl:'/content/honor/global/security/obsolete'},
    {title:'Logic Vulnerability', time:'2026.3.23', pageUrl:'/content/honor/global/security/cve-2026-31376'}]};</script>"""
    rows = batch.honor_candidates(
        html, "https://www.honor.com/global/security/", config("honor_security")
    )
    assert len(rows) == 1
    assert rows[0]["url"] == "https://www.honor.com/global/security/cve-2026-31376/"
    assert rows[0]["published_at"] == "2026-03-23T00:00:00+00:00"


def test_qnap_api_body_and_publication_date_are_authoritative():
    row = {
        "title": "Vulnerability in QNAP products",
        "bulletin_id": "QSA-26-18",
        "summary_link": "/go/security-advisory/qsa-26-18",
        "publication_date": "2026-10-22",
        "summary": "<p>Official affected versions and remediation. Update QTS to the fixed release.</p>",
    }
    result = batch.api_candidates(
        json.dumps({"success": True, "items": [row]}), config("qnap_security"), "qnap"
    )
    assert result[0]["id"] == "QSA-26-18"
    assert result[0]["published_at"] == "2026-10-22T00:00:00+00:00"
    assert "Update QTS" in result[0]["body"]
    with pytest.raises(ValueError, match="failure"):
        batch.api_candidates(
            json.dumps({"success": False, "items": [row]}),
            config("qnap_security"),
            "qnap",
        )


def test_tp_link_inline_catalog_is_parsed_as_data():
    value = {
        "21528": {
            "faqId": "21528",
            "id": "5427",
            "question": "Command injection CVE-2026-85785",
        }
    }
    html = (
        "<script>window.__SECURITY_ADVISORIES__ = " + json.dumps(value) + ";</script>"
    )
    rows = batch.tplink_candidates(html, config("tplink_security"))
    assert rows[0]["url"] == "https://www.tp-link.com/us/support/faq/5427/"
    value["21528"]["id"] = "https://evil.example"
    with pytest.raises(ValueError, match="identifier"):
        batch.tplink_candidates(
            "<script>window.__SECURITY_ADVISORIES__ = "
            + json.dumps(value)
            + ";</script>",
            config("tplink_security"),
        )


def test_failed_ingestion_does_not_save_a_completed_run(monkeypatch):
    state = {}
    saved = []
    monkeypatch.setattr(
        batch, "collect", lambda slug: [{"source": {"external_id": "one"}}]
    )
    monkeypatch.setattr(batch, "load_state", lambda slug: state)
    monkeypatch.setattr(batch, "save_state", lambda *args: saved.append(args))

    def reject(*args, **kwargs):
        raise RuntimeError("Incomplete ingest acknowledgement")

    monkeypatch.setattr(batch, "push_incremental", reject)
    with pytest.raises(RuntimeError, match="Incomplete"):
        batch.run("ctyun_security")
    assert saved == []
    assert state == {}
