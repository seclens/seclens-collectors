from __future__ import annotations


import pytest
import requests

from shared.cnnvd_signing import (
    APP_ID,
    CNNVDAPIError,
    CNNVDSigner,
    build_sign_string,
)


class FakeResponse:
    def __init__(self, payload, status_code: int = 200):
        self.payload = payload
        self.status_code = status_code
        self.headers: dict[str, str] = {}

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[tuple[str, dict]] = []
        self.headers: dict[str, str] = {}

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if not self.responses:
            raise AssertionError(f"Unexpected request: {url}")
        return self.responses.pop(0)


def sign_ok(value="signed-token"):
    return FakeResponse({"code": 200, "success": True, "data": value})


def test_build_sign_string_post_and_get():
    assert (
        build_sign_string("POST", "/cnnvdweb/homePage/vulWarnList", "123", "abc")
        == "POST/cnnvdweb/homePage/vulWarnList123abc"
    )
    assert (
        build_sign_string(
            "GET", "/cnnvdweb/homePage/bottom", "123", "abc", {"b": 2, "a": 1}
        )
        == "GET/cnnvdweb/homePage/bottom?a=1&b=2123abc"
    )


def test_signer_uses_tourist_handshake_for_json_requests():
    session = FakeSession(
        [
            sign_ok("sign-value"),
            FakeResponse({"code": 200, "data": {"records": [{"id": "1"}]}}),
        ]
    )
    signer = CNNVDSigner(session, base_url="https://example.test")

    assert (
        signer.post_json("/cnnvdweb/homePage/vulWarnList", {"pageIndex": 1})["code"]
        == 200
    )

    sign_url, sign_kwargs = session.calls[0]
    assert sign_url == "https://example.test/cnnvdweb/tourist/sign"
    sign_headers = sign_kwargs["headers"]
    assert sign_headers["X-Appid"] == APP_ID
    assert sign_headers["X-Nonce"]
    assert sign_kwargs["json"]["signStr"] == (
        "POST/cnnvdweb/homePage/vulWarnList"
        + sign_headers["X-Timestamp"]
        + sign_headers["X-Nonce"]
    )

    list_url, list_kwargs = session.calls[1]
    assert list_url == "https://example.test/cnnvdweb/homePage/vulWarnList"
    assert list_kwargs["json"] == {"pageIndex": 1}
    assert list_kwargs["headers"]["X-Sign"] == "sign-value"
    assert list_kwargs["headers"]["X-Timestamp"] == sign_headers["X-Timestamp"]
    assert list_kwargs["headers"]["X-Nonce"] == sign_headers["X-Nonce"]


def test_signer_retries_once_on_5111_and_surfaces_other_codes():
    session = FakeSession(
        [
            sign_ok("first"),
            FakeResponse({"code": 5111, "message": "缺少必要的签名校验参数！"}),
            sign_ok("second"),
            FakeResponse({"code": 200, "data": {"ok": True}}),
        ]
    )
    signer = CNNVDSigner(session, base_url="https://example.test")
    assert signer.post_json("/cnnvdweb/homePage/vulWarnList", {})["data"] == {
        "ok": True
    }
    assert (
        len([call for call in session.calls if call[0].endswith("/tourist/sign")]) == 2
    )

    session = FakeSession(
        [sign_ok("only"), FakeResponse({"code": 4030, "message": "非法访问"})]
    )
    signer = CNNVDSigner(session, base_url="https://example.test")
    with pytest.raises(CNNVDAPIError) as excinfo:
        signer.post_json("/cnnvdweb/homePage/filterVul", {})
    assert excinfo.value.code == 4030


def make_bulletin_item():
    return {
        "id": "abc123",
        "warnName": "Example 漏洞(CVE-2026-12345)",
        "publishTime": "2026-12-03 17:03:55",
        "viewsNum": 7,
        "content": "<p>列表正文</p>",
    }


def make_detail():
    return {
        "id": "abc123",
        "warnName": "Example 漏洞(CVE-2026-12345)",
        "content": "<p>详情正文</p>",
        "technicalDetail": "<p>详情正文</p>",
        "pocContent": "",
        "fixes": "<p>升级到修复版本</p>",
        "detectionRule": "<p>检查异常调用</p>",
        "publishTime": "2026-12-03 17:03:55",
    }


def make_collector(tmp_path, responses=None):
    from collectors.cnnvd_announcement.collector import CNNVDAnnouncementCollector

    collector = CNNVDAnnouncementCollector(session=FakeSession(responses or []))
    collector.cache_file = tmp_path / ".cursor"
    return collector


def test_normalize_maps_new_fields_and_merges_detail(tmp_path):
    collector = make_collector(tmp_path)
    collector.fetch_detail = lambda warn_id: make_detail()

    bulletin = collector.normalize(make_bulletin_item())

    assert bulletin["source"]["external_id"] == "abc123"
    assert bulletin["source"]["origin_url"].endswith("/frontend/warnDetail?id=abc123")
    assert bulletin["content"]["title"] == "Example 漏洞(CVE-2026-12345)"
    assert bulletin["content"]["published_at"] == "2026-12-03T09:03:55+00:00"
    assert "详情正文" in bulletin["content"]["body_text"]
    assert bulletin["content"]["body_text"].count("详情正文") == 1
    assert "修补措施" in bulletin["content"]["body_text"]
    assert "检测规则" in bulletin["content"]["body_text"]
    assert "cve:CVE-2026-12345" in bulletin["labels"]
    assert bulletin["extra"]["warn_id"] == "abc123"
    assert bulletin["extra"]["detail_field_lengths"]["fixes"] > 0
    # Cursor advances only after delivery, never during normalization.
    assert not (tmp_path / ".cursor").exists()


def test_normalize_falls_back_to_list_content_when_detail_fails(tmp_path):
    collector = make_collector(tmp_path)
    collector.fetch_detail = lambda warn_id: None

    bulletin = collector.normalize(make_bulletin_item())

    assert "列表正文" in bulletin["content"]["body_text"]
    assert bulletin["extra"]["detail_fetched"] is False


def test_collect_skips_cursor_entries_and_stages_new_ids(tmp_path):
    collector = make_collector(tmp_path)
    items = [make_bulletin_item(), {**make_bulletin_item(), "id": "def456"}]
    collector.fetch_list = lambda params: items
    collector.fetch_detail = lambda warn_id: make_detail()

    collector.mark_processed(["abc123"])
    bulletins = collector.collect()

    assert [item["source"]["external_id"] for item in bulletins] == ["def456"]
    assert collector._last_stats["items_skipped_cache"] == 1
    assert collector._last_stats["items_created"] == 1


def test_push_failure_never_advances_cursor(tmp_path, monkeypatch):
    from collectors.cnnvd_announcement import collector as module

    bulletin = {"source": {"external_id": "abc123"}}

    class FakeCollector:
        def __init__(self):
            self.marked: list[str] = []

        def collect(self):
            return [bulletin]

        def mark_processed(self, warn_ids):
            self.marked.extend(warn_ids)

    fake = FakeCollector()
    monkeypatch.setattr(module, "SECLENS_URL", "https://example.test")
    monkeypatch.setattr(module, "SECLENS_TOKEN", "token")
    monkeypatch.setattr(module, "CNNVDAnnouncementCollector", lambda: fake)

    def failing_push(_bulletins):
        raise RuntimeError("push failed")

    monkeypatch.setattr(module, "push_to_seclens", failing_push)
    with pytest.raises(RuntimeError):
        module.main()
    assert fake.marked == []

    monkeypatch.setattr(
        module,
        "push_to_seclens",
        lambda bulletins: {"accepted": len(bulletins), "duplicates": 0},
    )
    module.main()
    assert fake.marked == ["abc123"]


def test_push_requires_complete_acknowledgement(monkeypatch):
    from collectors.cnnvd_announcement import collector as module

    class Response:
        def raise_for_status(self):
            pass

        def json(self):
            return {"accepted": 0, "duplicates": 0}

    monkeypatch.setattr(module.requests, "post", lambda *args, **kwargs: Response())
    monkeypatch.setattr(module, "SECLENS_URL", "https://example.test")
    monkeypatch.setattr(module, "SECLENS_TOKEN", "token")

    with pytest.raises(RuntimeError):
        module.push_to_seclens([{"source": {"external_id": "abc123"}}])


def test_cursor_replace_failure_preserves_acknowledged_ids(tmp_path, monkeypatch):
    from collectors.cnnvd_announcement import collector as module

    collector = make_collector(tmp_path)
    collector.mark_processed(["already-delivered"])
    before = collector.cache_file.read_bytes()

    def failing_replace(*args):
        raise OSError("Simulated disk failure")

    monkeypatch.setattr(module.os, "replace", failing_replace)
    with pytest.raises(OSError):
        collector.mark_processed(["newly-delivered"])
    assert collector.cache_file.read_bytes() == before
    assert not list(tmp_path.glob("..cursor.*"))
