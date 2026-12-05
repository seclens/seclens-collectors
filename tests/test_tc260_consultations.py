import json

import pytest

from shared import tc260_publications as tc


class Client:
    def __init__(self, lists, project):
        self.lists = iter(lists)
        self.project = project
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return json.dumps(next(self.lists) if url.endswith("/list") else self.project)


def fixture():
    opinion = {
        "id": 56,
        "projectId": 572,
        "title": "关于大模型安全网关征求意见",
        "sTime": "2026-11-20 00:00:00",
        "eTime": "2026-12-20 23:59:59",
        "createTime": "2026-11-30 18:38:39",
    }
    listing = {"code": 200, "data": {"total": 1, "rows": [opinion]}}
    detail = {
        "code": 200,
        "data": {
            "id": 572,
            "recordTitle": "大模型安全网关",
            "projectContent": "本标准规定大模型网关的安全能力及评估要求，包含原始项目内容。",
            "projectOpinion": opinion,
            "personInChargePhone": "not-for-ingest",
            "zqyjgFile": {
                "id": 9609,
                "fileName": "征求意见稿.pdf",
                "fileType": "pdf",
                "filePath": tc.BASE
                + "/tc260-webapp/repo/file/SolicitationRecord/0/draft.pdf",
            },
        },
    }
    return listing, detail


def test_current_api_keeps_publication_deadline_and_real_attachments():
    listing, detail = fixture()
    client = Client([listing], detail)
    records = tc.collect({}, client)
    row = records[0]
    assert row["source"]["external_id"] == "tc260-opinion:56"
    assert row["source"]["origin_url"].endswith("id=572&type=gjbzjh")
    assert row["content"]["published_at"].startswith("2026-11-19T16:00:00")
    assert row["extra"]["deadline"] == "2026-12-20 23:59:59"
    assert row["extra"]["attachment_count"] == 1
    assert row["extra"]["attachments"][0]["url"].endswith("/draft.pdf")
    assert "not-for-ingest" not in json.dumps(row)
    assert client.calls[0][1]["params"] == {"pageNum": 1, "pageSize": 50}


@pytest.mark.parametrize(
    "listing",
    [
        {"code": 403, "data": {}},
        {"code": 200, "data": {"total": 0, "rows": []}},
        {"code": 200, "data": {"total": 2, "rows": []}},
    ],
)
def test_challenges_or_unexpected_empty_catalogs_are_failures(listing):
    with pytest.raises(ValueError):
        tc.collect({}, Client([listing], {}))


def test_truncated_pagination_never_returns_a_partial_catalog():
    listing, detail = fixture()
    listing["data"]["total"] = 2
    with pytest.raises(ValueError, match="incomplete"):
        tc.collect(
            {},
            Client([listing, {"code": 200, "data": {"total": 2, "rows": []}}], detail),
        )


def test_detail_identity_must_match_the_actual_consultation():
    listing, detail = fixture()
    detail["data"]["id"] = 999
    with pytest.raises(ValueError, match="identity mismatch"):
        tc.collect({}, Client([listing], detail))


def test_external_attachment_is_not_followed_or_promoted():
    listing, detail = fixture()
    detail["data"]["zqyjgFile"]["filePath"] = "https://unrelated.test/draft.pdf"
    with pytest.raises(ValueError, match="official public file repository"):
        tc.collect({}, Client([listing], detail))


def test_missing_historical_attachment_is_explicit_and_keeps_official_project_fields():
    listing, detail = fixture()
    detail["data"]["zqyjgFile"] = None
    row = tc.collect({}, Client([listing], detail))[0]
    assert (
        row["extra"]["attachment_count"] == 0
        and "未提供附件链接" in row["content"]["body_text"]
    )
    assert "原始项目内容" in row["content"]["body_text"]
