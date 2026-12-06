from datetime import datetime
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import expansion_oppo as oppo


def publication(month="202611"):
    return {
        "status": "200",
        "success": True,
        "data": {
            "year_month": month,
            "critical_patch": "CVE-2026-59044;CVE-2026-53256",
            "high_patch": "CVE-2026-23184",
            "moderate_patch": "",
            "low_patch": "",
            "nsi_path": "",
        },
    }


class Browser:
    def __init__(self):
        self.closed = False
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def fetch_month(self, month):
        self.calls.append(month)
        return (
            {"status": "200", "success": True, "data": None}
            if month == "202612"
            else publication(month)
        )


def test_real_month_retains_cve_grouping_but_does_not_invent_a_publication_day():
    record = oppo.normalize_month("202611", publication())
    assert record["source"]["external_id"] == "phone:202611"
    assert record["content"]["published_at"] is None
    assert record["extra"]["report_month"] == "2026-11"
    assert record["extra"]["content_scope"] == "official_monthly_security_patch_table"
    assert "Critical:\nCVE-2026-59044;CVE-2026-53256" in record["content"]["body_text"]


def test_empty_current_month_is_skipped_and_historical_months_are_read():
    client = Browser()
    result = oppo.collect(client=client, months=["202612", "202611", "202610"])
    assert len(result["items"]) == 2
    assert result["empty_months"] == ["202612"]
    assert client.closed is True


def test_all_empty_months_are_not_reported_as_a_verified_publication():
    client = Browser()
    with pytest.raises(ValueError, match="No actual published"):
        oppo.collect(client=client, months=["202612"])
    assert client.closed is True


def test_unpublished_month_with_null_fields_is_skipped():
    payload = {
        "status": "200",
        "success": True,
        "data": {
            "year_month": None,
            "safety_title": None,
            "critical_patch": None,
            "high_patch": None,
            "moderate_patch": None,
            "low_patch": None,
            "nsi_path": None,
        },
    }
    assert oppo.normalize_month("202612", payload) is None
    payload["data"]["high_patch"] = "CVE-2026-12345"
    with pytest.raises(ValueError, match="differs"):
        oppo.normalize_month("202612", payload)


def test_failed_and_mismatched_api_responses_are_not_empty_successes():
    with pytest.raises(ValueError, match="confirm success"):
        oppo.normalize_month(
            "202611", {"success": False, "status": "403", "data": None}
        )
    with pytest.raises(ValueError, match="differs"):
        oppo.normalize_month("202611", publication("202610"))


def test_month_selection_parameters_are_bounded_and_calendar_rolls_back():
    assert oppo.recent_months(3, datetime(2026, 1, 5)) == ["202601", "202512", "202511"]
    with pytest.raises(ValueError, match="month"):
        oppo.month_value("202613")
    with pytest.raises(ValueError, match="bound"):
        oppo.collect(client=Browser(), months=["202611"] * 7)


def test_empty_or_failed_browser_client_results_are_rejected():
    browser = oppo.PublicBrowser()
    browser.call = lambda *a, **k: {"result": {"type": "string", "value": ""}}
    with pytest.raises(ValueError, match="no JSON table"):
        browser.fetch_month("202611")
    browser.call = lambda *a, **k: {"exceptionDetails": {"text": "failed"}}
    with pytest.raises(RuntimeError, match="monthly client failed"):
        browser.fetch_month("202611")


def test_partial_ack_preserves_checkpoint_for_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    records = [
        oppo.normalize_month("202611", publication()),
        oppo.normalize_month("202610", publication("202610")),
    ]
    monkeypatch.setattr(
        oppo, "collect", lambda *a: {"items": records, "empty_months": []}
    )
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": 1, "duplicates": 0},
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        oppo.run()
    assert not (tmp_path / ".state/oppo_security.json").exists()
