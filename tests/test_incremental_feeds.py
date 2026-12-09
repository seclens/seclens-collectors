from __future__ import annotations

from types import SimpleNamespace

import pytest

from collectors.osv_vulnerabilities.collector import changed_records, normalize
from shared import delivery
from shared.feed_collector import parse_feed


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://example.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-not-a-real-token")
    return tmp_path


def item(identifier="1"):
    return {
        "source": {"external_id": identifier, "source_slug": "test"},
        "content": {"title": "Example"},
        "fetched_at": "2026-01-01T00:00:00Z",
    }


class Session:
    def __init__(self, fail_at=None):
        self.calls = []
        self.fail_at = fail_at

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def post(self, url, *, json, headers, timeout):
        self.calls.append(json)
        if len(self.calls) == self.fail_at:
            raise ConnectionError("test failure")
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"accepted": len(json), "duplicates": 0},
        )


def test_failed_delivery_never_advances_checkpoint(runtime):
    with pytest.raises(ConnectionError):
        delivery.push_incremental("test", [item()], session=Session(fail_at=1))
    assert delivery.load_state("test") == {}


def test_partial_run_resumes_only_unacknowledged_batches(runtime):
    first = Session(fail_at=2)
    with pytest.raises(ConnectionError):
        delivery.push_incremental(
            "test", [item("1"), item("2")], session=first, batch_size=1
        )
    second = Session()
    result = delivery.push_incremental("test", [item("1"), item("2")], session=second)
    assert [x["source"]["external_id"] for x in second.calls[0]] == ["2"]
    assert result["unchanged"] == 1


@pytest.mark.parametrize(
    "acknowledgement",
    [
        {"accepted": 0, "duplicates": 0},
        {"accepted": -1, "duplicates": 2},
        {"accepted": True, "duplicates": 0},
        {"accepted": "1", "duplicates": 0},
        {"accepted": 1},
        [],
    ],
)
def test_bad_server_acknowledgement_preserves_only_confirmed_batches(
    runtime, acknowledgement
):
    class BadSecondAck(Session):
        def post(self, url, **kwargs):
            response = super().post(url, **kwargs)
            if len(self.calls) == 2:
                response.json = lambda: acknowledgement
            return response

    items = [item("1"), item("2")]
    with pytest.raises(RuntimeError, match="ingest acknowledgement"):
        delivery.push_incremental("test", items, session=BadSecondAck(), batch_size=1)
    assert set(delivery.load_state("test")["records"]) == {"1"}
    retry = Session()
    delivery.push_incremental("test", items, session=retry)
    assert retry.calls == [[items[1]]]


def test_fetch_timestamp_does_not_cause_replay_but_content_update_does(runtime):
    delivery.push_incremental("test", [item()], session=Session())
    updated = item()
    updated["fetched_at"] = "2026-11-01T00:00:00Z"
    session = Session()
    assert (
        delivery.push_incremental("test", [updated], session=session)["unchanged"] == 1
    )
    assert not session.calls
    updated["content"]["title"] = "Updated"
    delivery.push_incremental("test", [updated], session=session)
    assert len(session.calls) == 1


def test_rss_atom_and_html_challenge():
    rss = "<rss><channel><item><guid>one</guid><title>Test</title><link>https://example.test/1</link><pubDate>Tue, 24 Nov 2026 10:00:00 GMT</pubDate></item></channel></rss>"
    atom = '<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>two</id><title>Atom</title><link href="/2"/><updated>2026-11-24T10:00:00Z</updated></entry></feed>'
    assert parse_feed(rss, "https://example.test/feed")[0]["id"] == "one"
    assert (
        parse_feed(atom, "https://example.test/feed")[0]["url"]
        == "https://example.test/2"
    )
    with pytest.raises(ValueError):
        parse_feed("<html><body>captcha</body></html>", "https://example.test")


def test_osv_cursor_handles_equal_timestamp_without_losing_records():
    rows = [
        "2026-11-24T10:00:00Z,PyPI/B",
        "2026-11-24T10:00:00Z,PyPI/A",
        "2026-11-23T10:00:00Z,PyPI/C",
    ]
    assert changed_records(rows, ("2026-11-24T10:00:00+00:00", "PyPI/A")) == [
        ("2026-11-24T10:00:00+00:00", "PyPI/B")
    ]
    normalized = normalize(
        {
            "id": "PYSEC-test",
            "summary": "Test",
            "published": "2020-01-01T00:00:00Z",
            "withdrawn": "2026-11-24T00:00:00Z",
        }
    )
    assert normalized["extra"]["withdrawn"]


def test_cisa_ingestion_is_incremental(runtime, monkeypatch):
    from collectors.cisa_kev_catalog.collector import push

    session = Session()
    monkeypatch.setattr(delivery.requests, "Session", lambda: session)
    assert push([item()])["accepted"] == 1
    assert push([item()])["unchanged"] == 1


def test_rsac_listing_failure_propagates():
    import requests

    from collectors.rsac_podcast.collector import RSACPodcastCollector

    class BrokenSession:
        headers = {}

        def get(self, *args, **kwargs):
            raise requests.ConnectionError("offline")

    with pytest.raises(RuntimeError):
        RSACPodcastCollector(session=BrokenSession()).collect()


def test_freebuf_challenge_is_failure(monkeypatch):
    from collectors.freebuf_community.collector import fetch_feed

    monkeypatch.setattr(
        "requests.Session",
        lambda: SimpleNamespace(
            headers={},
            get=lambda *a, **k: SimpleNamespace(
                raise_for_status=lambda: None,
                text="aliyun_waf_challenge",
                headers={"Content-Type": "text/html"},
            ),
        ),
    )
    with pytest.raises(RuntimeError):
        fetch_feed()


@pytest.mark.parametrize(
    "slug", ["cisco_psirt", "fortinet_psirt", "paloalto_security", "cert_fr_alerts"]
)
def test_official_feed_end_to_end_ingestion(runtime, monkeypatch, slug):
    from shared import feed_collector

    body = "<rss><channel><item><guid>one</guid><title>Advisory</title><link>https://example.test/one</link><description>Official impact and mitigation summary.</description></item></channel></rss>"
    response = SimpleNamespace(
        status_code=200,
        content=body.encode(),
        text=body,
        headers={"ETag": "v1"},
        raise_for_status=lambda: None,
    )
    monkeypatch.setattr(feed_collector.requests, "get", lambda *a, **kw: response)
    session = Session()
    monkeypatch.setattr(delivery.requests, "post", session.post)
    feed_collector.run_feed(slug)
    assert session.calls[0][0]["source"]["source_slug"] == slug
    if slug == "fortinet_psirt":
        assert (
            session.calls[0][0]["content"]["body_text"]
            == "Official impact and mitigation summary."
        )
        assert session.calls[0][0]["extra"]["content_scope"] == "feed_summary"
    assert delivery.load_state(slug)["etag"] == "v1"
    feed_collector.run_feed(slug)
    assert len(session.calls) == 1


def test_redhat_long_labels_preserve_full_product_metadata():
    from collectors.redhat_advisory.collector import normalize

    product = "Red Hat Enterprise Linux " + "x" * 150
    normalized = normalize({"id": "RHSA-test", "portal_product_names": [product]})
    assert len(normalized["labels"][0]) == 100
    assert normalized["extra"]["product_names"] == [product]


def test_nanosecond_dates_normalize_for_python_310():
    from shared.time_helpers import parse_datetime

    assert (
        parse_datetime("2026-11-28T02:00:11.70897738Z")
        == "2026-11-28T02:00:11.708977+00:00"
    )


@pytest.mark.parametrize("fraction", ["1", "12", "1234", "12345", "123456789"])
def test_variable_fraction_precision_for_python_310(fraction):
    from shared.time_helpers import parse_datetime

    expected = (fraction + "000000")[:6]
    assert (
        parse_datetime(f"2026-11-28T02:00:11.{fraction}Z")
        == f"2026-11-28T02:00:11.{expected}+00:00"
    )


def test_transient_connection_failure_retries_before_checkpoint(runtime, monkeypatch):
    import requests

    waits = []

    class FlakySession(Session):
        def post(self, url, **kwargs):
            if not self.calls:
                self.calls.append([])
                raise requests.ConnectionError("connection closed")
            return super().post(url, **kwargs)

    monkeypatch.setattr(delivery.time, "sleep", waits.append)
    result = delivery.push_incremental("test", [item()], session=FlakySession())
    assert result["accepted"] == 1
    assert waits == [1]
    assert delivery.load_state("test")["records"]


def test_heartbeat_retries_and_preserves_collector_failure_status(monkeypatch):
    import requests

    import run_collectors

    calls = []

    def post(url, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise requests.ReadTimeout("offline")
        return SimpleNamespace(raise_for_status=lambda: None)

    monkeypatch.setattr(run_collectors, "HEARTBEAT_SESSION", SimpleNamespace(post=post))
    monkeypatch.setattr(run_collectors.time, "sleep", lambda value: None)
    result = SimpleNamespace(returncode=1, timed_out=False)
    assert run_collectors._emit_empty_heartbeat(
        slug="test",
        result=result,
        env={"SECLENS_URL": "https://example.test", "SECLENS_TOKEN": "test"},
        timeout_seconds=10,
    )
    assert len(calls) == 2
    assert calls[-1]["headers"]["X-SecLens-Heartbeat-Status"] == "failed"


def test_tencent_parser_stops_at_json_value_and_reports_challenge():
    from collectors.tencent_cloud_security.collector import _extract_async_payload

    html = "<script>window['__ASYNC_DATA__'] = [[],{}];</script><script>window.other=[1,2];</script>"
    assert _extract_async_payload(html) == [[], {}]
    with pytest.raises(RuntimeError, match="bot verification"):
        _extract_async_payload("<script>EO_Bot_Ssid=challenge</script>")


def test_tencent_does_not_advance_cursor_before_ingest_ack(runtime, monkeypatch):
    from datetime import datetime, timezone

    import requests

    from collectors.tencent_cloud_security import collector as module

    collector = module.TencentCloudCollector(state_path=runtime / "tencent.cursor")
    published = datetime(2026, 11, 28, tzinfo=timezone.utc)
    summary = SimpleNamespace(begin_time=published)
    monkeypatch.setattr(collector, "fetch_summaries", lambda: [summary])
    monkeypatch.setattr(collector, "fetch_detail", lambda row: row)
    monkeypatch.setattr(
        collector,
        "normalize",
        lambda row: {"content": {"published_at": published.isoformat()}},
    )
    monkeypatch.setattr(module, "TencentCloudCollector", lambda: collector)
    monkeypatch.setattr(module, "SECLENS_URL", "https://example.test")
    monkeypatch.setattr(module, "SECLENS_TOKEN", "test")

    def fail(items):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(module, "push_to_seclens", fail)
    with pytest.raises(requests.ConnectionError):
        module.main()
    assert not collector.state_path.exists()
    monkeypatch.setattr(
        module, "push_to_seclens", lambda items: {"accepted": 1, "duplicates": 0}
    )
    module.main()
    assert collector.load_cursor() == published
