from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
import json

import pytest

import run_collectors as runner
from collectors.aws_security_bulletins import collector as aws


POLICY = {"failure_backoff": {"enabled": True, "after_failures": 3, "max_minutes": 360}}


def test_backoff_is_bounded_opt_in_and_never_speeds_up_slow_sources():
    assert runner._failure_backoff_minutes("one", {}, 60, 176) == 0
    assert [
        runner._failure_backoff_minutes("one", POLICY, 60, n)
        for n in [0, 1, 2, 3, 4, 5, 176]
    ] == [0, 0, 0, 120, 240, 360, 360]
    assert runner._failure_backoff_minutes("slow", POLICY, 720, 176) == 720
    procurement = {
        **POLICY,
        "schedule_overrides": {"purchase": {"failure_backoff_max_minutes": 1440}},
    }
    assert runner._failure_backoff_minutes("purchase", procurement, 60, 176) == 1440


def test_failed_run_retains_failure_status_and_success_restores_normal_schedule(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    monkeypatch.setattr(runner, "COLLECTORS_DIR", tmp_path / "collectors")
    source = tmp_path / "collectors" / "one"
    source.mkdir(parents=True)
    (source / "collector.py").write_text("")
    (source / "manifest.json").write_text(json.dumps({"schedule": "3600"}))
    profile = {
        **POLICY,
        "run_mode": "enabled_only",
        "enabled": ["one"],
        "concurrency": 1,
        "state_file": ".state/scheduler.json",
    }
    (tmp_path / "profile.json").write_text(json.dumps(profile))
    state_path = tmp_path / ".state/scheduler.json"
    state_path.parent.mkdir()
    state_path.write_text(
        json.dumps(
            {
                "one": {
                    "consecutive_failures": 4,
                    "last_success_at": "2026-01-01T00:00:00Z",
                }
            }
        )
    )
    finished = datetime.now(timezone.utc).replace(microsecond=0)
    result = runner.CollectorResult(
        "one",
        1,
        1.0,
        "",
        "upstream failed",
        False,
        finished - timedelta(seconds=1),
        finished,
    )
    monkeypatch.setattr(runner, "_run_one_collector", lambda *a: result)
    monkeypatch.setattr(runner, "_emit_empty_heartbeat", lambda **k: True)
    args = SimpleNamespace(
        profile="profile.json", list=False, dry_run=False, fail_fast=False
    )
    assert runner._main(args) == 1
    state = json.loads(state_path.read_text())["one"]
    assert state["last_status"] == "failed" and state["last_returncode"] == 1
    assert state["consecutive_failures"] == 5 and state["retry_backoff_minutes"] == 360
    assert state["last_success_at"] == "2026-01-01T00:00:00Z"
    assert state["next_due_at"] == runner._to_utc_iso(finished + timedelta(hours=6))
    state["next_due_at"] = "2026-01-01T00:00:00Z"
    state_path.write_text(json.dumps({"one": state}))
    result = runner.CollectorResult(
        "one", 0, 1.0, "", "", False, finished, finished + timedelta(seconds=1)
    )
    assert runner._main(args) == 0
    state = json.loads(state_path.read_text())["one"]
    assert state["last_status"] == "success" and state["consecutive_failures"] == 0
    assert state["retry_backoff_minutes"] == 0
    assert state["next_due_at"] == runner._to_utc_iso(
        runner._compute_next_due(
            runner._default_anchor_for_slug("one", 60),
            60,
            result.finished_at,
            inclusive=False,
        )
    )


def test_aws_cursor_is_retained_on_partial_ack_and_advances_after_complete_ack(
    tmp_path, monkeypatch
):
    cursor = tmp_path / "state/aws.cursor"
    monkeypatch.setenv("AWS_SECURITY_BULLETINS_STATE_FILE", str(cursor))
    monkeypatch.setattr(aws, "SECLENS_URL", "https://ingest.test")
    monkeypatch.setattr(aws, "SECLENS_TOKEN", "test-token")
    aws.save_cursor("old")
    monkeypatch.setattr(
        aws,
        "fetch_feed",
        lambda: [
            {"guid": "new", "title": "New advisory"},
            {"guid": "old", "title": "Old advisory"},
        ],
    )
    monkeypatch.setattr(aws, "normalize", lambda e: {"title": e["title"]})
    ack = {"accepted": 0, "duplicates": 0}
    monkeypatch.setattr(
        aws.requests,
        "post",
        lambda *a, **k: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: ack
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        aws.main()
    assert aws.load_cursor() == "old"
    ack["duplicates"] = 1
    aws.main()
    assert aws.load_cursor() == "new" and not cursor.with_suffix(".tmp").exists()
    monkeypatch.setattr(aws, "fetch_feed", lambda: [])
    with pytest.raises(RuntimeError, match="no items"):
        aws.main()
    assert aws.load_cursor() == "new"


def test_aws_relative_cursor_override_is_independent_of_working_directory(monkeypatch):
    monkeypatch.setenv("AWS_SECURITY_BULLETINS_STATE_FILE", ".state/aws.cursor")
    assert (
        aws._state_file_path()
        == Path(aws.__file__).resolve().parents[2] / ".state/aws.cursor"
    )


@pytest.mark.parametrize("status,expected_calls", [(403, 1), (429, 3), (503, 3)])
def test_procurement_does_not_retry_permanent_rejection(
    monkeypatch, status, expected_calls
):
    from collectors.ccgp_local_procurement import collector as purchase
    import requests

    calls = []
    response = SimpleNamespace(status_code=status, reason="test")
    session = SimpleNamespace(request=lambda *a, **k: calls.append(status) or response)
    monkeypatch.setattr(purchase.time, "sleep", lambda _: None)
    with pytest.raises(requests.HTTPError):
        purchase._request_with_retry(session, "https://procurement.test")
    assert len(calls) == expected_calls


def test_chaitin_unchanged_data_is_not_resubmitted(tmp_path, monkeypatch):
    from shared import delivery
    from collectors.chaitin_vuldb import collector as chaitin

    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://ingest.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    calls = []
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **k: (
            calls.append(k["json"])
            or SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"accepted": 1, "duplicates": 0},
            )
        ),
    )
    record = {
        "source": {"external_id": "one"},
        "content": {"title": "Original"},
        "fetched_at": "first",
    }
    assert chaitin.push([record])["accepted"] == 1
    record["fetched_at"] = "later"
    assert chaitin.push([record])["unchanged"] == 1 and len(calls) == 1
