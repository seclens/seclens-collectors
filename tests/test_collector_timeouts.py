import json

import pytest

from run_collectors import _collector_timeout


def test_browser_timeout_does_not_change_other_collectors(tmp_path):
    (tmp_path / "manifest.json").write_text(json.dumps({"runtime": {"timeout_seconds": 420}}))
    assert _collector_timeout("browser", tmp_path, {}, 300) == 420
    assert _collector_timeout("browser", tmp_path, {"collector_timeouts": {"browser": 600}}, 300) == 600
    assert _collector_timeout("other", tmp_path / "missing", {}, 300) == 300


@pytest.mark.parametrize("value", [0, -1, 1801, True])
def test_timeout_override_cannot_be_unbounded(tmp_path, value):
    with pytest.raises(ValueError, match="bounded"):
        _collector_timeout("browser", tmp_path, {"collector_timeouts": {"browser": value}}, 300)
