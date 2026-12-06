import copy
import json
from types import SimpleNamespace

import pytest

from shared import abb_publications as abb
from shared import delivery


def feed():
    return {
        "feed": {
            "entry": [
                {
                    "id": identifier,
                    "updated": "2026-12-01T00:00:00Z",
                    "content": {
                        "src": "https://psirt.abb.com/csaf/" + identifier + ".json",
                        "type": "application/json",
                    },
                }
                for identifier in ["a", "b"]
            ]
        }
    }


class Client:
    def __init__(self, catalog=None):
        self.catalog = feed() if catalog is None else catalog

    def get(self, url, hosts):
        data = (
            self.catalog
            if "feed" in url
            else {
                "document": {
                    "title": "ABB official product vulnerability and remediation",
                    "tracking": {
                        "id": "advisory",
                        "initial_release_date": "2026-11-01T00:00:00Z",
                    },
                },
                "vulnerabilities": [
                    {
                        "cve": "CVE-2026-12345",
                        "notes": [{"text": "Apply the official fixed firmware."}],
                    }
                ],
            }
        )
        return json.dumps(data).encode(), url, {}, 200


def test_acknowledged_entries_drain_without_cross_advisory_dedup():
    first = abb.collect(client=Client(), limit=1)
    state = {"manifest_hash": first["manifest_hash"], "entries": first["revisions"]}
    before = copy.deepcopy(state)
    second = abb.collect(state=state, client=Client(), limit=1)
    assert state == before
    assert first["backlog"] is True and second["backlog"] is False
    assert (
        first["items"][0]["source"]["external_id"]
        != second["items"][0]["source"]["external_id"]
    )
    assert second["items"][0]["content"]["published_at"].startswith("2026-11-01")


def test_catalog_cannot_redirect_download_to_another_publisher():
    catalog = feed()
    catalog["feed"]["entry"][0]["content"]["src"] = "https://example.org/private"
    with pytest.raises(ValueError, match="approved publisher"):
        abb.collect(client=Client(catalog))


def test_partial_ingest_does_not_commit_publisher_revisions(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "ROOT", tmp_path)
    monkeypatch.setenv("SECLENS_URL", "https://example.test")
    monkeypatch.setenv("SECLENS_TOKEN", "test-token")
    monkeypatch.setattr(abb, "Client", Client)
    monkeypatch.setattr(
        delivery.requests,
        "post",
        lambda *a, **kw: SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"accepted": 0, "duplicates": 0}
        ),
    )
    with pytest.raises(RuntimeError, match="Incomplete"):
        abb.run()
    assert not (tmp_path / ".state/abb_security.json").exists()
