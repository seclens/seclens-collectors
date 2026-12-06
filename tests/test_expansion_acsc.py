import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from shared import delivery
from shared import expansion_acsc as acsc


@pytest.fixture
def releases():
    return json.loads((Path(__file__).parent / 'fixtures/acsc_official_releases.json').read_text())


def test_original_publication_date_is_separate_from_release_revision(releases):
    row = releases['ism-oscal']
    record = acsc.normalize_release('ism-oscal', row)
    assert record['content']['published_at'] == '2026-09-03T23:39:10+00:00'
    assert record['extra']['publisher_updated_at'] == '2026-09-03T23:51:36Z'
    assert record['content']['body_text'] == row['body']
    assert record['extra']['coverage_status'] == 'extra_policy_channel'
    assert record['extra']['original_alert_channel_status'] == 'blocked_network_timeout'
    assert record['extra']['full_oscal_catalog_included'] is False


def test_complete_short_e4eit_note_is_not_replaced_by_a_fabricated_catalog(releases):
    row = releases['e4eit-oscal']
    record = acsc.normalize_release('e4eit-oscal', row)
    assert record['content']['body_text'] == row['body']
    assert record['extra']['content_scope'] == 'official_security_standard_release_notes'


def test_same_numeric_release_identity_in_different_repositories_is_distinct(releases):
    first = copy.deepcopy(releases['ism-oscal'])
    second = copy.deepcopy(releases['e4eit-oscal'])
    second['id'] = first['id']
    a = acsc.normalize_release('ism-oscal', first)
    b = acsc.normalize_release('e4eit-oscal', second)
    assert a['source']['external_id'] != b['source']['external_id']


def test_drafts_dates_and_offsite_or_unrelated_repositories_are_not_ingested(releases):
    row = copy.deepcopy(releases['ism-oscal'])
    row['draft'] = True
    assert acsc.normalize_release('ism-oscal', row) is None
    row['draft'] = False
    row['published_at'] = None
    with pytest.raises(ValueError, match='publication date'):
        acsc.normalize_release('ism-oscal', row)
    row['published_at'] = releases['ism-oscal']['published_at']
    row['html_url'] = 'https://github.com/unrelated/ism-oscal/releases/tag/a'
    with pytest.raises(ValueError, match='official ACSC'):
        acsc.normalize_release('ism-oscal', row)


def test_readonly_collection_visits_both_official_catalogs(releases):
    class Client:
        def get(self, url, *a, **kw):
            repo = url.split('/')[5]
            return json.dumps([releases[repo]]).encode(), url, {}, 200
    result = acsc.collect(client=Client())
    assert len(result['items']) == 2
    assert result['items'][0]['extra']['repository'].endswith('/e4eit-oscal')


@pytest.mark.parametrize('accepted,success', [(1, False), (2, True)])
def test_full_ingest_acknowledgement_controls_checkpoint(tmp_path, monkeypatch, releases, accepted, success):
    monkeypatch.setattr(delivery, 'ROOT', tmp_path)
    monkeypatch.setenv('SECLENS_URL', 'https://ingest.test')
    monkeypatch.setenv('SECLENS_TOKEN', 'test-token')
    records = [acsc.normalize_release(repo, row) for repo, row in releases.items()]
    monkeypatch.setattr(acsc, 'collect', lambda *a: {'items': records})
    monkeypatch.setattr(delivery.requests, 'post', lambda *a, **kw: SimpleNamespace(
        raise_for_status=lambda: None, json=lambda: {'accepted': accepted, 'duplicates': 0}
    ))
    if success:
        acsc.run()
        assert (tmp_path / '.state/acsc_security_publications.json').exists()
    else:
        with pytest.raises(RuntimeError, match='Incomplete'):
            acsc.run()
        assert not (tmp_path / '.state/acsc_security_publications.json').exists()
