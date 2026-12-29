"""Evidence that goes from one system to another: here on one, on GitHub between four."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import evidence_exchange  # noqa: E402
from core import rf_core  # noqa: E402


@pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')
def test_evidence_is_verified_refused_when_changed_and_continued(tmp_path, capsys):
    here = tmp_path / 'made' / 'here'
    assert evidence_exchange.main(['make', str(here)]) == 0
    assert evidence_exchange.main(['check', str(tmp_path / 'made')]) == 0
    assert 'verified, refused when changed, and continued on' in capsys.readouterr().out
    # The check itself: evidence that arrives damaged ends it.
    proof = here / 'v5' / 'consistency.json'
    proof.write_text(evidence_exchange.other(proof.read_text(encoding='utf-8'), 'pq_signature'), encoding='utf-8')
    with pytest.raises(SystemExit, match='post-quantum signature'):
        evidence_exchange.main(['check', str(tmp_path / 'made')])


def test_two_systems_that_write_an_entry_differently_are_noticed(tmp_path, monkeypatch):
    for name in ('one', 'two'):
        (tmp_path / name).mkdir()
        (tmp_path / name / 'system.txt').write_text(f'system {name}\n', encoding='utf-8')
    monkeypatch.setattr(evidence_exchange, 'check', lambda folder: ['{"n":0.1}'])
    assert evidence_exchange.main(['check', str(tmp_path)]) == 0
    monkeypatch.setattr(evidence_exchange, 'check', lambda folder: ['{"n":0.1}' if folder.name == 'one' else '{"n":.1}'])
    with pytest.raises(AssertionError, match='system two writes the same entries in another way'):
        evidence_exchange.main(['check', str(tmp_path)])


def test_a_folder_without_evidence_is_no_success(tmp_path):
    with pytest.raises(SystemExit, match='no evidence in'):
        evidence_exchange.main(['check', str(tmp_path)])
