"""Signed key rotation on a real node: prepare, rotate, recover, resume, export, verify.

Everything the node writes here is checked by the independent verifier too.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_consistency, rf_core, rf_receipt  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load('rf_verify_rotation_core_test', 'verifier/rf_verify.py')
exporter = _load('rf_export_evidence_rotation_test', 'tools/rf_export_evidence.py')
rotate_tool = _load('rf_rotate_keys_test', 'tools/rf_rotate_keys.py')

pytestmark = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA-65')


def _point(mp, base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                        ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                        ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'),
                        ('KEY_ID_PATH', base / 'signing_key.id'),
                        ('ANCHOR_PATH', base / 'anchors.jsonl'),
                        ('LOCK_PATH', base / 'anchors.lock')):
        mp.setattr(rf_core, name, value)
    return base


@pytest.fixture
def node(tmp_path, monkeypatch):
    """A hybrid (v4) node with 2 entries and one anchor, as every node before v5."""
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    monkeypatch.delenv('RF_KEY_PASSPHRASE', raising=False)
    base = _point(monkeypatch, tmp_path / 'data')
    for n in range(2):
        rf_core.append_entry('evt', {'n': n})
    assert rf_core.create_anchor()['schema'] == 'rf.anchor.v4'
    return {'base': base, 'tmp': tmp_path, 'n': 2}


def _grow(node, count: int = 1) -> dict:
    for _ in range(count):
        rf_core.append_entry('evt', {'n': node['n']})
        node['n'] += 1
    return rf_core.create_anchor()


def _bundle(node, name='b.zip', **kwargs) -> dict:
    out = node['tmp'] / name
    out.unlink(missing_ok=True)
    exporter.export_bundle(node['base'], out)
    return verifier.verify_bundle(str(out), **kwargs)


def _healthy() -> None:
    assert rf_core.verify_chain()[0]
    ok, reason = rf_core.verify_anchors()
    assert ok, reason
    assert rf_core.verify_existing_ledger()[1][0]


def test_prepare_then_every_anchor_commits_to_the_next_keys(node):
    kit = rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    assert kit['status'] == 'prepared'
    assert (node['base'] / 'next_key.json').exists()
    anchor = _grow(node)
    assert anchor['schema'] == 'rf.anchor.v5' and anchor['next_key_digest'] == kit['next_key_digest']
    assert _grow(node)['next_key_digest'] == kit['next_key_digest']
    _healthy()
    report = _bundle(node)
    assert report['next_key_committed'] is True and report['key_rotations'] == 0
    status = rf_core.key_status()
    assert status['next_key_digest'] == kit['next_key_digest'] and status['committed_at_anchor'] == 2
    # Once an anchor has committed, the commitment is fixed for the key period.
    with pytest.raises(ValueError, match='were committed at anchor 2'):
        rf_core.prepare_next_keys(node['tmp'] / 'kit-other')


def test_prepared_keys_can_be_replaced_only_before_any_anchor_commits(node):
    rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    with pytest.raises(ValueError, match='already prepared'):
        rf_core.prepare_next_keys(node['tmp'] / 'kit2')
    replaced = rf_core.prepare_next_keys(node['tmp'] / 'kit2', replace=True)
    assert _grow(node)['next_key_digest'] == replaced['next_key_digest']


def test_a_replaced_next_key_file_cannot_change_the_commitment(node):
    rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    _grow(node)
    # Someone on the node swaps next_key.json for keys of their own.
    other = node['tmp'] / 'elsewhere'
    other.mkdir()
    staged = node['base'] / 'next_key.json'
    staged.unlink()
    record = rf_core._generate_kit(other)
    staged.write_text(json.dumps(record), encoding='utf-8')
    with pytest.raises(ValueError, match='cannot change its commitment'):
        _grow(node)


def test_planned_then_recovery_rotation_end_to_end(node):
    first_ids = rf_core.key_status()
    kit1 = rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    first_v5 = _grow(node)

    rotated = rf_core.rotate_keys(node['tmp'] / 'kit1', node['tmp'] / 'kit2')
    assert rotated['status'] == 'rotated' and rotated['mode'] == 'planned'
    assert rotated['key_id'] == kit1['key_id'] and rotated['committed_in_advance'] is True
    assert not (node['base'] / 'next_key.json').exists()
    _healthy()
    after = _grow(node, 2)
    assert after['key_id'] == kit1['key_id']
    assert after['next_key_digest'] == rotated['next_key_digest']

    # The node's keys are stolen: the owner rotates with the committed kit, without them.
    (node['base'] / 'signing_key.pem').unlink()
    (node['base'] / 'signing_key_mldsa65.pem').unlink()
    recovered = rf_core.rotate_keys(node['tmp'] / 'kit2', node['tmp'] / 'kit3', recovery=True)
    assert recovered['mode'] == 'recovery' and recovered['previous_key_id'] == kit1['key_id']
    _healthy()
    _grow(node)

    report = _bundle(node, pin_key_id=first_ids['key_id'],
                     pin_anchors=[(first_v5['seq'], first_v5['anchor_hash'])])
    assert report['status'] == 'VERIFIED' and report['key_rotations'] == 2
    assert report['key_ids'][0] == first_ids['key_id'] and report['key_ids'][-1] == recovered['key_id']
    assert report['key_rotation_anchors'] == [rotated['seq'], recovered['seq']]
    assert any('was retired by the key rotation' in w for w in report['warnings'])
    assert not any('not committed to in advance' in w for w in report['warnings'])
    status = rf_core.key_status()
    assert [r['mode'] for r in status['rotations']] == ['planned', 'recovery']
    assert status['install_pending'] is False

    # Receipts from every key period, and a consistency proof across both rotations.
    newest = len(rf_core._read_anchors())
    for seq in (1, rotated['seq'] + 1, newest):
        path = node['tmp'] / f'receipt-{seq}.json'
        path.write_bytes(rf_receipt.canonical_receipt(rf_receipt.build_receipt(node['base'], 1, seq)))
        assert verifier.verify_receipt(str(path))['status'] == 'VERIFIED'
    proof = rf_consistency.build_consistency_proof(node['base'], 1)
    assert [a['seq'] for a in proof['rotations']] == [rotated['seq'], recovered['seq']]
    path = node['tmp'] / 'proof.json'
    path.write_bytes(rf_consistency.canonical_proof(proof))
    checked = verifier.verify_consistency(str(path), pin_key_id=first_ids['key_id'])
    assert checked['key_rotations'] == 2 and checked['second_key_id'] == recovered['key_id']
    assert 'rotations' not in rf_consistency.build_consistency_proof(node['base'], newest - 1, newest)


def test_an_uncommitted_planned_rotation_from_a_v4_ledger_works_with_a_warning(node):
    kit = node['tmp'] / 'kit1'
    rf_core._generate_kit(kit)  # never committed: no prepare
    rotated = rf_core.rotate_keys(kit, node['tmp'] / 'kit2')
    assert rotated['committed_in_advance'] is False
    _healthy()
    report = _bundle(node)
    assert any('not committed to in advance' in w for w in report['warnings'])


def test_rotation_refusals(node):
    rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    _grow(node)
    stranger = node['tmp'] / 'stranger'
    rf_core._generate_kit(stranger)
    with pytest.raises(ValueError, match='not the key pair committed at anchor 2'):
        rf_core.rotate_keys(stranger, node['tmp'] / 'kit2')
    with pytest.raises(ValueError, match='commits to the keys after it'):
        rf_core.rotate_keys(node['tmp'] / 'kit1')
    with pytest.raises(ValueError, match='must differ'):
        rf_core.rotate_keys(node['tmp'] / 'kit1', node['tmp'] / 'kit1')
    with pytest.raises(ValueError, match='must not be the data directory'):
        rf_core.rotate_keys(node['base'], node['tmp'] / 'kit2')
    with pytest.raises(ValueError, match='not a complete rotation kit'):
        rf_core.rotate_keys(node['tmp'] / 'nothing-here', node['tmp'] / 'kit2')
    with pytest.raises(ValueError, match='already holds a rotation kit'):
        rf_core.rotate_keys(node['tmp'] / 'kit1', stranger)
    assert len(rf_core._read_anchors()) == 2  # nothing was written
    _healthy()


def test_a_recovery_rotation_needs_a_commitment(node):
    kit = node['tmp'] / 'kit1'
    rf_core._generate_kit(kit)
    with pytest.raises(ValueError, match='recovery rotation needs next keys committed in advance'):
        rf_core.rotate_keys(kit, node['tmp'] / 'kit2', recovery=True)


def test_an_interrupted_rotation_is_finished_by_running_it_again(node, monkeypatch):
    rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    _grow(node)

    def crash(kit):
        raise OSError('power lost')
    monkeypatch.setattr(rf_core, '_install_kit', crash)
    with pytest.raises(OSError, match='power lost'):
        rf_core.rotate_keys(node['tmp'] / 'kit1', node['tmp'] / 'kit2')
    monkeypatch.undo()
    _point(monkeypatch, node['base'])
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    # The rotation anchor is in the log, the old keys are still installed.
    assert rf_core.key_status()['install_pending'] is True
    assert rf_core.verify_anchors() == (False, 'the node keys are not the keys of the newest key '
                                        'period; if a key rotation was interrupted, finish it: '
                                        'tools/rf_rotate_keys.py rotate --kit KIT')
    with pytest.raises(ValueError, match='did not sign anchor 3'):
        _grow(node)
    assert rf_core.rotate_keys(node['tmp'] / 'kit1', node['tmp'] / 'kit2')['status'] == 'resumed'
    assert rf_core.rotate_keys(node['tmp'] / 'kit1', node['tmp'] / 'kit2')['status'] == 'already installed'
    _healthy()
    _grow(node)
    assert _bundle(node)['key_rotations'] == 1


def test_a_sealed_node_seals_its_kits(node, monkeypatch):
    monkeypatch.setenv('RF_KEY_PASSPHRASE', 'correct horse battery staple for tests')
    kit = node['tmp'] / 'kit1'
    rf_core.prepare_next_keys(kit)
    assert not (kit / 'signing_key.pem').read_bytes().startswith(b'-----BEGIN ' + b'PRIVATE KEY')
    if os.name == 'posix':  # Windows has no POSIX file modes
        assert (kit / 'signing_key.pem').stat().st_mode & 0o077 == 0
    monkeypatch.delenv('RF_KEY_PASSPHRASE')
    with pytest.raises(Exception):
        rf_core.rotate_keys(kit, node['tmp'] / 'kit2')


def test_the_command_line_tool(node, capsys):
    data = ['--data-dir', str(node['base'])]
    assert rotate_tool.main(data + ['status']) == 0
    assert json.loads(capsys.readouterr().out.split('\nrf-rotate-keys')[0])['rotations'] == []
    assert rotate_tool.main(data + ['prepare', '--kit', str(node['tmp'] / 'kit1')]) == 0
    capsys.readouterr()
    _grow(node)
    assert rotate_tool.main(data + ['rotate', '--kit', str(node['tmp'] / 'kit1'),
                                    '--new-kit', str(node['tmp'] / 'kit2')]) == 0
    out = capsys.readouterr()
    assert '"status": "rotated"' in out.out and 'Move the new kit off the node' in out.err
    assert rotate_tool.main(data + ['rotate', '--kit', str(node['tmp'] / 'kit1'),
                                    '--new-kit', str(node['tmp'] / 'kit3')]) == 0
    assert '"status": "already installed"' in capsys.readouterr().out
    assert rotate_tool.main(data + ['rotate', '--kit', str(node['tmp'] / 'nope'),
                                    '--new-kit', str(node['tmp'] / 'kit4')]) == 1
    assert rotate_tool.main(['--data-dir', str(node['tmp'] / 'empty'), 'status']) == 1


# ------------------------------------------------------------- lost kits ---
class Clock:
    """The node's clock, and the clock its key-period checks hold waits to, moved by hand."""

    def __init__(self, monkeypatch):
        self.now = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)
        monkeypatch.setattr(rf_core, '_utc_now', lambda: rf_core._rotation.format_time(self.now))
        monkeypatch.setattr(rf_core._rotation, 'utc_now', lambda: self.now)

    def tick(self, **delta) -> None:
        self.now += dt.timedelta(**delta)

    @property
    def seconds(self) -> int:
        return int(self.now.timestamp())


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def _commit_and_lose(node, clock) -> dict:
    """Commit to a kit at anchor 2, then lose it."""
    kit = rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    clock.tick(hours=1)
    _grow(node)
    shutil.rmtree(node['tmp'] / 'kit1')
    clock.tick(hours=1)
    return kit


def test_a_lost_kit_is_replaced_after_a_public_wait(node, clock):
    lost = _commit_and_lose(node, clock)
    made = rf_core.replace_lost_kit(node['tmp'] / 'kit2')
    assert made['status'] == 'replacement pending' and made['seq'] == 3
    assert made['replaces'] == lost['next_key_digest'] != made['next_key_digest']
    assert rf_core._rotation.parse_time(made['effective_at']) == clock.now + dt.timedelta(days=14)
    assert not (node['base'] / 'next_key.json').exists()
    _healthy()
    restated = {'replaced_at': 3, 'replaces': lost['next_key_digest'], 'effective_at': made['effective_at']}
    for _ in range(2):  # every anchor until it takes effect restates it
        clock.tick(days=1)
        anchor = _grow(node)
        assert anchor['kit_replacement'] == restated
        assert anchor['next_key_digest'] == made['next_key_digest']
    _healthy()
    status = rf_core.key_status()
    assert status['next_key_digest'] == lost['next_key_digest'] and status['committed_at_anchor'] == 2
    assert status['kit_replacement_pending'] == {**restated, 'next_key_digest': made['next_key_digest']}
    report = _bundle(node, now=clock.seconds)
    assert report['kit_replacements'] == [{'seq': 3, 'replaces': lost['next_key_digest'],
                                           'next_key_digest': made['next_key_digest'],
                                           'effective_at': made['effective_at'], 'status': 'pending'}]
    assert any('replaces the committed next keys (a lost kit)' in w for w in report['warnings'])

    # Until then the new kit cannot rotate, and nothing else can replace or prepare.
    with pytest.raises(ValueError, match='is the replacement made at anchor 3; it can be used from'):
        rf_core.rotate_keys(node['tmp'] / 'kit2', node['tmp'] / 'kit3')
    with pytest.raises(ValueError, match='is pending until'):
        rf_core.replace_lost_kit(node['tmp'] / 'kit-other')
    with pytest.raises(ValueError, match='is pending until'):
        rf_core.prepare_next_keys(node['tmp'] / 'kit-other')
    assert len(rf_core._read_anchors()) == 5

    clock.tick(days=12, hours=1)  # past the 14 days
    anchor = _grow(node)
    assert 'kit_replacement' not in anchor and anchor['next_key_digest'] == made['next_key_digest']
    _healthy()
    status = rf_core.key_status()
    assert status['next_key_digest'] == made['next_key_digest'] and status['committed_at_anchor'] == 3
    assert status['kit_replacement_pending'] is None
    assert status['kit_replacements'][0]['status'] == 'effective'
    rotated = rf_core.rotate_keys(node['tmp'] / 'kit2', node['tmp'] / 'kit3')
    assert rotated['status'] == 'rotated' and rotated['key_id'] == made['new_key_id']
    assert rotated['committed_in_advance'] is True
    _healthy()
    _grow(node)
    report = _bundle(node, now=clock.seconds)
    assert report['kit_replacements'][0]['status'] == 'effective'
    assert report['kit_replacements'][0]['used_at'] == rotated['seq']
    # A verifier whose clock has not reached effective_at refuses the anchors dated after it,
    # so nobody can skip the wait by dating anchors ahead.
    with pytest.raises(verifier.VerificationError, match='has not passed yet'):
        _bundle(node, now=clock.seconds - 10 * 86400)

    # Proofs across it carry the replacement's anchor; receipts of anchors signed while
    # it was pending say so.
    proof = rf_consistency.build_consistency_proof(node['base'], 2)
    assert [a['seq'] for a in proof['kit_replacements']] == [3]
    assert [a['seq'] for a in proof['rotations']] == [rotated['seq']]
    path = node['tmp'] / 'proof.json'
    path.write_bytes(rf_consistency.canonical_proof(proof))
    checked = verifier.verify_consistency(str(path), now=clock.seconds)
    assert [(e['seq'], e['status'], e['used_at']) for e in checked['kit_replacements']] == \
        [(3, 'effective', rotated['seq'])]
    receipt = node['tmp'] / 'receipt.json'
    receipt.write_bytes(rf_receipt.canonical_receipt(rf_receipt.build_receipt(node['base'], 1, 4)))
    checked = verifier.verify_receipt(str(receipt))
    assert checked['kit_replacement'] == restated
    assert any('was pending until' in w for w in checked['warnings'])


def test_the_lost_kit_found_in_time_voids_the_replacement(node, clock):
    kit = rf_core.prepare_next_keys(node['tmp'] / 'kit1')
    clock.tick(hours=1)
    _grow(node)
    clock.tick(hours=1)
    made = rf_core.replace_lost_kit(node['tmp'] / 'kit2')  # someone made one (kit1 is not lost)
    clock.tick(days=2)
    _grow(node)
    rotated = rf_core.rotate_keys(node['tmp'] / 'kit1', node['tmp'] / 'kit3')
    assert rotated['key_id'] == kit['key_id']
    assert any('replacement made at anchor 3 is void' in note for note in rotated['notes'])
    _healthy()
    clock.tick(days=20)
    assert 'kit_replacement' not in _grow(node)
    _healthy()
    report = _bundle(node, now=clock.seconds)
    assert report['kit_replacements'][0]['status'] == 'void'
    assert report['kit_replacements'][0]['voided_at'] == rotated['seq']
    assert any('is void' in w for w in report['warnings'])
    # The replacement kit never became the committed one.
    with pytest.raises(ValueError, match='not the key pair committed'):
        rf_core.rotate_keys(node['tmp'] / 'kit2', node['tmp'] / 'kit4')
    assert made['seq'] == 3


def test_a_replacement_needs_a_commitment_and_a_sane_wait(node, clock):
    with pytest.raises(ValueError, match='no anchor has committed to next keys yet'):
        rf_core.replace_lost_kit(node['tmp'] / 'kit2')
    _commit_and_lose(node, clock)
    for days in (13, 367, True, '14'):
        with pytest.raises(ValueError, match='waiting period must be 14 to 366 days'):
            rf_core.replace_lost_kit(node['tmp'] / 'kit2', wait_days=days)
    assert not (node['tmp'] / 'kit2').exists() or not any((node['tmp'] / 'kit2').iterdir())
    made = rf_core.replace_lost_kit(node['tmp'] / 'kit2', wait_days=30)
    assert rf_core._rotation.parse_time(made['effective_at']) == clock.now + dt.timedelta(days=30)
    _healthy()


def test_a_failed_replacement_writes_nothing_and_removes_its_kit(node, clock, monkeypatch):
    _commit_and_lose(node, clock)

    def fail(line):
        raise OSError('disk full')
    monkeypatch.setattr(rf_core, '_append_anchor_line', fail)
    with pytest.raises(OSError, match='disk full'):
        rf_core.replace_lost_kit(node['tmp'] / 'kit2')
    assert not (node['tmp'] / 'kit2' / 'rf-next-key.json').exists()
    assert len(rf_core._read_anchors()) == 2


def test_a_suite_v5_node_replaces_its_lost_kit_with_suite_v6_keys_and_upgrades(node, clock):
    """The owner's path: a suite v5 node whose committed kit is lost moves to rf.anchor.v6."""
    _commit_and_lose(node, clock)
    made = rf_core.replace_lost_kit(node['tmp'] / 'kit2', suite='v6')
    assert made['new_kit_suite'] == 'v6' and made['new_slh_key_id'].startswith('slhdsa-sha2-256s:')
    with pytest.raises(ValueError, match='is the replacement kit made at anchor 3'):
        rf_core.upgrade_keys(node['tmp'] / 'kit2', node['tmp'] / 'kit3')
    clock.tick(days=14, minutes=1)
    upgraded = rf_core.upgrade_keys(node['tmp'] / 'kit2', node['tmp'] / 'kit3')
    assert upgraded['suite'] == 'v6' and len(upgraded['steps']) == 1
    _healthy()
    clock.tick(hours=1)
    assert _grow(node)['schema'] == 'rf.anchor.v6'
    _healthy()
    report = _bundle(node, now=clock.seconds)
    assert report['kit_replacements'][0]['status'] == 'effective'
    assert report['signature_suites'][-1]['algorithms'] == 'Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s'


def test_the_command_line_tool_replaces_a_lost_kit(node, clock, capsys):
    _commit_and_lose(node, clock)
    data = ['--data-dir', str(node['base'])]
    assert rotate_tool.main(data + ['replace-lost-kit', '--new-kit', str(node['tmp'] / 'kit2'),
                                    '--wait-days', '13']) == 1
    assert 'waiting period must be 14 to 366 days' in capsys.readouterr().err
    assert rotate_tool.main(data + ['replace-lost-kit', '--new-kit', str(node['tmp'] / 'kit2')]) == 0
    out = capsys.readouterr()
    result = json.loads(out.out)
    assert result['status'] == 'replacement pending' and result['seq'] == 3
    assert 'set RF_KIT_REPLACEMENTS to 3' in out.err and 'Move' in out.err
    assert rotate_tool.main(data + ['status']) == 0
    status = json.loads(capsys.readouterr().out)
    assert status['kit_replacement_pending']['replaced_at'] == 3
