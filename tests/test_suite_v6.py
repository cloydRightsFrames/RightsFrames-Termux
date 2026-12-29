"""Signature suite v6: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s (rf.anchor.v6).

A new node signs with all three; a suite v5 node (Ed25519 + ML-DSA-65) moves to them
with signed rotations. Everything the node writes is checked by the independent
verifier, and every v6 rule is checked against forgeries: each of the three signatures,
the rotation signatures, the downgrade rules and the SLH-DSA key carried by receipts
and consistency proofs. SLH-DSA signing takes about a second, so the two module-scoped
ledgers are built once and read by many tests.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_consistency, rf_core, rf_keys, rf_keyseal, rf_receipt, rf_signer  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load('rf_verify_suite_v6_test', 'verifier/rf_verify.py')
exporter = _load('rf_export_evidence_suite_v6_test', 'tools/rf_export_evidence.py')
rotate_tool = _load('rf_rotate_keys_suite_v6_test', 'tools/rf_rotate_keys.py')
seal_tool = _load('rf_seal_keys_suite_v6_test', 'tools/rf_seal_keys.py')
demo = _load('rf_demo_suite_v6_test', 'tools/rf_demo.py')
slhdsa = _load('rf_slhdsa_suite_v6_test', 'verifier/rf_slhdsa.py')

pytestmark = [pytest.mark.suite_v6,
              pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')]

V6 = 'Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s'
V5 = 'Ed25519 + ML-DSA-65'
PASS = 'correct horse battery staple for suite v6'
Failure = verifier.VerificationError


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


def _environment(mp, suite: str) -> None:
    mp.setenv('RF_PQ_SIGNING', 'auto')
    mp.setenv('RF_SIGNATURE_SUITE', suite)
    for name in (rf_keyseal.ENV_PASSPHRASE, rf_keyseal.ENV_PASSPHRASE_FILE, rf_keyseal.ENV_REQUIRE_SEALED,
                 *rf_signer.COMMAND_VARIABLES.values()):
        mp.delenv(name, raising=False)


def _grow(count: int = 1, start: int = 100) -> dict:
    for n in range(count):
        rf_core.append_entry('evt', {'n': start + n})
    return rf_core.create_anchor()


def _healthy() -> None:
    assert rf_core.verify_chain()[0]
    ok, reason = rf_core.verify_anchors()
    assert ok, reason


def _ids(anchor: dict) -> tuple:
    return anchor['key_id'], anchor['pq_key_id'], anchor.get('slh_key_id')


def _write(path: Path, document: dict) -> str:
    path.write_text(json.dumps(document, sort_keys=True, separators=(',', ':')) + '\n', encoding='utf-8')
    return str(path)


def _flip(text: str) -> str:
    raw = bytearray(base64.b64decode(text))
    raw[7] ^= 0x01
    return base64.b64encode(bytes(raw)).decode('ascii')


def _forge(tmp: Path, members: dict, name: str, anchors: list | None = None, **replace) -> str:
    """Write a bundle with replaced members and a manifest made consistent with them."""
    members = dict(members, **replace)
    if anchors is not None:
        members['anchors.jsonl'] = demo.join_jsonl(anchors)
    path = tmp / name
    demo.write_bundle(path, demo.reseal_manifest(members))
    return str(path)


@pytest.fixture(scope='module')
def fresh(tmp_path_factory):
    """A suite v6 node from its first key: anchor, commitment, planned rotation, anchor."""
    tmp = tmp_path_factory.mktemp('fresh-v6')
    with pytest.MonkeyPatch.context() as mp:
        _environment(mp, 'v6')
        base = _point(mp, tmp / 'data')
        a1 = _grow(3, 0)
        first = rf_core.key_status()
        kit1 = rf_core.prepare_next_keys(tmp / 'kit1')
        a2 = rf_core.create_anchor()
        rotated = rf_core.rotate_keys(tmp / 'kit1', tmp / 'kit2')
        a4 = _grow(1, 3)
        _healthy()
        status = rf_core.key_status()
    bundle = tmp / 'bundle.zip'
    manifest = exporter.export_bundle(base, bundle)
    anchors = demo.split_jsonl((base / 'anchors.jsonl').read_bytes())
    return {'tmp': tmp, 'base': base, 'bundle': bundle, 'members': demo.read_bundle(bundle),
            'manifest': manifest, 'anchors': anchors, 'first': first, 'kit1': kit1, 'kit2': tmp / 'kit2',
            'rotated': rotated, 'status': status, 'a1': a1, 'a2': a2, 'a4': a4}


@pytest.fixture(scope='module')
def upgraded(tmp_path_factory):
    """A suite v5 node moved to suite v6 by the two-step upgrade (its commitment named v5 keys)."""
    tmp = tmp_path_factory.mktemp('upgraded-v6')
    with pytest.MonkeyPatch.context() as mp:
        _environment(mp, 'v5')
        base = _point(mp, tmp / 'data')
        b1 = _grow(3, 0)
        first = rf_core.key_status()
        kit1 = rf_core.prepare_next_keys(tmp / 'kit1')
        b2 = rf_core.create_anchor()
        result = rf_core.upgrade_keys(tmp / 'kit1', tmp / 'kit-v6')
        b5 = _grow(1, 3)
        _healthy()
        status = rf_core.key_status()
    bundle = tmp / 'bundle.zip'
    manifest = exporter.export_bundle(base, bundle)
    anchors = demo.split_jsonl((base / 'anchors.jsonl').read_bytes())
    return {'tmp': tmp, 'base': base, 'bundle': bundle, 'members': demo.read_bundle(bundle),
            'manifest': manifest, 'anchors': anchors, 'first': first, 'kit1': kit1, 'result': result,
            'status': status, 'b1': b1, 'b2': b2, 'b5': b5}


def test_a_build_without_ml_dsa_87_fails_before_writing_anything(tmp_path, monkeypatch):
    """A cryptography build with ML-DSA-65 but not ML-DSA-87 (an old phone package)."""
    _environment(monkeypatch, 'v5')
    base = _point(monkeypatch, tmp_path / 'data')
    rf_core.create_anchor()
    before = sorted(p.name for p in base.iterdir()), (base / 'anchors.jsonl').read_bytes()
    monkeypatch.setitem(rf_core._PQ_PROBE, 'mldsa87', False)
    unavailable = r'ML-DSA-87 is unavailable in this cryptography build \(cryptography [0-9.]+\): install'
    with pytest.raises(RuntimeError, match=unavailable):
        rf_core.upgrade_keys(None, tmp_path / 'kit')
    with pytest.raises(RuntimeError, match=unavailable):
        rf_core.prepare_next_keys(tmp_path / 'kit', suite='v6')
    assert (sorted(p.name for p in base.iterdir()), (base / 'anchors.jsonl').read_bytes()) == before
    assert not (tmp_path / 'kit').exists()
    assert rf_core.mldsa_available(rf_keys.MLDSA65) and not rf_core.mldsa_available(rf_keys.MLDSA87)

    monkeypatch.delenv('RF_SIGNATURE_SUITE')  # a new node makes suite v6 keys by default
    fresh = _point(monkeypatch, tmp_path / 'fresh')
    with pytest.raises(ValueError, match=r'post-quantum anchor signing unavailable: ML-DSA-87 .*'
                                         r'or keep suite v5 \(RF_SIGNATURE_SUITE=v5\)'):
        rf_core.create_anchor()
    assert not (fresh / 'anchors.jsonl').exists() or not (fresh / 'anchors.jsonl').read_bytes()


# ------------------------------------------------------------------ a new suite v6 node


def test_a_new_node_signs_rf_anchor_v6_with_three_keys(fresh):
    anchors = fresh['anchors']
    assert [a['schema'] for a in anchors] == ['rf.anchor.v6'] * 4
    assert anchors[0]['next_key_digest'] is None  # no commitment yet
    assert anchors[1]['next_key_digest'] == fresh['kit1']['next_key_digest'] == verifier.next_key_digest(
        fresh['kit1']['key_id'], fresh['kit1']['pq_key_id'], fresh['kit1']['slh_key_id'])
    first = fresh['first']
    assert first['suite'] == 'v6' and first['key_id'].startswith('ed25519:')
    assert first['pq_key_id'].startswith('mldsa87:') and first['slh_key_id'].startswith('slhdsa-sha2-256s:')
    assert _ids(anchors[0]) == (first['key_id'], first['pq_key_id'], first['slh_key_id'])
    for anchor in anchors:
        assert len(base64.b64decode(anchor['slh_signature'])) == 29792
        assert len(base64.b64decode(anchor['pq_signature'])) == 4627
    rotation = anchors[2]
    assert rotation['rotation']['mode'] == 'planned' and rotation['rotation']['prev_slh_key_id'] == first['slh_key_id']
    assert {'rotation_signature', 'rotation_pq_signature', 'rotation_slh_signature'} <= set(rotation)
    assert _ids(rotation) == (fresh['kit1']['key_id'], fresh['kit1']['pq_key_id'], fresh['kit1']['slh_key_id'])
    assert anchors[3]['next_key_digest'] == fresh['rotated']['next_key_digest']
    base = fresh['base']
    assert (base / 'signing_key_mldsa87.pem').is_file() and (base / 'signing_key_slhdsa.pem').is_file()
    assert not (base / 'signing_key_mldsa65.pem').exists()
    assert rf_keys.data_dir_suite(base) is rf_keys.SUITE_V6
    assert fresh['status']['suite'] == 'v6' and fresh['status']['custody'] == {
        'ed25519': 'file', 'mldsa87': 'file', 'slhdsa': 'file'}
    kit2 = json.loads((fresh['kit2'] / rf_core.KIT_MANIFEST_NAME).read_text())
    assert kit2['schema'] == rf_core.NEXT_KEY_SCHEMAS['v6'] and kit2['slh_key_id'].startswith('slhdsa')


def test_the_v6_bundle_verifies_with_every_key_pinned(fresh):
    manifest, first, kit1 = fresh['manifest'], fresh['first'], fresh['kit1']
    assert manifest['schema'] == 'rf.evidence.v4'
    assert {'signing_key_mldsa87.pub.pem', 'signing_key_slhdsa.pub.pem'} <= set(manifest['files'])
    assert 'signing_key_mldsa65.pub.pem' not in manifest['files']
    assert (manifest['key_id'], manifest['pq_key_id'], manifest['slh_key_id']) == \
        (kit1['key_id'], kit1['pq_key_id'], kit1['slh_key_id'])
    a4 = fresh['a4']
    report = verifier.verify_bundle(str(fresh['bundle']), pin_key_id=first['key_id'],
                                    pin_pq_key_id=first['pq_key_id'], pin_slh_key_id=first['slh_key_id'],
                                    pin_anchors=[(4, a4['anchor_hash'])], require_pq=True, require_slh=True)
    assert report['status'] == 'VERIFIED' and report['trust_level'] == 'anchor_pinned'
    assert report['slh_anchors'] == 4 and report['slh_protected_through_entry'] == 4
    assert report['signature_suites'] == [{'from_anchor': 1, 'to_anchor': 4, 'algorithms': V6}]
    assert report['key_rotations'] == 1 and report['slh_key_id'] == kit1['slh_key_id']
    assert report['slh_key_ids'] == [first['slh_key_id'], kit1['slh_key_id']]
    assert any(f"pinned key {first['slh_key_id']} was retired by the key rotation at anchor 3" in w
               for w in report['warnings'])
    # Without pins the same bundle is only self-consistent.
    assert verifier.verify_bundle(str(fresh['bundle']))['trust_level'] == 'internal_only'


def test_v6_receipts_and_consistency_proofs_carry_the_slh_dsa_key(fresh):
    base, tmp, first, kit1 = fresh['base'], fresh['tmp'], fresh['first'], fresh['kit1']
    for entry, seq in ((2, 1), (4, 4)):
        receipt = rf_receipt.build_receipt(base, entry, anchor_seq=seq)
        assert rf_receipt.SLH_KEY_FIELD in receipt
        report = verifier.verify_receipt(_write(tmp / f'receipt-{seq}.json', receipt),
                                         pin_anchors=[(seq, fresh['anchors'][seq - 1]['anchor_hash'])],
                                         require_slh=True)
        assert report['status'] == 'VERIFIED' and report['trust_level'] == 'anchor_pinned'
        assert report['signature_suite'] == V6
        assert report['slh_key_id'] == (first if seq == 1 else kit1)['slh_key_id']
    proof = rf_consistency.build_consistency_proof(base, 1)
    assert [a['seq'] for a in proof['rotations']] == [3] and rf_consistency.SLH_KEY_FIELD in proof
    report = verifier.verify_consistency(_write(tmp / 'proof.json', proof), pin_slh_key_id=first['slh_key_id'],
                                         pin_anchors=[(1, fresh['a1']['anchor_hash'])], require_slh=True)
    assert report['status'] == 'VERIFIED' and report['key_rotations'] == 1
    assert report['first_signature_suite'] == report['second_signature_suite'] == V6
    assert (report['slh_key_id'], report['second_slh_key_id']) == (first['slh_key_id'], kit1['slh_key_id'])
    # The first anchor predates the ledger's first commitment: the proof says so.
    assert any('before its ledger committed to next keys' in w for w in report['warnings'])


@pytest.mark.parametrize('seq, field, error', [
    (1, 'signature', 'anchor signature invalid at 1'),
    (1, 'pq_signature', 'post-quantum signature invalid at anchor 1'),
    (1, 'slh_signature', 'SLH-DSA signature invalid at anchor 1'),
    (4, 'slh_signature', 'SLH-DSA signature invalid at anchor 4'),
    (3, 'rotation_signature', 'rotation signature of the previous Ed25519 key invalid at anchor 3'),
    (3, 'rotation_pq_signature', 'rotation signature of the previous ML-DSA-87 key invalid at anchor 3'),
    (3, 'rotation_slh_signature', 'rotation signature of the previous SLH-DSA key invalid at anchor 3'),
])
def test_every_v6_signature_is_checked(fresh, tmp_path, seq, field, error):
    anchors = [dict(a) for a in fresh['anchors']]
    anchors[seq - 1][field] = _flip(anchors[seq - 1][field])
    with pytest.raises(Failure, match=error):
        verifier.verify_bundle(_forge(tmp_path, fresh['members'], 'flipped.zip', anchors))


@pytest.mark.parametrize('seq, field', [(1, 'slh_signature'), (1, 'slh_key_id'), (3, 'rotation_slh_signature')])
def test_a_v6_signature_or_key_cannot_be_stripped(fresh, tmp_path, seq, field):
    anchors = [dict(a) for a in fresh['anchors']]
    del anchors[seq - 1][field]
    with pytest.raises(Failure, match=f'anchor {seq} has unexpected fields'):
        verifier.verify_bundle(_forge(tmp_path, fresh['members'], 'stripped.zip', anchors))


@pytest.mark.parametrize('change, error', [
    ({'schema': 'rf.anchor.v5'}, 'signature suite downgrade at anchor 4'),
    ({'schema': 'rf.anchor.v4'}, 'next-key commitment downgrade at anchor 4'),
    ({'schema': 'rf.anchor.v2'}, 'post-quantum downgrade at anchor 4'),
    ({'next_key_digest': None}, 'next-key commitment downgrade at anchor 4'),
])
def test_a_v6_ledger_never_downgrades(fresh, tmp_path, change, error):
    anchors = [dict(a) for a in fresh['anchors']]
    anchors[3].update(change)
    with pytest.raises(Failure, match=error):
        verifier.verify_bundle(_forge(tmp_path, fresh['members'], 'downgraded.zip', anchors))


def test_slh_dsa_pins_and_the_manifest_summary(fresh, tmp_path):
    bundle, members = str(fresh['bundle']), fresh['members']
    other = rf_keys.key_id(rf_keys.SLHDSA, bytes(64))
    with pytest.raises(Failure, match='SLH-DSA key .* does not match pinned key'):
        verifier.verify_bundle(bundle, pin_slh_key_id=other)
    manifest = json.loads(members['manifest.json'])
    manifest['slh_key_id'] = other
    forged = tmp_path / 'summary.zip'
    demo.write_bundle(forged, dict(members, **{'manifest.json': demo.canonical_json(manifest).encode()}))
    with pytest.raises(Failure, match='manifest SLH-DSA key summary does not match bundle'):
        verifier.verify_bundle(str(forged))
    # Another SLH-DSA key in the bundle: the newest key period's anchors name the real one.
    stranger = rf_keys.public_pem(rf_keys.generate(rf_keys.SLHDSA).public_key())
    with pytest.raises(Failure):
        verifier.verify_bundle(_forge(tmp_path, members, 'swapped.zip',
                                      **{'signing_key_slhdsa.pub.pem': stranger}))


def test_the_slh_dsa_key_field_of_receipts_and_proofs(fresh, upgraded, tmp_path):
    receipt = rf_receipt.build_receipt(fresh['base'], 1, anchor_seq=1)
    missing = dict(receipt)
    del missing[rf_receipt.SLH_KEY_FIELD]
    with pytest.raises(Failure, match='receipt anchor is rf.anchor.v6 but the receipt has no SLH-DSA key'):
        verifier.verify_receipt(_write(tmp_path / 'missing.json', missing))
    swapped = dict(receipt, **{rf_receipt.SLH_KEY_FIELD: rf_keys.public_pem(
        rf_keys.generate(rf_keys.SLHDSA).public_key()).decode()})
    with pytest.raises(Failure, match='SLH-DSA key identity mismatch at anchor 1'):
        verifier.verify_receipt(_write(tmp_path / 'swapped.json', swapped))
    with pytest.raises(Failure, match='receipt SLH-DSA key .* does not match pinned key'):
        verifier.verify_receipt(_write(tmp_path / 'r.json', receipt),
                                pin_slh_key_id=rf_keys.key_id(rf_keys.SLHDSA, bytes(64)))
    v5_receipt = rf_receipt.build_receipt(upgraded['base'], 1, anchor_seq=2)
    assert rf_receipt.SLH_KEY_FIELD not in v5_receipt
    extra = dict(v5_receipt, **{rf_receipt.SLH_KEY_FIELD: receipt[rf_receipt.SLH_KEY_FIELD]})
    with pytest.raises(Failure, match='carries an SLH-DSA key but its anchor is not rf.anchor.v6'):
        verifier.verify_receipt(_write(tmp_path / 'extra.json', extra))
    with pytest.raises(Failure, match=r'anchor carries no SLH-DSA signature \(--require-slh-dsa\)'):
        verifier.verify_receipt(_write(tmp_path / 'v5.json', v5_receipt), require_slh=True)
    proof = rf_consistency.build_consistency_proof(fresh['base'], 1)
    del proof[rf_consistency.SLH_KEY_FIELD]
    with pytest.raises(Failure, match='has no SLH-DSA key'):
        verifier.verify_consistency(_write(tmp_path / 'proof.json', proof))


# ------------------------------------------------------------------ upgrades from suite v5


def test_the_two_step_upgrade_from_suite_v5(upgraded):
    anchors, first, kit1 = upgraded['anchors'], upgraded['first'], upgraded['kit1']
    assert [a['schema'] for a in anchors] == ['rf.anchor.v4', 'rf.anchor.v5', 'rf.anchor.v5',
                                              'rf.anchor.v6', 'rf.anchor.v6']
    result = upgraded['result']
    assert result['status'] == 'upgraded' and result['suite'] == 'v6' and len(result['steps']) == 2
    # Step 1 installs the committed suite v5 kit and commits to suite v6 keys made on the node.
    step1, step2 = anchors[2], anchors[3]
    assert _ids(step1)[:2] == (kit1['key_id'], kit1['pq_key_id'])
    assert step1['next_key_digest'] == verifier.next_key_digest(*_ids(step2))
    # Step 2 rotates from suite v5 keys: no previous SLH-DSA key, so no SLH-DSA rotation signature.
    assert step2['rotation']['prev_slh_key_id'] is None and step2['rotation']['prev_slh_public_key'] is None
    assert 'rotation_slh_signature' not in step2 and 'rotation_pq_signature' in step2
    assert anchors[4]['next_key_digest'] == result['next_key_digest']
    base = upgraded['base']
    assert not (base / rf_core.BRIDGE_KIT_NAME).exists()
    assert not (base / 'signing_key_mldsa65.pem').exists() and not (base / 'signing_key_mldsa65.pub.pem').exists()
    assert upgraded['status']['suite'] == 'v6' and upgraded['status']['upgrade_in_progress'] is False
    assert [r['schema'] for r in upgraded['status']['rotations']] == ['rf.anchor.v5', 'rf.anchor.v6']
    report = verifier.verify_bundle(str(upgraded['bundle']), pin_key_id=first['key_id'],
                                    pin_pq_key_id=first['pq_key_id'], require_slh=True,
                                    pin_anchors=[(1, upgraded['b1']['anchor_hash'])])
    assert report['status'] == 'VERIFIED' and report['trust_level'] == 'anchor_pinned'
    assert report['signature_suites'] == [{'from_anchor': 1, 'to_anchor': 3, 'algorithms': V5},
                                          {'from_anchor': 4, 'to_anchor': 5, 'algorithms': V6}]
    assert report['key_rotations'] == 2 and report['slh_anchors'] == 2
    assert report['pq_key_ids'][0].startswith('mldsa65:') and report['pq_key_ids'][-1].startswith('mldsa87:')
    assert upgraded['manifest']['schema'] == 'rf.evidence.v4'
    assert not any('not committed to in advance' in w for w in report['warnings'])


def test_receipts_and_proofs_across_the_upgrade(upgraded, tmp_path):
    base = upgraded['base']
    for seq, suite in ((1, V5), (2, V5), (3, V5), (4, V6), (5, V6)):
        receipt = rf_receipt.build_receipt(base, 1, anchor_seq=seq)
        assert (rf_receipt.SLH_KEY_FIELD in receipt) == (suite == V6)
        report = verifier.verify_receipt(_write(tmp_path / f'r{seq}.json', receipt))
        assert report['status'] == 'VERIFIED' and report['signature_suite'] == suite
    proof = rf_consistency.build_consistency_proof(base, 1)
    assert [a['seq'] for a in proof['rotations']] == [3, 4] and rf_consistency.SLH_KEY_FIELD not in proof
    report = verifier.verify_consistency(_write(tmp_path / 'p.json', proof), require_slh=True,
                                         pin_key_id=upgraded['first']['key_id'],
                                         pin_anchors=[(1, upgraded['b1']['anchor_hash'])])
    assert report['status'] == 'VERIFIED' and report['key_rotations'] == 2
    assert (report['first_signature_suite'], report['second_signature_suite']) == (V5, V6)
    assert any('predates next-key commitments' in w for w in report['warnings'])
    # From the v5 commitment on, the proof needs no such warning.
    proof = rf_consistency.build_consistency_proof(base, 2)
    report = verifier.verify_consistency(_write(tmp_path / 'p2.json', proof))
    assert report['status'] == 'VERIFIED'
    assert not any('predates' in w or 'before its ledger committed' in w for w in report['warnings'])
    with pytest.raises(Failure, match=r'second_anchor carries no SLH-DSA signature \(--require-slh-dsa\)'):
        verifier.verify_consistency(_write(tmp_path / 'p3.json', rf_consistency.build_consistency_proof(
            base, 1, 2)), require_slh=True)


def _v5_node(mp, tmp: Path, anchors: int = 1) -> Path:
    _environment(mp, 'v5')
    base = _point(mp, tmp / 'data')
    for n in range(anchors):
        _grow(2, n * 2)
    return base


def test_one_step_upgrade_when_the_commitment_names_suite_v6_keys(tmp_path, monkeypatch, capsys):
    base = _v5_node(monkeypatch, tmp_path)
    data = ['--data-dir', str(base)]
    assert rotate_tool.main(data + ['prepare', '--kit', str(tmp_path / 'kit1'), '--suite', 'v6']) == 0
    prepared = json.loads(capsys.readouterr().out.split('\nrf-rotate-keys')[0])
    assert prepared['suite'] == 'v6' and prepared['slh_key_id'].startswith('slhdsa-sha2-256s:')
    committed = rf_core.create_anchor()
    assert committed['schema'] == 'rf.anchor.v5'  # a v5 anchor may commit to suite v6 keys
    assert committed['next_key_digest'] == verifier.next_key_digest(
        prepared['key_id'], prepared['pq_key_id'], prepared['slh_key_id'])
    assert rotate_tool.main(data + ['upgrade', '--kit', str(tmp_path / 'kit1'),
                                    '--new-kit', str(tmp_path / 'kit2')]) == 0
    out = capsys.readouterr()
    result = json.loads(out.out)
    assert result['status'] == 'upgraded' and len(result['steps']) == 1
    assert 'now signs rf.anchor.v6' in out.err
    rotation = rf_core._read_anchors()[-1]
    assert rotation['schema'] == 'rf.anchor.v6' and rotation['rotation']['prev_next_key_digest'] == \
        committed['next_key_digest']
    _healthy()
    bundle = tmp_path / 'b.zip'
    exporter.export_bundle(base, bundle)
    report = verifier.verify_bundle(str(bundle), require_slh=True)
    assert report['signature_suites'] == [{'from_anchor': 1, 'to_anchor': 2, 'algorithms': V5},
                                          {'from_anchor': 3, 'to_anchor': 3, 'algorithms': V6}]


def test_an_upgrade_without_a_commitment_is_reported_as_not_committed_in_advance(tmp_path, monkeypatch):
    base = _v5_node(monkeypatch, tmp_path)
    result = rf_core.upgrade_keys(None, tmp_path / 'kit-v6')
    assert result['status'] == 'upgraded' and len(result['steps']) == 1
    assert result['steps'][0]['committed_in_advance'] is False
    assert [a['schema'] for a in rf_core._read_anchors()] == ['rf.anchor.v4', 'rf.anchor.v6']
    _healthy()
    bundle = tmp_path / 'b.zip'
    exporter.export_bundle(base, bundle)
    report = verifier.verify_bundle(str(bundle))
    assert any('not committed to in advance' in w for w in report['warnings'])


def test_an_interrupted_upgrade_finishes_when_run_again(tmp_path, monkeypatch):
    base = _v5_node(monkeypatch, tmp_path)
    rf_core.prepare_next_keys(tmp_path / 'kit1')
    rf_core.create_anchor()
    real_install = rf_core._install_kit
    installs = []

    def crash_on_the_v6_install(kit):
        installs.append(kit['suite'].name)
        if kit['suite'] is rf_keys.SUITE_V6:
            raise OSError('power lost')
        real_install(kit)
    monkeypatch.setattr(rf_core, '_install_kit', crash_on_the_v6_install)
    with pytest.raises(OSError, match='power lost'):
        rf_core.upgrade_keys(tmp_path / 'kit1', tmp_path / 'kit-v6')
    monkeypatch.setattr(rf_core, '_install_kit', real_install)
    assert installs == ['v5', 'v6']
    status = rf_core.key_status()
    assert status['upgrade_in_progress'] is True and status['install_pending'] is True
    assert rf_core.verify_anchors()[0] is False
    result = rf_core.upgrade_keys(tmp_path / 'kit1', tmp_path / 'kit-v6')
    assert result['status'] == 'upgraded' and result['steps'][0]['status'] == 'resumed'
    assert not (base / rf_core.BRIDGE_KIT_NAME).exists()
    _healthy()
    assert _grow(1)['schema'] == 'rf.anchor.v6'


def test_upgrade_refusals(fresh, tmp_path, monkeypatch):
    _environment(monkeypatch, 'v5')
    _point(monkeypatch, tmp_path / 'empty')
    with pytest.raises(ValueError, match='no anchors yet'):
        rf_core.upgrade_keys(None, tmp_path / 'kit-a')
    _grow(1)
    rf_core.prepare_next_keys(tmp_path / 'kit1')
    with pytest.raises(ValueError, match='prepared but no anchor has committed'):
        rf_core.upgrade_keys(None, tmp_path / 'kit-a')
    rf_core.create_anchor()
    with pytest.raises(ValueError, match=r'give their kit \(--kit\)'):
        rf_core.upgrade_keys(None, tmp_path / 'kit-a')
    stranger = tmp_path / 'stranger'
    rf_core._generate_kit(stranger)
    with pytest.raises(ValueError, match='is not the kit committed at anchor 2'):
        rf_core.upgrade_keys(stranger, tmp_path / 'kit-a')
    assert len(rf_core._read_anchors()) == 2 and rf_core.node_suite() is rf_keys.SUITE_V5
    # A suite v6 node does not upgrade, and never goes back to suite v5 keys.
    copy = tmp_path / 'v6'
    shutil.copytree(fresh['base'], copy)
    _point(monkeypatch, copy)
    with pytest.raises(ValueError, match='already signs rf.anchor.v6'):
        rf_core.upgrade_keys(fresh['kit2'], tmp_path / 'kit-b')
    with pytest.raises(ValueError, match='never rotates back to suite v5'):
        rf_core.prepare_next_keys(tmp_path / 'kit-c', suite='v5')
    with pytest.raises(ValueError, match='suite v6 keys cannot commit to suite v5 keys'):
        rf_core.rotate_keys(fresh['kit2'], tmp_path / 'kit-d', new_suite='v5')
    assert rotate_tool.main(['--data-dir', str(copy), 'upgrade', '--new-kit', str(tmp_path / 'kit-e')]) == 1


# ------------------------------------------------------------------ verifier rules


@pytest.mark.parametrize('before, after, error', [
    ({'schema': 'rf.anchor.v6', 'next_key_digest': None}, {'schema': 'rf.anchor.v5', 'next_key_digest': 'a'},
     'signature suite downgrade'),
    ({'schema': 'rf.anchor.v6', 'next_key_digest': 'a'}, {'schema': 'rf.anchor.v6', 'next_key_digest': None},
     'next-key commitment downgrade'),
    ({'schema': 'rf.anchor.v5', 'next_key_digest': 'a'}, {'schema': 'rf.anchor.v6', 'next_key_digest': 'a'},
     'changes to rf.anchor.v6 without a key rotation'),
    ({'schema': 'rf.anchor.v4'}, {'schema': 'rf.anchor.v6', 'next_key_digest': None},
     'changes to rf.anchor.v6 without a key rotation'),
])
def test_v6_transition_rules(before, after, error):
    with pytest.raises(Failure, match=error):
        verifier._check_transition(after, 2, before)


@pytest.mark.parametrize('before, after', [
    ({'schema': 'rf.anchor.v6', 'next_key_digest': None}, {'schema': 'rf.anchor.v6', 'next_key_digest': None}),
    ({'schema': 'rf.anchor.v6', 'next_key_digest': None}, {'schema': 'rf.anchor.v6', 'next_key_digest': 'a'}),
    ({'schema': 'rf.anchor.v5', 'next_key_digest': 'a'},
     {'schema': 'rf.anchor.v6', 'next_key_digest': 'b', 'rotation': {}}),
    ({'schema': 'rf.anchor.v2'}, {'schema': 'rf.anchor.v6', 'next_key_digest': None}),
    (None, {'schema': 'rf.anchor.v6', 'next_key_digest': None}),
])
def test_v6_transitions_that_are_allowed(before, after):
    verifier._check_transition(after, 2, before)


def test_require_slh_dsa_on_a_suite_v5_bundle(tmp_path, monkeypatch):
    base = _v5_node(monkeypatch, tmp_path)
    bundle = tmp_path / 'v5.zip'
    assert exporter.export_bundle(base, bundle)['schema'] == 'rf.evidence.v2'
    with pytest.raises(Failure, match=r'newest anchor carries no SLH-DSA signature \(--require-slh-dsa\)'):
        verifier.verify_bundle(str(bundle), require_slh=True)
    with pytest.raises(Failure, match='SLH-DSA key pin supplied'):
        verifier.verify_bundle(str(bundle), pin_slh_key_id=rf_keys.key_id(rf_keys.SLHDSA, bytes(64)))


def test_the_independent_verifier_cli_takes_slh_dsa_pins(fresh, capsys):
    first = fresh['first']
    code = verifier.main([str(fresh['bundle']), '--json', '--pin-slh-key-id', first['slh_key_id'],
                          '--require-slh-dsa', '--pin-anchor', f"4:{fresh['a4']['anchor_hash']}"])
    report = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0 and report['trust_level'] == 'anchor_pinned' and report['slh_anchors'] == 4


# ------------------------------------------------------------------ keys, export, custody


def test_the_exporter_needs_every_suite_v6_public_key(fresh, tmp_path):
    copy = tmp_path / 'data'
    shutil.copytree(fresh['base'], copy)
    (copy / 'signing_key_slhdsa.pub.pem').unlink()
    with pytest.raises(FileNotFoundError):
        exporter.export_bundle(copy, tmp_path / 'b.zip')


def test_suite_detection_and_key_type_checks(fresh, tmp_path):
    assert rf_keys.data_dir_suite(tmp_path) is rf_keys.SUITE_V5
    pems, ids = rf_keys.data_dir_public_keys(fresh['base'])
    assert ids == (fresh['kit1']['key_id'], fresh['kit1']['pq_key_id'], fresh['kit1']['slh_key_id'])
    assert rf_keys.check_public_pems(fresh['anchors'][3], pems)
    assert not rf_keys.check_public_pems(fresh['anchors'][0], pems)
    copy = tmp_path / 'data'
    shutil.copytree(fresh['base'], copy)
    shutil.copy(copy / 'signing_key.pub.pem', copy / 'signing_key_slhdsa.pub.pem')
    with pytest.raises(TypeError, match='signing_key_slhdsa.pub.pem: public key is not SLH-DSA-SHA2-256s'):
        rf_keys.data_dir_public_keys(copy)
    # Anchors use SLH-DSA-SHA2-256s only; another FIPS 205 parameter set is not that key.
    small = slhdsa.SLHDSAPrivateKey.generate(slhdsa.PARAMETER_SETS['SLH-DSA-SHA2-128f'])
    with pytest.raises(ValueError, match='not an SLH-DSA-SHA2-256s public key'):
        rf_keys.load_public_pem(rf_keys.SLHDSA, rf_keys.public_pem(small.public_key()))
    assert rf_keys.algorithm_of(fresh['kit1']['slh_key_id']) is rf_keys.SLHDSA
    assert rf_keys.suite_of_pq_key_id(fresh['kit1']['pq_key_id']) is rf_keys.SUITE_V6


def test_a_sealed_v6_node_and_the_seal_tool(tmp_path, monkeypatch, capsys):
    _environment(monkeypatch, 'v6')
    base = _point(monkeypatch, tmp_path / 'data')
    first = _grow(1)
    assert seal_tool.main(['--data-dir', str(base), '--status']) == 0
    assert set(json.loads(capsys.readouterr().out)) >= {'ed25519', 'mldsa87', 'slhdsa'}
    passfile = tmp_path / 'pass'
    passfile.write_text(PASS + '\n', encoding='utf-8')
    os.chmod(passfile, 0o600)
    monkeypatch.setenv(rf_keyseal.ENV_PASSPHRASE_FILE, str(passfile))
    assert seal_tool.main(['--data-dir', str(base), '--kdf', 'scrypt']) == 0
    assert 'sealed ed25519, mldsa87, slhdsa' in capsys.readouterr().out
    for name in ('signing_key.pem', 'signing_key_mldsa87.pem', 'signing_key_slhdsa.pem'):
        blob = (base / name).read_bytes()
        assert rf_keyseal.is_sealed(blob) and b'BEGIN ' + b'PRIVATE KEY' not in blob
    monkeypatch.setattr(rf_core, '_SEALED_KEY_CACHE', {})
    monkeypatch.setenv(rf_keyseal.ENV_REQUIRE_SEALED, '1')
    second = _grow(1, 50)
    assert _ids(second) == _ids(first)
    custody = rf_core.key_custody()
    assert custody['slhdsa']['sealed'] and custody['mldsa87']['sealed']
    _healthy()
    # Kits of a sealed node are sealed too, SLH-DSA included.
    rf_core.prepare_next_keys(tmp_path / 'kit')
    assert rf_keyseal.is_sealed((tmp_path / 'kit' / 'signing_key_slhdsa.pem').read_bytes())


DEVICE = r'''
import base64, importlib.util, json, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
root, device = Path(sys.argv[1]), Path(sys.argv[2])
spec = importlib.util.spec_from_file_location('slh', root / 'verifier' / 'rf_slhdsa.py')
slh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(slh)
request = json.loads(sys.stdin.read())
message = base64.b64decode(request['message_b64'])
if request['algorithm'] == 'ed25519':
    key = serialization.load_pem_private_key((device / 'signing_key.pem').read_bytes(), None)
    signature = key.sign(message)
elif request['algorithm'] == 'ml-dsa-87':
    key = serialization.load_pem_private_key((device / 'signing_key_mldsa87.pem').read_bytes(), None)
    signature = key.sign_mu(base64.b64decode(request['external_mu_b64']))
else:
    assert request['algorithm'] == 'slh-dsa-sha2-256s' and 'external_mu_b64' not in request
    key = slh.load_pem_private_key((device / 'signing_key_slhdsa.pem').read_bytes())
    signature = key.sign(message, base64.b64decode(request['context_b64']))
print(json.dumps({'signature_b64': base64.b64encode(signature).decode()}))
'''


def test_all_three_suite_v6_keys_can_live_in_a_device(tmp_path, monkeypatch):
    _environment(monkeypatch, 'v6')
    base = _point(monkeypatch, tmp_path / 'data')
    first = _grow(1)
    device = tmp_path / 'device'
    device.mkdir()
    for name in ('signing_key.pem', 'signing_key_mldsa87.pem', 'signing_key_slhdsa.pem'):
        shutil.move(base / name, device / name)
    stub = tmp_path / 'device.py'
    stub.write_text(DEVICE, encoding='utf-8')
    for role in ('ed25519', 'mldsa87', 'slhdsa'):
        monkeypatch.setenv(rf_signer.COMMAND_VARIABLES[role], f'"{sys.executable}" "{stub}" "{ROOT}" "{device}"')
    custody = rf_core.key_custody()
    assert all('external_signer' in custody[role] for role in ('ed25519', 'mldsa87', 'slhdsa'))
    second = _grow(1, 50)
    assert second['schema'] == 'rf.anchor.v6' and _ids(second) == _ids(first)
    _healthy()
    bundle = tmp_path / 'b.zip'
    exporter.export_bundle(base, bundle)
    report = verifier.verify_bundle(str(bundle), pin_anchors=[(2, second['anchor_hash'])], require_slh=True)
    assert report['trust_level'] == 'anchor_pinned'
    # A device that answers with a signature by another SLH-DSA key is never written.
    (device / 'signing_key_slhdsa.pem').write_bytes(rf_keys.generate(rf_keys.SLHDSA).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with pytest.raises(rf_signer.SignerError, match='slhdsa signer returned a signature that does not verify'):
        _grow(1, 60)
    assert len(rf_core._read_anchors()) == 2


def test_the_demo_with_suite_v6(capsys):
    assert demo.main(['--entries', '3', '--json']) == 0
    report = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert report['passed'] is True and report['signature_suite'] == 'v6'
    checks = {item['check']: item for item in report['results']}
    assert len(checks) == 20
    page = (ROOT / 'site' / 'index.html').read_text(encoding='utf-8')
    assert f'It checks {len(checks)} expectations' in page, 'site/index.html names another number'
    assert 'SLH-DSA signature invalid at anchor 1' in checks[
        'SLH-DSA backstop: stolen Ed25519 + ML-DSA-87 keys, re-sign anchors, key pins only']['outcome']
    assert checks['downgrade: strip SLH-DSA signatures, re-sign Ed25519 + ML-DSA-87, key pins only'][
        'outcome'].startswith('REJECTED')
    assert 'SLH-DSA signature invalid' in checks[
        'receipt: Ed25519 + ML-DSA-87 forger re-roots Merkle tree, re-signs both, key pins only']['outcome']


def test_the_two_verifier_files_the_website_names_check_a_ledger_alone(fresh, tmp_path):
    """site/index.html: checking a ledger takes rf_verify.py and rf_slhdsa.py, nothing else."""
    for name in ('rf_verify.py', 'rf_slhdsa.py'):
        shutil.copy(ROOT / 'verifier' / name, tmp_path / name)
    newest = fresh['a4']
    result = subprocess.run(
        [sys.executable, '-I', str(tmp_path / 'rf_verify.py'), str(fresh['bundle']), '--require-slh-dsa',
         '--pin-anchor', f"{newest['seq']}:{newest['anchor_hash']}"],
        cwd=tmp_path, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'anchor_pinned' in result.stdout
