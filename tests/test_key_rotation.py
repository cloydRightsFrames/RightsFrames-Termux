"""Signed key rotation with pre-committed next keys (rf.anchor.v5), independent verifier side.

Every chain here is built from scratch with test keys, so each case controls exactly
which keys sign what. The attacker in each case holds what the case says: most often
the operator's CURRENT keys (stolen), but not the next keys committed in advance.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import importlib.util
import json
import sys
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('rf_verify_rotation_test', ROOT / 'verifier' / 'rf_verify.py')
verifier = importlib.util.module_from_spec(_spec)
sys.modules['rf_verify_rotation_test'] = verifier
_spec.loader.exec_module(verifier)

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    MLDSA65PrivateKey.generate()
    HAVE_PQ = True
except Exception:  # pragma: no cover - depends on the cryptography build
    HAVE_PQ = False

pytestmark = pytest.mark.skipif(not HAVE_PQ, reason='cryptography build lacks ML-DSA-65')

ZERO = '0' * 64
Raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
PEM = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


class Keys:
    """One key period's Ed25519 + ML-DSA-65 key pair."""

    def __init__(self):
        self.ed = Ed25519PrivateKey.generate()
        self.pq = MLDSA65PrivateKey.generate()
        self.ed_raw = self.ed.public_key().public_bytes(*Raw)
        self.pq_raw = self.pq.public_key().public_bytes(*Raw)
        self.key_id = 'ed25519:' + _sha(self.ed_raw)
        self.pq_key_id = 'mldsa65:' + _sha(self.pq_raw)

    @property
    def digest(self) -> str:
        return verifier.next_key_digest(self.key_id, self.pq_key_id)

    def pems(self) -> tuple[bytes, bytes]:
        return self.ed.public_key().public_bytes(*PEM), self.pq.public_key().public_bytes(*PEM)


def _ledger(count: int) -> list[dict]:
    rows, prev = [], ZERO
    for i in range(1, count + 1):
        ts, payload = f'2026-12-04T00:00:{i:02d}.000000Z', _canon({'n': i})
        entry_hash = _sha(f'{i}|{prev}|{ts}|evt|{payload}'.encode())
        rows.append({'id': i, 'ts': ts, 'entry_type': 'evt', 'payload': payload,
                     'prev_hash': prev, 'entry_hash': entry_hash})
        prev = entry_hash
    return rows


def _merkle_root(hashes: list[str]) -> str:
    sys.path.insert(0, str(ROOT))
    from core import rf_merkle
    return rf_merkle.merkle_root(hashes)


class Chain:
    """Builds an anchor chain over a fixed ledger, one anchor at a time."""

    def __init__(self, ledger: list[dict]):
        self.ledger = ledger
        self.heads = [ZERO] + [r['entry_hash'] for r in ledger]
        self.anchors: list[dict] = []

    def add(self, keys: Keys, count: int, schema: str = 'rf.anchor.v5', commit: Keys | str | None = None,
            rotate_from: Keys | None = None, mode: str = 'planned', declared: str | None | object = ...,
            sign_rotation_with: Keys | None = None, at: str | None = None,
            extra: dict | None = None) -> dict:
        seq = len(self.anchors) + 1
        core = {'schema': schema, 'seq': seq, 'created_at': at or f'2026-12-04T01:00:{seq:02d}.000000Z',
                'ledger_count': count, 'ledger_head': self.heads[count],
                'prev_anchor_hash': self.anchors[-1]['anchor_hash'] if self.anchors else ZERO,
                'key_id': keys.key_id, 'pq_key_id': keys.pq_key_id,
                'merkle_root': _merkle_root(self.heads[1:count + 1])}
        if schema == 'rf.anchor.v5':
            core['next_key_digest'] = commit if isinstance(commit, str) else commit.digest
        if rotate_from is not None:
            if declared is ...:
                declared = self.commitment()
            core['rotation'] = {
                'mode': mode, 'prev_key_id': rotate_from.key_id, 'prev_pq_key_id': rotate_from.pq_key_id,
                'prev_public_key': _b64(rotate_from.ed_raw), 'prev_pq_public_key': _b64(rotate_from.pq_raw),
                'prev_next_key_digest': declared,
                'public_key': _b64(keys.ed_raw), 'pq_public_key': _b64(keys.pq_raw)}
        core.update(extra or {})
        anchor_hash = _sha(_canon(core).encode())
        anchor = {**core, 'anchor_hash': anchor_hash, 'signature': _b64(keys.ed.sign(anchor_hash.encode())),
                  'pq_signature': _b64(keys.pq.sign(anchor_hash.encode(), schema.encode()))}
        if rotate_from is not None and mode == 'planned':
            signer = sign_rotation_with or rotate_from
            anchor['rotation_signature'] = _b64(signer.ed.sign(b'rf.key-rotation.v1:' + anchor_hash.encode()))
            anchor['rotation_pq_signature'] = _b64(signer.pq.sign(anchor_hash.encode(), b'rf.key-rotation.v1'))
        self.anchors.append(anchor)
        return anchor

    def commitment(self) -> str | None:
        """The next-key commitment in force at the end of the chain (None: none yet)."""
        period = None
        for anchor in self.anchors:
            if 'rotation' in anchor:
                period = None
            if anchor['schema'] == 'rf.anchor.v5' and period is None:
                period = anchor['next_key_digest']
        return period

    def bundle(self, path: Path, keys: Keys) -> Path:
        ed_pem, pq_pem = keys.pems()
        members = {'ledger.jsonl': b''.join((_canon(r) + '\n').encode() for r in self.ledger),
                   'anchors.jsonl': b''.join((_canon(a) + '\n').encode() for a in self.anchors),
                   'signing_key.pub.pem': ed_pem, 'signing_key_mldsa65.pub.pem': pq_pem}
        manifest = {'schema': 'rf.evidence.v2', 'created_at': '2026-12-04T02:00:00.000000Z',
                    'files': {n: {'sha256': _sha(b), 'bytes': len(b)} for n, b in members.items()},
                    'ledger_count': len(self.ledger), 'ledger_head': self.heads[-1],
                    'anchor_count': len(self.anchors), 'key_id': keys.key_id, 'pq_key_id': keys.pq_key_id}
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('manifest.json', _canon(manifest))
            for name, blob in members.items():
                archive.writestr(name, blob)
        return path


@pytest.fixture(scope='module')
def k():
    return [Keys() for _ in range(5)]


def _verify(tmp_path, chain: Chain, keys: Keys, **kwargs):
    return verifier.verify_bundle(str(chain.bundle(tmp_path / 'b.zip', keys)), **kwargs)


def _rejected(tmp_path, chain: Chain, keys: Keys, match: str, **kwargs):
    with pytest.raises(verifier.VerificationError, match=match):
        _verify(tmp_path, chain, keys, **kwargs)


# ------------------------------------------------------------- accepted


def test_a_planned_committed_rotation_verifies_and_both_keys_can_be_pinned(tmp_path, k):
    chain = Chain(_ledger(6))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[0], 3, commit=k[1])
    rotation = chain.add(k[1], 4, commit=k[2], rotate_from=k[0])
    chain.add(k[1], 6, commit=k[2])
    report = _verify(tmp_path, chain, k[1], pin_key_id=k[1].key_id, pin_pq_key_id=k[1].pq_key_id)
    assert report['status'] == 'VERIFIED'
    assert report['key_rotations'] == 1 and report['key_rotation_anchors'] == [3]
    assert report['key_ids'] == [k[0].key_id, k[1].key_id]
    assert report['pq_key_ids'] == [k[0].pq_key_id, k[1].pq_key_id]
    assert report['next_key_committed'] is True
    assert not any('rotation' in w or 'retired' in w for w in report['warnings'])
    # An auditor who pinned the first key at the last review still verifies, and is told
    # to move the pin.
    old = _verify(tmp_path, chain, k[1], pin_key_id=k[0].key_id,
                  pin_anchors=[(3, rotation['anchor_hash'])])
    assert old['trust_level'] == 'anchor_pinned'
    assert any(f'pinned key {k[0].key_id} was retired by the key rotation at anchor 3' in w
               for w in old['warnings'])


def test_a_recovery_rotation_to_the_committed_keys_needs_no_old_key(tmp_path, k):
    """The current keys are lost or stolen: the owner installs the committed next keys."""
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[1], 4, commit=k[2], rotate_from=k[0], mode='recovery')
    report = _verify(tmp_path, chain, k[1])
    assert report['key_rotations'] == 1
    assert not any('not committed to in advance' in w for w in report['warnings'])


def test_two_rotations_in_a_row_each_follow_from_the_period_before(tmp_path, k):
    chain = Chain(_ledger(6))
    chain.add(k[0], 1, commit=k[1])
    chain.add(k[1], 2, commit=k[2], rotate_from=k[0])
    chain.add(k[2], 3, commit=k[3], rotate_from=k[1], mode='recovery')
    chain.add(k[2], 6, commit=k[3])
    report = _verify(tmp_path, chain, k[2], pin_key_id=k[0].key_id)
    assert report['key_ids'] == [k[0].key_id, k[1].key_id, k[2].key_id]
    assert report['key_rotation_anchors'] == [2, 3]


def test_a_v4_ledger_migrates_to_commitments_and_rotates(tmp_path, k):
    """An existing v4 ledger (like every node before this release) starts committing."""
    chain = Chain(_ledger(5))
    chain.add(k[0], 2, schema='rf.anchor.v4')
    chain.add(k[0], 3, commit=k[1])
    chain.add(k[1], 5, commit=k[2], rotate_from=k[0])
    assert _verify(tmp_path, chain, k[1])['key_rotations'] == 1


def test_an_uncommitted_planned_rotation_verifies_with_a_warning(tmp_path, k):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, schema='rf.anchor.v4')
    chain.add(k[1], 3, commit=k[2], rotate_from=k[0])
    report = _verify(tmp_path, chain, k[1])
    assert any('key rotations at anchors [2] were not committed to in advance' in w
               for w in report['warnings'])


def test_v5_without_rotation_reports_the_commitment(tmp_path, k):
    chain = Chain(_ledger(2))
    chain.add(k[0], 1, commit=k[1])
    chain.add(k[0], 2, commit=k[1])
    report = _verify(tmp_path, chain, k[0], pin_key_id=k[0].key_id)
    assert report['key_rotations'] == 0 and report['next_key_committed'] is True
    assert 'key_ids' not in report


# ------------------------------------------------------------- attacks


def test_a_thief_with_the_current_keys_cannot_rotate_to_their_own_keys(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1])
    thief = k[4]
    chain.add(thief, 4, commit=k[2], rotate_from=k[0])  # signed by the stolen k[0]
    _rejected(tmp_path, chain, thief, 'rotates to keys the previous key period did not commit to')


def test_a_thief_cannot_hide_the_commitment(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[4], 4, commit=k[2], rotate_from=k[0], declared=None)
    _rejected(tmp_path, chain, k[4], 'misstates the next-key commitment that was in force')


def test_the_commitment_cannot_change_within_a_key_period(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[0], 3, commit=k[4])  # the thief re-commits to their own keys first
    _rejected(tmp_path, chain, k[0], 'next-key commitment changed within a key period at anchor 2')


def test_no_downgrade_from_v5_to_v4(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[0], 3, schema='rf.anchor.v4')
    _rejected(tmp_path, chain, k[0], 'next-key commitment downgrade at anchor 2')


def test_a_recovery_rotation_without_a_commitment_is_refused(tmp_path, k):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, schema='rf.anchor.v4')
    chain.add(k[1], 3, commit=k[2], rotate_from=k[0], mode='recovery')
    _rejected(tmp_path, chain, k[1], 'recovery rotation, but no next-key commitment was in force')


def test_a_planned_rotation_must_be_signed_by_the_previous_keys(tmp_path, k):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, commit=k[1])
    chain.add(k[1], 3, commit=k[2], rotate_from=k[0], sign_rotation_with=k[3])
    _rejected(tmp_path, chain, k[1], 'rotation signature of the previous Ed25519 key invalid at anchor 2')


def test_rotating_back_to_an_earlier_key_is_refused(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 1, schema='rf.anchor.v4')
    chain.add(k[1], 2, commit=k[0], rotate_from=k[0])
    chain.add(k[0], 4, commit=k[2], rotate_from=k[1])
    _rejected(tmp_path, chain, k[0], 'rotates back to a key used before')


def test_a_rotation_must_start_from_the_keys_in_force(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 1, schema='rf.anchor.v4')
    chain.add(k[1], 2, commit=k[2], rotate_from=k[0])
    chain.add(k[2], 4, commit=k[3], rotate_from=k[0])  # skips k[1]'s period
    _rejected(tmp_path, chain, k[2], 'rotates from keys that are not the keys in force')


def test_an_anchor_may_not_commit_to_its_own_keys(tmp_path, k):
    chain = Chain(_ledger(2))
    chain.add(k[0], 2, commit=k[0])
    _rejected(tmp_path, chain, k[0], 'commits to its own keys as the next keys')


def test_the_first_anchor_cannot_rotate(tmp_path, k):
    chain = Chain(_ledger(2))
    chain.add(k[1], 2, commit=k[2], rotate_from=k[0])
    _rejected(tmp_path, chain, k[1], 'anchor 1 cannot rotate keys')


def test_the_bundle_must_carry_the_newest_keys(tmp_path, k):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, commit=k[1])
    chain.add(k[1], 3, commit=k[2], rotate_from=k[0])
    _rejected(tmp_path, chain, k[0], 'not the keys of the newest key period')


def test_anchors_after_a_rotation_must_use_the_new_keys(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 1, commit=k[1])
    chain.add(k[1], 2, commit=k[2], rotate_from=k[0])
    chain.add(k[0], 4, commit=k[2])  # the retired key keeps signing
    _rejected(tmp_path, chain, k[1], 'anchor 3')


def test_a_pin_of_an_unrelated_key_is_refused(tmp_path, k):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, commit=k[1])
    chain.add(k[1], 3, commit=k[2], rotate_from=k[0])
    _rejected(tmp_path, chain, k[1], 'nor does any earlier key of this ledger', pin_key_id=k[4].key_id)


@pytest.mark.parametrize('mutate, match', [
    (lambda r: r.update(public_key=_b64(b'\x01' * 32)), 'public_key does not match its key id'),
    (lambda r: r.update(prev_pq_public_key=_b64(b'\x01' * 1952)), 'prev_pq_public_key does not match'),
    (lambda r: r.update(public_key='AAAA'), 'wrong length'),
    (lambda r: r.update(public_key='not base64!'), 'canonical form'),
    (lambda r: r.update(mode='hostile'), 'unknown rotation mode'),
    (lambda r: r.update(extra=1), 'malformed rotation'),
    (lambda r: r.pop('prev_next_key_digest'), 'malformed rotation'),
    (lambda r: r.update(prev_next_key_digest='XYZ'), 'malformed prev_next_key_digest'),
    (lambda r: r.update(prev_key_id='ed25519:nothex'), 'malformed previous key ids'),
])
def test_a_malformed_rotation_object_is_refused(tmp_path, k, mutate, match):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, commit=k[1])
    anchor = chain.add(k[1], 3, commit=k[2], rotate_from=k[0])
    mutate(anchor['rotation'])
    _rejected(tmp_path, chain, k[1], match)


def test_a_rotation_object_on_a_v4_anchor_is_refused(tmp_path, k):
    donor = Chain(_ledger(3))
    donor.add(k[0], 1, commit=k[1])
    rotation = donor.add(k[1], 3, commit=k[2], rotate_from=k[0])['rotation']
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, schema='rf.anchor.v4')
    chain.add(k[0], 3, schema='rf.anchor.v4')['rotation'] = rotation
    _rejected(tmp_path, chain, k[0], 'anchor 2 has unexpected fields')


def test_a_recovery_rotation_may_not_carry_rotation_signatures(tmp_path, k):
    chain = Chain(_ledger(3))
    chain.add(k[0], 1, commit=k[1])
    anchor = chain.add(k[1], 3, commit=k[2], rotate_from=k[0], mode='recovery')
    anchor['rotation_signature'] = _b64(b'\x00' * 64)
    _rejected(tmp_path, chain, k[1], 'unexpected fields')


# ------------------------------------------------------------- consistency proofs


def _proof(tmp_path, chain: Chain, first: int, second: int, keys: Keys, rotations=None,
           replacements=None) -> str:
    sys.path.insert(0, str(ROOT))
    from core import rf_merkle
    a, b = chain.anchors[first - 1], chain.anchors[second - 1]
    hashes = chain.heads[1:b['ledger_count'] + 1]
    ed_pem, pq_pem = keys.pems()
    proof = {'schema': 'rf.consistency.v1', 'first_anchor': a, 'second_anchor': b,
             'consistency_path': rf_merkle.consistency_path(hashes, a['ledger_count']),
             'signing_key_pem': ed_pem.decode(), 'pq_signing_key_pem': pq_pem.decode()}
    if rotations is not None:
        proof['rotations'] = [chain.anchors[i - 1] for i in rotations]
    if replacements is not None:
        proof['kit_replacements'] = [chain.anchors[i - 1] for i in replacements]
    path = tmp_path / 'proof.json'
    path.write_text(_canon(proof), encoding='utf-8')
    return str(path)


@pytest.fixture
def rotated(k):
    chain = Chain(_ledger(8))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[0], 3, commit=k[1])
    chain.add(k[1], 5, commit=k[2], rotate_from=k[0])
    chain.add(k[1], 6, commit=k[2])
    chain.add(k[2], 7, commit=k[3], rotate_from=k[1], mode='recovery')
    chain.add(k[2], 8, commit=k[3])
    return chain


def test_a_consistency_proof_across_two_rotations(tmp_path, k, rotated):
    first = rotated.anchors[0]
    report = verifier.verify_consistency(_proof(tmp_path, rotated, 1, 6, k[0], rotations=[3, 5]),
                                         pin_key_id=k[0].key_id,
                                         pin_anchors=[(1, first['anchor_hash'])])
    assert report['trust_level'] == 'anchor_pinned'
    assert report['key_rotations'] == 2 and report['key_rotation_anchors'] == [3, 5]
    assert report['key_id'] == k[0].key_id and report['second_key_id'] == k[2].key_id
    assert report['second_pq_key_id'] == k[2].pq_key_id
    assert report['appended_entries'] == 6
    # Ending on the rotation anchor itself, and starting at one, both work.
    assert verifier.verify_consistency(_proof(tmp_path, rotated, 2, 5, k[0], rotations=[3]))['key_rotations'] == 2
    assert verifier.verify_consistency(_proof(tmp_path, rotated, 3, 6, k[1], rotations=[5]))['key_rotations'] == 1


@pytest.mark.parametrize('rotations, match', [
    (None, 'key identity mismatch|signature invalid'),
    ([3], 'key identity mismatch|signature invalid'),
    ([5], 'rotates from keys that are not the keys in force'),
    ([3, 5, 3], 'not in order'),
    ([4], 'not a key rotation'),
    ([], 'non-empty list'),
])
def test_a_consistency_proof_must_carry_every_rotation_in_order(tmp_path, k, rotated, rotations, match):
    with pytest.raises(verifier.VerificationError, match=match):
        verifier.verify_consistency(_proof(tmp_path, rotated, 1, 6, k[0], rotations=rotations))


def test_a_consistency_proof_cannot_slip_in_a_thiefs_rotation(tmp_path, k):
    """A thief with the stolen k[0] forks after anchor 2 and rotates to their own keys."""
    chain = Chain(_ledger(6))
    chain.add(k[0], 2, commit=k[1])
    chain.add(k[0], 3, commit=k[1])
    chain.add(k[4], 5, commit=k[2], rotate_from=k[0])
    chain.add(k[4], 6, commit=k[2])
    with pytest.raises(verifier.VerificationError, match='did not commit to'):
        verifier.verify_consistency(_proof(tmp_path, chain, 1, 4, k[0], rotations=[3]))


def test_a_consistency_proof_from_a_v4_anchor_warns_that_it_cannot_see_the_commitment(tmp_path, k):
    chain = Chain(_ledger(5))
    chain.add(k[0], 2, schema='rf.anchor.v4')
    chain.add(k[0], 3, commit=k[1])
    chain.add(k[1], 5, commit=k[2], rotate_from=k[0])
    report = verifier.verify_consistency(_proof(tmp_path, chain, 1, 3, k[0]))
    assert any('predates next-key commitments' in w for w in report['warnings'])
    assert verifier.verify_bundle(str(chain.bundle(tmp_path / 'b.zip', k[1])))['key_rotations'] == 1


@pytest.mark.parametrize('field, value', [('pq_key_id', 'mldsa65:' + '0' * 30 + '\ud800' + '0' * 33),
                                          ('key_id', '\ud800'), ('pq_key_id', 12)])
def test_a_v5_anchor_with_a_hostile_key_id_is_rejected_cleanly(tmp_path, k, field, value):
    """Found by fuzzing: the self-commitment check hashed the key id before it was validated."""
    chain = Chain(_ledger(2))
    anchor = chain.add(k[0], 2, commit=k[1])
    anchor[field] = value
    path = tmp_path / 'hostile.json'
    path.write_text(json.dumps({'schema': 'rf.consistency.v1', 'first_anchor': anchor, 'second_anchor': anchor,
                                'consistency_path': [], 'signing_key_pem': k[0].pems()[0].decode(),
                                'pq_signing_key_pem': k[0].pems()[1].decode()}), encoding='utf-8')
    with pytest.raises(verifier.VerificationError):
        verifier.verify_consistency(str(path))


# ------------------------------------------------------- kit replacement
# The committed kit (k[1]) is lost. The keys in force (k[0]) replace the commitment with
# one to a new kit (k[2]), which takes effect only after a public wait; every anchor
# until then restates it, and until then the lost kit can still rotate and void it.
T0 = dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)


def _t(days: float, hours: float = 0) -> str:
    return (T0 + dt.timedelta(days=days, hours=hours)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _now(days: float) -> int:
    return int((T0 + dt.timedelta(days=days)).timestamp())


def _swap(seq: int, replaces: str, effective: str) -> dict:
    return {'kit_replacement': {'replaced_at': seq, 'replaces': replaces, 'effective_at': effective}}


def _replaced(k, wait: float = 14) -> Chain:
    """Anchor 1 commits to k[1]; anchor 2 replaces it with k[2], effective `wait` days on;
    anchor 3 restates it."""
    chain = Chain(_ledger(10))
    chain.add(k[0], 2, commit=k[1], at=_t(0))
    chain.add(k[0], 3, commit=k[2], at=_t(1), extra=_swap(2, k[1].digest, _t(1 + wait)))
    chain.add(k[0], 4, commit=k[2], at=_t(2), extra=_swap(2, k[1].digest, _t(1 + wait)))
    return chain


def test_a_kit_replacement_is_reported_pending_until_it_takes_effect(tmp_path, k):
    report = _verify(tmp_path, _replaced(k), k[0], now=_now(3))
    assert report['kit_replacements'] == [{'seq': 2, 'replaces': k[1].digest, 'next_key_digest': k[2].digest,
                                           'effective_at': _t(15), 'status': 'pending'}]
    assert any('replaces the committed next keys (a lost kit) from ' + _t(15) in w and 'stolen' in w
               for w in report['warnings'])


def test_after_the_wait_the_new_kit_rotates_the_keys(tmp_path, k):
    chain = _replaced(k)
    chain.add(k[0], 5, commit=k[2], at=_t(16))  # dated past effective_at: drops it
    chain.add(k[2], 6, commit=k[3], rotate_from=k[0], declared=k[2].digest, at=_t(17))
    chain.add(k[2], 7, commit=k[3], at=_t(18))
    report = _verify(tmp_path, chain, k[2], now=_now(20))
    assert report['key_rotations'] == 1
    assert [(e['status'], e['used_at']) for e in report['kit_replacements']] == [('effective', 5)]
    assert any('in effect since ' + _t(15) in w and 'installed' in w for w in report['warnings'])
    # The rotation may also be the first anchor after the wait.
    chain = _replaced(k)
    chain.add(k[2], 5, commit=k[3], rotate_from=k[0], declared=k[2].digest, at=_t(15, 1))
    assert _verify(tmp_path, chain, k[2], now=_now(20))['kit_replacements'][0]['used_at'] == 4


def test_the_lost_kit_found_in_time_voids_the_replacement(tmp_path, k):
    chain = _replaced(k)
    chain.add(k[1], 5, commit=k[3], rotate_from=k[0], declared=k[1].digest, at=_t(3))
    chain.add(k[1], 6, commit=k[3], at=_t(30))
    report = _verify(tmp_path, chain, k[1], now=_now(31))
    assert [(e['status'], e['voided_at']) for e in report['kit_replacements']] == [('void', 4)]
    # A recovery rotation with the lost kit voids it too: the current keys may be the thief's.
    chain = _replaced(k)
    chain.add(k[1], 5, commit=k[3], rotate_from=k[0], declared=k[1].digest, mode='recovery', at=_t(3))
    assert _verify(tmp_path, chain, k[1], now=_now(4))['kit_replacements'][0]['status'] == 'void'


def test_anchors_dated_past_the_wait_need_this_computers_clock_past_it_too(tmp_path, k):
    """A thief with the current keys replaces the kit and dates the next anchors 15 days
    ahead, to rotate to keys of their own at once."""
    chain = _replaced(k)
    chain.add(k[2], 5, commit=k[3], rotate_from=k[0], declared=k[2].digest, at=_t(15, 1))
    _rejected(tmp_path, chain, k[2], 'has not passed yet', now=_now(3))
    # An hour of clock difference is tolerated.
    assert _verify(tmp_path, chain, k[2], now=_now(15) - 1800)['key_rotations'] == 1


@pytest.mark.parametrize('case, match', [
    ('rotate early', 'rotates to the keys of the kit replacement at anchor 2 before it takes effect'),
    ('drop early', 'drops the kit replacement pending since anchor 2'),
    ('restate another', 'restates a kit replacement that is not the one pending'),
    ('restate late', 'restates the kit replacement of anchor 2 after it took effect'),
    ('second while pending', 'while the kit replacement at anchor 2 is pending'),
    ('commit elsewhere', 'restates a kit replacement that is not the one pending'),
])
def test_the_replacement_rules_hold_along_the_chain(tmp_path, k, case, match):
    chain = _replaced(k)
    if case == 'rotate early':
        chain.add(k[2], 5, commit=k[3], rotate_from=k[0], declared=k[2].digest, at=_t(3))
        keys = k[2]
    else:
        keys = k[0]
        extra, commit, at = {
            'drop early': ({}, k[2], _t(3)),
            'restate another': (_swap(2, k[1].digest, _t(16)), k[2], _t(3)),
            'restate late': (_swap(2, k[1].digest, _t(15)), k[2], _t(16)),
            'second while pending': (_swap(4, k[2].digest, _t(20)), k[3], _t(3)),
            'commit elsewhere': (_swap(2, k[1].digest, _t(15)), k[3], _t(3)),
        }[case]
        chain.add(k[0], 5, commit=commit, at=at, extra=extra)
    _rejected(tmp_path, chain, keys, match, now=_now(40))


@pytest.mark.parametrize('replacement, match', [
    ({'replaced_at': 2, 'replaces': 'k1', 'effective_at': _t(14, 23)}, 'waiting period outside 14 to 366'),
    ({'replaced_at': 2, 'replaces': 'k1', 'effective_at': _t(368)}, 'waiting period outside 14 to 366'),
    ({'replaced_at': 2, 'replaces': 'k4', 'effective_at': _t(15)}, 'not the one in force'),
    ({'replaced_at': 2, 'replaces': 'k2', 'effective_at': _t(15)}, 'with itself'),
    ({'replaced_at': 2, 'replaces': 'k1', 'effective_at': _t(15), 'x': 1}, 'malformed kit replacement'),
    ({'replaced_at': True, 'replaces': 'k1', 'effective_at': _t(15)}, 'malformed kit replacement'),
    ({'replaced_at': 3, 'replaces': 'k1', 'effective_at': _t(15)}, 'malformed kit replacement'),
    ({'replaced_at': 0, 'replaces': 'k1', 'effective_at': _t(15)}, 'malformed kit replacement'),
    ({'replaced_at': 2, 'replaces': 'K1', 'effective_at': _t(15)}, 'malformed kit replacement'),
    ({'replaced_at': 2, 'replaces': 'k1', 'effective_at': '2026-11-15'}, 'malformed kit replacement'),
    ({'replaced_at': 2, 'replaces': 'k1', 'effective_at': '2026-13-15T00:00:00.000000Z'}, 'malformed time'),
    ([2, 'k1'], 'malformed kit replacement'),
])
def test_a_malformed_or_unfounded_replacement_is_refused(tmp_path, k, replacement, match):
    names = {'k1': k[1].digest, 'k2': k[2].digest, 'k4': k[4].digest, 'K1': k[1].digest.upper()}
    if isinstance(replacement, dict):
        replacement = {key: names.get(value, value) if key == 'replaces' else value
                       for key, value in replacement.items()}
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1], at=_t(0))
    chain.add(k[0], 3, commit=k[2], at=_t(1), extra={'kit_replacement': replacement})
    _rejected(tmp_path, chain, k[0], match, now=_now(2))


def test_a_replacement_needs_a_commitment_in_force_and_a_plain_committing_anchor(tmp_path, k):
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, schema='rf.anchor.v4', at=_t(0))
    chain.add(k[0], 3, commit=k[2], at=_t(1), extra=_swap(2, k[1].digest, _t(15)))
    _rejected(tmp_path, chain, k[0], 'but none was in force', now=_now(2))
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, schema='rf.anchor.v4', at=_t(0), extra=_swap(1, k[1].digest, _t(15)))
    _rejected(tmp_path, chain, k[0], 'unexpected fields', now=_now(2))
    chain = Chain(_ledger(4))
    chain.add(k[0], 2, commit=k[1], at=_t(0))
    chain.add(k[1], 3, commit=k[2], rotate_from=k[0], at=_t(1), extra=_swap(2, k[1].digest, _t(15)))
    _rejected(tmp_path, chain, k[1], 'only a plain rf.anchor.v5 or v6 anchor', now=_now(2))


def test_consistency_proofs_carry_and_check_kit_replacements(tmp_path, k):
    chain = _replaced(k)
    chain.add(k[0], 5, commit=k[2], at=_t(16))
    chain.add(k[2], 6, commit=k[3], rotate_from=k[0], declared=k[2].digest, at=_t(17))
    chain.add(k[2], 7, commit=k[3], at=_t(18))
    now = _now(20)
    report = verifier.verify_consistency(_proof(tmp_path, chain, 1, 3, k[0], replacements=[2]), now=now)
    assert [(e['seq'], e['status']) for e in report['kit_replacements']] == [(2, 'pending')]
    report = verifier.verify_consistency(_proof(tmp_path, chain, 1, 6, k[0], rotations=[5], replacements=[2]),
                                         now=now)
    assert [(e['status'], e['used_at']) for e in report['kit_replacements']] == [('effective', 5)]
    assert report['key_rotation_anchors'] == [5]
    # A proof that starts inside the waiting period sees the replacement in its first anchor.
    report = verifier.verify_consistency(_proof(tmp_path, chain, 3, 6, k[0], rotations=[5]), now=now)
    assert [(e['seq'], e['status'], e['used_at']) for e in report['kit_replacements']] == [(2, 'effective', 5)]
    # Leaving the replacement out shows: the second anchor restates, or commits to, keys
    # the first anchor's period did not.
    with pytest.raises(verifier.VerificationError, match='restates a kit replacement that is not the one pending'):
        verifier.verify_consistency(_proof(tmp_path, chain, 1, 3, k[0]), now=now)
    with pytest.raises(verifier.VerificationError, match='changed within a key period'):
        verifier.verify_consistency(_proof(tmp_path, chain, 1, 4, k[0]), now=now)
    with pytest.raises(verifier.VerificationError, match='misstates the next-key commitment'):
        verifier.verify_consistency(_proof(tmp_path, chain, 1, 5, k[0]), now=now)
    # Before the wait is over by this computer's clock, the anchors past it are refused.
    with pytest.raises(verifier.VerificationError, match='has not passed yet'):
        verifier.verify_consistency(_proof(tmp_path, chain, 1, 4, k[0], replacements=[2]), now=_now(3))


@pytest.mark.parametrize('replacements, match', [
    ([3], 'does not make a kit replacement'),
    ([4], 'does not make a kit replacement'),
    ([2, 2], 'not in order'),
    ([], 'non-empty list'),
])
def test_a_consistency_proof_lists_only_the_anchors_that_make_replacements(tmp_path, k, replacements, match):
    chain = _replaced(k)
    chain.add(k[0], 5, commit=k[2], at=_t(16))
    chain.add(k[2], 6, commit=k[3], rotate_from=k[0], declared=k[2].digest, at=_t(17))
    chain.add(k[2], 7, commit=k[3], at=_t(18))
    with pytest.raises(verifier.VerificationError, match=match):
        verifier.verify_consistency(_proof(tmp_path, chain, 1, 6, k[0], rotations=[5],
                                           replacements=replacements), now=_now(20))
