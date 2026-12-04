"""Signed key rotation with pre-committed next keys (rf.anchor.v5), independent verifier side.

Every chain here is built from scratch with test keys, so each case controls exactly
which keys sign what. The attacker in each case holds what the case says: most often
the operator's CURRENT keys (stolen), but not the next keys committed in advance.
"""
from __future__ import annotations

import base64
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
            sign_rotation_with: Keys | None = None) -> dict:
        seq = len(self.anchors) + 1
        core = {'schema': schema, 'seq': seq, 'created_at': f'2026-12-04T01:00:{seq:02d}.000000Z',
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


def _proof(tmp_path, chain: Chain, first: int, second: int, keys: Keys, rotations=None) -> str:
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
