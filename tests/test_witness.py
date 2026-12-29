"""Witness cosignatures against split views: C2SP checkpoints of the anchor log, end to end.

Checks the node (core/rf_checkpoint.py), the reference witness and the verifier's
checkpoint checks (verifier/rf_witness.py), the evidence bundle (rf.evidence.v3) and the
verifier (verifier/rf_verify.py) against each other, against the C2SP protocol rules, and
against vectors written by the Go reference implementations (tests/data/c2sp).
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import urllib.request
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_checkpoint, rf_core, rf_keyseal, rf_merkle, rf_signer  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


witness_mod = _load('rf_witness_test', 'verifier/rf_witness.py')
verifier = _load('rf_verify_witness_test', 'verifier/rf_verify.py')
exporter = _load('rf_export_witness_test', 'tools/rf_export_evidence.py')

VECTORS = json.loads((ROOT / 'tests' / 'data' / 'c2sp' / 'vectors.json').read_text(encoding='utf-8'))
NOW = 1_800_000_000
needs_pq = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA-65')


def _raw(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


# ------------------------------------------------------- Go reference -------

def test_merkle_roots_and_consistency_proofs_match_the_go_reference():
    leaves = VECTORS['leaves']
    for size, root in enumerate(VECTORS['roots']):
        assert rf_checkpoint.tree_root(leaves[:size]).hex() == root
        assert witness_mod.merkle_root([bytes.fromhex(leaf) for leaf in leaves[:size]]).hex() == root
    assert len(VECTORS['consistency']) == 190
    for case in VECTORS['consistency']:
        size1, size2, proof = case['size1'], case['size2'], case['proof']
        root1, root2 = VECTORS['roots'][size1], VECTORS['roots'][size2]
        assert rf_merkle.consistency_path(leaves[:size2], size1) == proof
        nodes = [bytes.fromhex(node) for node in proof]
        assert witness_mod.verify_consistency(size1, size2, nodes, bytes.fromhex(root1), bytes.fromhex(root2))
        assert not witness_mod.verify_consistency(size1, size2, nodes, bytes.fromhex(root2), bytes.fromhex(root1))
        if nodes:
            bent = [bytes([nodes[0][0] ^ 1]) + nodes[0][1:]] + nodes[1:]
            assert not witness_mod.verify_consistency(size1, size2, bent, bytes.fromhex(root1), bytes.fromhex(root2))
            assert not witness_mod.verify_consistency(size1, size2, nodes[:-1], bytes.fromhex(root1),
                                                      bytes.fromhex(root2))


def test_keys_notes_and_cosignatures_match_the_go_reference():
    log_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTORS['log_seed']))
    witness_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(VECTORS['witness_seed']))
    origin, name = VECTORS['origin'], VECTORS['witness_name']
    assert origin == rf_checkpoint.ORIGIN_PREFIX + VECTORS['leaves'][0]
    assert '+' in VECTORS['log_vkey'].split('+', 2)[2]  # a '+' inside the key: names never have one
    for module in (rf_checkpoint, witness_mod):
        assert module.vkey(origin, 0x01, _raw(log_key)) == VECTORS['log_vkey']
        assert module.vkey(name, 0x04, _raw(witness_key)) == VECTORS['witness_vkey']
        assert module.parse_vkey(VECTORS['witness_vkey'])['public_raw'] == _raw(witness_key)
    text = rf_checkpoint.checkpoint_text(origin, VECTORS['checkpoint_size'],
                                         bytes.fromhex(VECTORS['roots'][VECTORS['checkpoint_size']]))
    assert text.decode() == VECTORS['checkpoint_text']
    signed = text + b'\n' + rf_checkpoint.signature_line(origin, rf_checkpoint.key_hash(origin, 0x01, _raw(log_key)),
                                                          log_key.sign(text))
    assert signed.decode() == VECTORS['signed_note']  # Ed25519 is deterministic: byte for byte
    cosigned = VECTORS['cosigned_note'].encode()
    report = witness_mod.verify_rightsframes_checkpoint(
        cosigned, VECTORS['leaves'], log_public_raw=_raw(log_key),
        witnesses=[witness_mod.parse_vkey(VECTORS['witness_vkey'])], quorum=1, now=NOW)
    assert report['size'] == 13 and report['cosigners'][0]['name'] == name
    text2, signatures = rf_checkpoint.parse_note(cosigned)
    assert text2 == text and len(signatures) == 2
    stamp = rf_checkpoint.verify_cosignature(text2, rf_checkpoint.parse_vkey(VECTORS['witness_vkey']),
                                             signatures[1][2])
    assert stamp == report['cosigners'][0]['timestamp']


# --------------------------------------------------- the witness alone ------

class Log:
    """A toy C2SP log for driving a witness directly: leaves, signed checkpoints, requests."""

    def __init__(self, leaves: list[str], origin: str | None = None, seed: bytes = b'\x07' * 32):
        self.leaves = leaves
        self.origin = origin or rf_checkpoint.ORIGIN_PREFIX + leaves[0]
        self.key = Ed25519PrivateKey.from_private_bytes(seed)
        self.vkey = witness_mod.vkey(self.origin, 0x01, _raw(self.key))

    def note(self, size: int, root: bytes | None = None, key: Ed25519PrivateKey | None = None) -> bytes:
        root = rf_checkpoint.tree_root(self.leaves[:size]) if root is None else root
        text = rf_checkpoint.checkpoint_text(self.origin, size, root)
        key = key or self.key
        digest = rf_checkpoint.key_hash(self.origin, 0x01, _raw(key))
        return text + b'\n' + rf_checkpoint.signature_line(self.origin, digest, key.sign(text))

    def body(self, old: int, size: int, **note_args) -> bytes:
        proof = rf_merkle.consistency_path(self.leaves[:size], old) if old <= size else []
        return rf_checkpoint.add_checkpoint_body(old, proof, self.note(size, **note_args))


def _leaves(label: str, count: int) -> list[str]:
    return [hashlib.sha256(f'{label} {i}'.encode()).hexdigest() for i in range(count)]


@pytest.fixture
def witness_dir(tmp_path):
    directory = tmp_path / 'witness'
    vkey = witness_mod.init_witness(directory, 'witness.test/w1')
    return directory, vkey


class Clock:
    def __init__(self, now: float = NOW):
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_the_witness_cosigns_only_extensions_of_what_it_cosigned(witness_dir):
    directory, vkey = witness_dir
    log = Log(_leaves('a', 9))
    witness_mod.add_log(directory, log.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    key = witness_mod.parse_vkey(vkey)

    code, kind, line = witness.add_checkpoint(log.body(0, 3))
    assert (code, kind) == (200, witness_mod.TEXT)
    note = log.note(3) + line
    checked = witness_mod.verify_rightsframes_checkpoint(note, log.leaves, log_public_raw=_raw(log.key),
                                                         witnesses=[key], quorum=1, now=NOW)
    assert checked['cosigners'] == [{'name': 'witness.test/w1', 'timestamp': NOW, 'algorithms': ['Ed25519'],
                                     'post_quantum': False}]

    assert witness.add_checkpoint(log.body(0, 5)) == (409, 'text/x.tlog.size', b'3\n')
    assert witness.add_checkpoint(log.body(3, 6))[0] == 200
    assert witness.add_checkpoint(log.body(6, 6))[0] == 200  # the same tree again: fine

    fork = Log(log.leaves[:4] + _leaves('fork', 5), origin=log.origin)
    code, _, _ = witness.add_checkpoint(fork.body(6, 7))  # diverges at leaf 5
    assert code == 422
    code, _, _ = witness.add_checkpoint(fork.body(6, 6))  # same size, other root
    assert code == 422
    evidence = list((directory / 'evidence').iterdir())
    assert len(evidence) == 2 and all(b'old 6' in path.read_bytes() for path in evidence)

    origin_hash = hashlib.sha256(log.origin.encode()).hexdigest()
    stored = witness.checkpoint(origin_hash)
    text, signatures = witness_mod.parse_note(stored)
    assert witness_mod.parse_checkpoint(text)[1] == 6
    assert [name for name, _, _ in signatures] == [log.origin, 'witness.test/w1']
    assert witness.checkpoint('0' * 64) is None and witness.checkpoint('../x') is None
    # A restarted witness continues from its persisted state.
    again = witness_mod.Witness(directory, clock=Clock(NOW + 60))
    assert again.add_checkpoint(log.body(0, 9)) == (409, 'text/x.tlog.size', b'6\n')
    assert again.add_checkpoint(log.body(6, 9))[0] == 200


def test_the_witness_refuses_what_the_protocol_refuses(witness_dir):
    directory, _ = witness_dir
    log = Log(_leaves('b', 6))
    witness_mod.add_log(directory, log.vkey, qpd=3)
    clock = Clock()
    witness = witness_mod.Witness(directory, clock=clock)
    stranger = Log(_leaves('c', 6))
    assert witness.add_checkpoint(stranger.body(0, 2))[0] == 404
    impostor = Ed25519PrivateKey.from_private_bytes(b'\x09' * 32)
    assert witness.add_checkpoint(log.body(0, 2, key=impostor))[0] == 403
    good = log.body(0, 2)
    signature_at = good.rindex(b' ') + 10
    bad_signature = good[:signature_at] + (b'A' if good[signature_at:signature_at + 1] != b'A' else b'B') \
        + good[signature_at + 1:]
    assert witness.add_checkpoint(bad_signature)[0] in (400, 403)
    assert witness.add_checkpoint(rf_checkpoint.add_checkpoint_body(3, [], log.note(2)))[0] == 400
    for body in (b'', b'old 0', b'old 00\n\n' + log.note(2), b'new 0\n\n' + log.note(2),
                 b'old 0\nnot base64!\n\n' + log.note(2), b'old 0\n' + _b64(b'short').encode() + b'\n\n' + log.note(2),
                 b'old 0\n\n' + log.note(2).replace(b'\n\n', b'\n'), b'old 0\n\n' + log.note(2)[:-1],
                 b'old 0\n\n' + log.note(2).replace(b'2\n', b'02\n', 1)):
        assert witness.add_checkpoint(body)[0] == 400, body[:40]
    too_many = b'old 1\n' + (_b64(b'\x00' * 32).encode() + b'\n') * 64 + b'\n' + log.note(2)
    assert witness.add_checkpoint(too_many)[0] == 400
    assert witness.add_checkpoint(b'old 0\n\n' + b'x' * 70000)[0] == 413
    proof_for_nothing = rf_checkpoint.add_checkpoint_body(0, [VECTORS['roots'][1]], log.note(2))
    assert witness.add_checkpoint(proof_for_nothing)[0] == 422
    empty = Log(log.leaves, origin=log.origin)
    assert witness.add_checkpoint(rf_checkpoint.add_checkpoint_body(0, [], empty.note(0, root=b'\x01' * 32)))[0] == 422
    assert witness.add_checkpoint(rf_checkpoint.add_checkpoint_body(0, [], empty.note(0)))[0] == 200
    assert witness.add_checkpoint(log.body(0, 2))[0] == 200
    assert witness.add_checkpoint(log.body(2, 3))[0] == 200
    assert witness.add_checkpoint(log.body(3, 4))[0] == 429  # qpd 3: three cosignatures today
    clock.now += 86400
    assert witness.add_checkpoint(log.body(3, 4))[0] == 200


def test_the_witness_never_crashes_on_hostile_requests(witness_dir):
    directory, _ = witness_dir
    log = Log(_leaves('d', 8))
    witness_mod.add_log(directory, log.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    assert witness.add_checkpoint(log.body(0, 4))[0] == 200
    seed = log.body(4, 8)
    rng = random.Random(20261204)
    codes = set()
    for _ in range(3000):
        body = bytearray(seed)
        for _ in range(rng.randint(1, 4)):
            choice = rng.random()
            position = rng.randrange(len(body))
            if choice < 0.5:
                body[position] = rng.randrange(256)
            elif choice < 0.75:
                del body[position:position + rng.randint(1, 8)]
            else:
                body[position:position] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        code, kind, response = witness.add_checkpoint(bytes(body))
        assert isinstance(response, bytes) and kind in (witness_mod.TEXT, witness_mod.SIZE_TYPE)
        codes.add(code)
    assert codes <= {200, 400, 403, 404, 409, 413, 422}
    assert witness.add_checkpoint(log.body(4, 8))[0] in (200, 409)


def test_the_witness_refuses_to_continue_from_corrupt_state(witness_dir):
    directory, _ = witness_dir
    log = Log(_leaves('e', 5))
    witness_mod.add_log(directory, log.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    assert witness.add_checkpoint(log.body(0, 2))[0] == 200
    state = next((directory / 'state').iterdir())
    state.write_bytes(log.note(4) + b'\n')  # someone rewrote it to skip ahead, without a cosignature
    assert witness.add_checkpoint(log.body(4, 5))[0] == 500
    if os.name == 'posix':
        (directory / 'witness_key.pem').chmod(0o644)
        with pytest.raises(PermissionError):
            witness_mod.Witness(directory)


# ------------------------------------------- node, witness, bundle, verifier -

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
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    for variable in ('RF_KEY_PASSPHRASE', 'RF_KEY_PASSPHRASE_FILE', 'RF_REQUIRE_SEALED_KEYS',
                     *rf_signer.COMMAND_VARIABLES.values()):
        monkeypatch.delenv(variable, raising=False)
    base = _point(monkeypatch, tmp_path / 'node')

    class Node:
        def __init__(self):
            self.base = base
            self.count = 0

        def anchor(self, n: int = 1) -> dict:
            for _ in range(n):
                rf_core.append_entry('evt', {'n': self.count})
                self.count += 1
                newest = rf_core.create_anchor()
            return newest

        def bundle(self, name: str = 'bundle.zip', **kwargs) -> str:
            out = tmp_path / name
            exporter.export_bundle(rf_core.DATA_DIR, out, **kwargs)
            return str(out)

        def point(self, other: Path) -> None:
            _point(monkeypatch, other)

    return Node()


@pytest.fixture
def witnesses(tmp_path):
    """Start reference witnesses over HTTP on 127.0.0.1; stopped at teardown."""
    running = []

    def start(name: str, clock=None):
        directory = tmp_path / name.replace('/', '_')
        vkey = witness_mod.init_witness(directory, name)
        entry = {'dir': directory, 'vkey': vkey, 'name': name, 'clock': clock}

        def serve(log_vkey: str):
            witness = witness_mod.Witness(directory, **({'clock': clock} if clock else {}))
            server = witness_mod.make_server(witness, '127.0.0.1', 0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            running.append(server)
            entry.update(server=server, witness=witness,
                         url=f'http://127.0.0.1:{server.server_address[1]}/')
            return entry

        def trust(log_vkey: str):
            witness_mod.add_log(directory, log_vkey)
            return serve(log_vkey)

        entry['trust'], entry['serve'] = trust, serve
        return entry

    yield start
    for server in running:
        server.shutdown()
        server.server_close()


def _log_vkey() -> str:
    return rf_checkpoint.status()['vkey']


@needs_pq
def test_a_witnessed_bundle_verifies_as_witnessed(node, witnesses, capsys):
    first = node.anchor(3)
    rf_checkpoint.create_key()
    w1 = witnesses('witness.test/w1')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    result = rf_checkpoint.submit()
    assert result['quorum_met'] and result['size'] == 3 and result['cosignatures'] == 1
    assert (node.base / rf_checkpoint.WITNESSED_NAME).read_bytes() == result['checkpoint']
    status = rf_checkpoint.status()
    assert status['custody'] == 'plaintext file' and status['witnessed']['size'] == 3
    assert status['witnesses'][0]['cosigned_size'] == 3

    bundle = node.bundle()
    report = verifier.verify_bundle(bundle, witnesses=[w1['vkey']], require_witnessed_head=True,
                                    witness_max_age_hours=1)
    assert report['status'] == 'VERIFIED' and report['trust_level'] == 'witnessed'
    assert report['witnessed_through_anchor'] == 3 and report['witness_quorum'] == 1
    genesis = rf_core._read_anchors()[0]
    assert report['checkpoint_origin'] == rf_checkpoint.ORIGIN_PREFIX + genesis['anchor_hash']
    assert first['seq'] == 3 and genesis['seq'] == 1
    assert report['checkpoint_log_key'] == _log_vkey()
    assert [item['name'] for item in report['witness_cosigners']] == ['witness.test/w1']
    assert not any('anchor pin' in warning for warning in report['warnings'])
    # Without --witness the checkpoint is checked against the anchors, and the
    # cosignatures are reported as not checked.
    plain = verifier.verify_bundle(bundle)
    assert plain['trust_level'] == 'internal_only' and plain['checkpoint_size'] == 3
    assert plain['checkpoint_unchecked_cosigners'] == ['witness.test/w1']
    assert any('--witness' in warning for warning in plain['warnings'])
    assert verifier.main([bundle, '--witness', w1['vkey']]) == 0
    assert verifier.main([bundle]) == 10
    capsys.readouterr()

    node.anchor()  # not witnessed yet
    later = node.bundle('later.zip')
    report = verifier.verify_bundle(later, witnesses=[w1['vkey']])
    assert report['witnessed_through_anchor'] == 3 and report['anchors'] == 4
    assert any('not covered by the witnessed checkpoint' in warning for warning in report['warnings'])
    with pytest.raises(verifier.VerificationError, match='require-witnessed-head'):
        verifier.verify_bundle(later, witnesses=[w1['vkey']], require_witnessed_head=True)
    # v2 for older verifiers, and the checkpoint fetched from the witness instead.
    old = node.bundle('old.zip', include_checkpoint=False)
    assert verifier.verify_bundle(old)['trust_level'] == 'internal_only'
    origin_hash = hashlib.sha256(status['origin'].encode()).hexdigest()
    with urllib.request.urlopen(f"{w1['url']}{origin_hash}/checkpoint", timeout=10) as response:
        fetched = response.read()
    report = verifier.verify_bundle(old, witnesses=[w1['vkey']], checkpoint=fetched)
    assert report['trust_level'] == 'witnessed' and report['witnessed_through_anchor'] == 3
    with pytest.raises(verifier.VerificationError, match='no witnessed checkpoint'):
        verifier.verify_bundle(old, witnesses=[w1['vkey']])


@needs_pq
def test_the_node_follows_its_witnesses_across_anchors_and_lost_state(node, witnesses):
    node.anchor(2)
    rf_checkpoint.create_key()
    w1 = witnesses('witness.test/w1')['trust'](_log_vkey())
    w2 = witnesses('witness.test/w2')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    rf_checkpoint.add_witness(w2['vkey'], w2['url'])
    rf_checkpoint.set_quorum(2)
    assert rf_checkpoint.submit()['cosignatures'] == 2
    node.anchor(5)
    result = rf_checkpoint.submit()  # each witness gets a consistency proof from size 2
    assert result['quorum_met'] and result['size'] == 7
    (node.base / rf_checkpoint.STATE_NAME).unlink()  # the node forgot what they cosigned
    node.anchor()
    result = rf_checkpoint.submit()  # each answers 409 with its size, the node proves from there
    assert result['quorum_met'] and all('witness_size' in item for item in result['witnesses'])
    report = verifier.verify_bundle(node.bundle(), witnesses=[w1['vkey'], w2['vkey']],
                                    require_witnessed_head=True)
    assert report['trust_level'] == 'witnessed' and report['witness_quorum'] == 2

    w2['server'].shutdown()  # one witness down: the quorum of 2 is missed
    w2['server'].server_close()
    node.anchor()
    result = rf_checkpoint.submit(timeout=5)
    assert not result['quorum_met'] and result['cosignatures'] == 1
    assert [item['status'] for item in result['witnesses']] == ['cosigned', 'unreachable']
    witnessed = rf_checkpoint.witnessed()
    assert witnessed['size'] == 8  # the stored checkpoint still meets the node's quorum
    report = verifier.verify_bundle(node.bundle('one.zip'), witnesses=[w1['vkey'], w2['vkey']],
                                    witness_quorum=1)
    assert report['witnessed_through_anchor'] == 8



@needs_pq
def test_a_witness_that_signs_with_two_keys_is_understood(node, witnesses):
    """Public witnesses often sign with an Ed25519 and a post-quantum key: two lines per answer."""
    node.anchor(2)
    rf_checkpoint.create_key()
    w = witnesses('witness.test/two-keys')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w['vkey'], w['url'])
    # A cosignature line by the same witness name under another key (an ML-DSA-44 sized one).
    other = rf_checkpoint.key_hash('witness.test/two-keys', 0x06, b'\x01' * 1312)
    extra = rf_checkpoint.signature_line('witness.test/two-keys', other, b'\x00' * 8 + b'\x02' * 2420)

    def post(url, body, timeout):
        code, data = rf_checkpoint.http_post(url, body, timeout)
        return code, (extra + data + extra if code == 200 else data)

    result = rf_checkpoint.submit(post=post)
    assert result['quorum_met'] and result['witnesses'][0]['status'] == 'cosigned'
    note = (node.base / rf_checkpoint.WITNESSED_NAME).read_bytes()
    assert note.count(b'witness.test/two-keys') == 1, 'only the line by the configured key is kept'
    report = verifier.verify_bundle(node.bundle(), witnesses=[w['vkey']], require_witnessed_head=True)
    assert report['trust_level'] == 'witnessed'



def test_a_node_without_post_quantum_keys_is_witnessed_too(node, witnesses, monkeypatch, capsys):
    """rf.evidence.v3 needs the ML-DSA-65 key; a classic node's bundle leaves the checkpoint
    out, and the verifier checks the published one with --checkpoint."""
    monkeypatch.setenv('RF_PQ_SIGNING', 'off')
    node.anchor(2)
    rf_checkpoint.create_key()
    w = witnesses('witness.test/classic')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w['vkey'], w['url'])
    assert rf_checkpoint.submit()['quorum_met']
    capsys.readouterr()
    bundle = node.bundle()
    assert 'witnessed_checkpoint.txt left out' in capsys.readouterr().err
    with zipfile.ZipFile(bundle) as archive:
        assert 'checkpoint' not in archive.namelist()
    note = (node.base / rf_checkpoint.WITNESSED_NAME).read_bytes()
    report = verifier.verify_bundle(bundle, witnesses=[w['vkey']], checkpoint=note, require_witnessed_head=True)
    assert report['trust_level'] == 'witnessed' and report['witnessed_through_anchor'] == 2
    with pytest.raises(ValueError, match='needs the ML-DSA-65 key'):
        node.bundle('required.zip', include_checkpoint=True)


@needs_pq
def test_a_split_view_cannot_get_both_histories_cosigned(node, witnesses, tmp_path):
    node.anchor(3)
    rf_checkpoint.create_key()
    w1 = witnesses('witness.test/w1')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    assert rf_checkpoint.submit()['quorum_met']
    # The operator copies the node, keys and all, to show one party another history.
    clone = tmp_path / 'clone'
    shutil.copytree(node.base, clone)
    honest = node.base
    node.anchor()
    assert rf_checkpoint.submit()['size'] == 4
    honest_checkpoint = (honest / rf_checkpoint.WITNESSED_NAME).read_bytes()

    node.point(clone)
    rf_core.append_entry('evt', {'other': 'history'})
    rf_core.create_anchor()
    result = rf_checkpoint.submit()
    assert not result['quorum_met']
    assert result['witnesses'][0]['status'] == 'refused'
    assert result['witnesses'][0]['http_status'] == 422
    assert 'does not extend the history' in result['witnesses'][0]['error']
    assert len(list((w1['dir'] / 'evidence').iterdir())) == 1  # the witness kept the fork
    fork_bundle = node.bundle('fork.zip')
    # The fork carries only the shared, witnessed prefix ...
    report = verifier.verify_bundle(fork_bundle, witnesses=[w1['vkey']])
    assert report['witnessed_through_anchor'] == 3 and report['anchors'] == 4
    with pytest.raises(verifier.VerificationError, match='require-witnessed-head'):
        verifier.verify_bundle(fork_bundle, witnesses=[w1['vkey']], require_witnessed_head=True)
    # ... and the honest history's checkpoint does not fit it.
    with pytest.raises(verifier.VerificationError, match='root does not match'):
        verifier.verify_bundle(fork_bundle, witnesses=[w1['vkey']], checkpoint=honest_checkpoint)


@needs_pq
def test_a_rolled_back_anchor_log_is_reported_as_a_conflict(node, witnesses, tmp_path):
    node.anchor(2)
    rf_checkpoint.create_key()
    w1 = witnesses('witness.test/w1')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    backup = tmp_path / 'backup'
    shutil.copytree(node.base, backup)
    node.anchor(2)
    assert rf_checkpoint.submit()['size'] == 4
    node.point(backup)  # restored from an older backup: 2 anchors, witness has 4
    (backup / rf_checkpoint.STATE_NAME).unlink(missing_ok=True)
    result = rf_checkpoint.submit()
    assert result['witnesses'][0]['status'] == 'conflict'
    assert 'rolled back or forked' in result['witnesses'][0]['error']


@needs_pq
def test_the_verifier_refuses_checkpoints_that_do_not_match(node, witnesses, tmp_path):
    node.anchor(3)
    rf_checkpoint.create_key()
    clock = Clock(NOW)
    w1 = witnesses('witness.test/w1', clock=clock)['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    rf_checkpoint.submit()
    bundle = node.bundle()
    stranger = witness_mod.init_witness(tmp_path / 'stranger', 'witness.test/stranger')
    fail = verifier.VerificationError
    with pytest.raises(fail, match='0 of the required 1'):
        verifier.verify_bundle(bundle, witnesses=[stranger], now=NOW)
    report = verifier.verify_bundle(bundle, witnesses=[w1['vkey'], stranger], witness_quorum=1, now=NOW)
    assert [item['name'] for item in report['witness_cosigners']] == ['witness.test/w1']
    with pytest.raises(fail, match='cosigned too long ago'):
        verifier.verify_bundle(bundle, witnesses=[w1['vkey']], witness_max_age_hours=1, now=NOW + 7200)
    with pytest.raises(fail, match='dated in the future'):
        verifier.verify_bundle(bundle, witnesses=[w1['vkey']], now=NOW - 3600)
    with pytest.raises(fail, match='witness-quorum'):
        verifier.verify_bundle(bundle, witnesses=[w1['vkey']], witness_quorum=2, now=NOW)
    with pytest.raises(fail, match='need at least one --witness'):
        verifier.verify_bundle(bundle, require_witnessed_head=True)
    with pytest.raises(fail, match='--witness:'):
        verifier.verify_bundle(bundle, witnesses=[_log_vkey()])  # a log key (type 0x01) is no witness key
    note = (node.base / rf_checkpoint.WITNESSED_NAME).read_bytes()
    text, signatures = rf_checkpoint.parse_note(note)
    origin, size, root = rf_checkpoint.parse_checkpoint_text(text)
    for other in (origin.replace('/anchor-log/', '/anchor-log/0'),
                  origin.replace('rightsframes.online/', 'rightsframes/')):  # the name up to v0.7.0
        assert other != origin
        text = rf_checkpoint.checkpoint_text(other, size, root)
        with pytest.raises(fail, match='origin is malformed|another log'):
            verifier.verify_bundle(bundle, checkpoint=text + b'\n' + note.split(b'\n\n', 1)[1])
    bad_witness_line = note.replace(note.split(b'\n')[-2], note.split(b'\n')[-2][:-6] + b'AAAAA=')
    with pytest.raises(fail, match='does not verify|not canonical|malformed'):
        verifier.verify_bundle(bundle, witnesses=[w1['vkey']], checkpoint=bad_witness_line, now=NOW)
    unsigned = note.replace(note.split(b'\n')[4] + b'\n', b'')  # drop the node's own signature
    with pytest.raises(fail, match="not signed by the node's checkpoint key"):
        verifier.verify_bundle(bundle, checkpoint=unsigned)
    too_big = rf_checkpoint.checkpoint_text(origin, 99, root) + b'\n' + note.split(b'\n\n', 1)[1]
    with pytest.raises(fail, match='covers 99 anchors'):
        verifier.verify_bundle(bundle, checkpoint=too_big)
    # A bundle whose manifest disagrees with its checkpoint members.
    import zipfile
    tampered = tmp_path / 'tampered.zip'
    with zipfile.ZipFile(bundle) as source, zipfile.ZipFile(tampered, 'w') as target:
        for info in source.infolist():
            data = source.read(info.filename)
            if info.filename == 'manifest.json':
                manifest = json.loads(data)
                manifest['checkpoint_size'] = 2
                data = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()
            target.writestr(info.filename, data)
    with pytest.raises(fail, match='manifest checkpoint size'):
        verifier.verify_bundle(str(tampered))


@needs_pq
def test_the_exporter_refuses_a_checkpoint_that_does_not_match_the_anchor_log(node, witnesses, tmp_path):
    node.anchor(2)
    rf_checkpoint.create_key()
    w1 = witnesses('witness.test/w1')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    rf_checkpoint.submit()
    witnessed = node.base / rf_checkpoint.WITNESSED_NAME
    note = witnessed.read_bytes()
    text = note.split(b'\n\n', 1)[0] + b'\n'
    origin, size, root = rf_checkpoint.parse_checkpoint_text(text)
    witnessed.write_bytes(rf_checkpoint.checkpoint_text(origin, size, b'\x00' * 32) + b'\n'
                          + note.split(b'\n\n', 1)[1])
    with pytest.raises(ValueError, match='does not match the anchor log'):
        node.bundle('refused.zip')
    assert not (tmp_path / 'refused.zip').exists()
    assert verifier.verify_bundle(node.bundle('v2.zip', include_checkpoint=False))['status'] == 'VERIFIED'


@needs_pq
def test_the_node_never_signs_a_checkpoint_of_an_anchor_log_that_does_not_verify(node):
    node.anchor(2)
    rf_checkpoint.create_key()
    path = rf_core.ANCHOR_PATH
    lines = path.read_bytes().splitlines(keepends=True)
    anchor = json.loads(lines[1])
    digit = anchor['created_at'][-2]
    anchor['created_at'] = anchor['created_at'][:-2] + ('1' if digit == '0' else '0') + 'Z'  # always a change
    lines[1] = (json.dumps(anchor, sort_keys=True, separators=(',', ':')) + '\n').encode()
    path.write_bytes(b''.join(lines))
    with pytest.raises(ValueError, match='does not verify'):
        rf_checkpoint.sign_checkpoint()


@needs_pq
def test_the_checkpoint_key_is_sealed_and_role_bound(node, monkeypatch, tmp_path):
    passphrase = tmp_path / 'passphrase'
    passphrase.write_text('correct horse battery staple 2026\n', encoding='utf-8')
    passphrase.chmod(0o600)
    monkeypatch.setenv('RF_KEY_PASSPHRASE_FILE', str(passphrase))
    monkeypatch.setenv('RF_REQUIRE_SEALED_KEYS', '1')
    node.anchor()
    rf_checkpoint.create_key()
    key_file = node.base / rf_checkpoint.KEY_NAME
    assert rf_keyseal.describe(key_file.read_bytes())['role'] == 'checkpoint'
    assert rf_checkpoint.status()['custody'] == 'sealed file'
    note, info = rf_checkpoint.sign_checkpoint()
    assert info['size'] == 1 and note.startswith(info['text'])
    with pytest.raises(ValueError, match='already has a checkpoint key'):
        rf_checkpoint.create_key()
    # The anchor signing key's sealed file cannot stand in for the checkpoint key.
    shutil.copy(node.base / 'signing_key.pem', key_file)
    with pytest.raises(rf_keyseal.SealedKeyError):
        rf_checkpoint.load_signer()


CHECKPOINT_DEVICE = r'''
import base64, hashlib, json, sys
from cryptography.hazmat.primitives import serialization
key = serialization.load_pem_private_key(open(sys.argv[1], 'rb').read(), None)
request = json.loads(sys.stdin.read())
raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
if request['key_id'] != 'ed25519:' + hashlib.sha256(raw).hexdigest():
    sys.exit('this device holds no key ' + request['key_id'])
signature = key.sign(base64.b64decode(request['message_b64']))
print(json.dumps({'signature_b64': base64.b64encode(signature).decode()}))
'''


@needs_pq
def test_the_checkpoint_key_can_live_in_a_device(node, witnesses, monkeypatch, tmp_path):
    node.anchor(2)
    device_key = Ed25519PrivateKey.generate()
    held = tmp_path / 'device.key'
    held.write_bytes(device_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    stub = tmp_path / 'device.py'
    stub.write_text(CHECKPOINT_DEVICE, encoding='utf-8')
    with pytest.raises(ValueError, match='first export'):
        rf_checkpoint.create_key(device=True)
    (node.base / rf_checkpoint.PUBLIC_NAME).write_bytes(device_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(ValueError, match='RF_CHECKPOINT_SIGNER_COMMAND'):
        rf_checkpoint.create_key(device=True)
    with pytest.raises(ValueError, match='held in a device'):
        rf_checkpoint.load_signer()
    other = tmp_path / 'other.key'
    other.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    monkeypatch.setenv('RF_CHECKPOINT_SIGNER_COMMAND', f'"{sys.executable}" "{stub}" "{other}"')
    with pytest.raises(rf_signer.SignerError):  # a device without the key fails its proof
        rf_checkpoint.create_key(device=True)
    monkeypatch.setenv('RF_CHECKPOINT_SIGNER_COMMAND', f'"{sys.executable}" "{stub}" "{held}"')
    assert rf_checkpoint.create_key(device=True)['custody'] == 'device'
    w1 = witnesses('witness.test/w1')['trust'](_log_vkey())
    rf_checkpoint.add_witness(w1['vkey'], w1['url'])
    assert rf_checkpoint.submit()['quorum_met']
    report = verifier.verify_bundle(node.bundle(), witnesses=[w1['vkey']])
    assert report['trust_level'] == 'witnessed'
    assert not (node.base / rf_checkpoint.KEY_NAME).exists()


def test_the_witness_configuration_is_checked(node):
    vkey = witness_mod.init_witness(node.base.parent / 'w', 'witness.test/w1')
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='no checkpoint key yet.*run init first'):
        rf_checkpoint.add_witness(vkey, 'https://witness.example.org/w1/')
    assert not (node.base / rf_checkpoint.WITNESSES_NAME).exists()
    rf_checkpoint.create_key()
    for url in ('http://witness.example.org/', 'ftp://127.0.0.1/', 'https://user:pw@witness.example.org/',
                'https://witness.example.org/?q=1', 'https://', 'not a url'):
        with pytest.raises(rf_checkpoint.WitnessConfigError):
            rf_checkpoint.add_witness(vkey, url)
    log_key = rf_checkpoint.vkey('log.example', 0x01, b'\x01' * 32)
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='0x04'):
        rf_checkpoint.add_witness(log_key, 'https://witness.example.org/')
    config = rf_checkpoint.add_witness(vkey, 'https://witness.example.org/w1/')
    assert config['quorum'] == 1 and config['witnesses'][0]['name'] == 'witness.test/w1'
    assert rf_checkpoint.add_witness(witness_mod.init_witness(node.base.parent / 'w2', 'witness.test/w2'),
                                     'http://127.0.0.1:9/')['witnesses'][1]['url'] == 'http://127.0.0.1:9/'
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='already configured'):
        rf_checkpoint.add_witness(vkey, 'https://other.example.org/')
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='quorum'):
        rf_checkpoint.set_quorum(3)
    assert rf_checkpoint.set_quorum(2)['quorum'] == 2
    assert rf_checkpoint.remove_witness('witness.test/w2')['quorum'] == 1
    assert 'quorum' in rf_checkpoint.status()
    # Removing the last witness turns witnessing off, as on a node that never had one:
    # no file is left for the daily run to fail on.
    assert rf_checkpoint.remove_witness('witness.test/w1') == {'witnesses': [], 'quorum': 1}
    assert not (node.base / rf_checkpoint.WITNESSES_NAME).exists()
    assert 'quorum' not in rf_checkpoint.status()
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='add one first'):
        rf_checkpoint.set_quorum(1)
    assert not (node.base / rf_checkpoint.WITNESSES_NAME).exists()
    (node.base / rf_checkpoint.WITNESSES_NAME).write_text('quorum 1\n', encoding='utf-8')
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='lists no witness.*turn witnessing off'):
        rf_checkpoint.submit()
    (node.base / rf_checkpoint.WITNESSES_NAME).write_text('witness only-one-field\n', encoding='utf-8')
    with pytest.raises(rf_checkpoint.WitnessConfigError, match='line 1'):
        rf_checkpoint.read_witness_config()
    name, digest, key = vkey.split('+', 2)
    wrong = f'{name}+{int(digest, 16) ^ 1:08x}+{key}'
    for module in (rf_checkpoint, witness_mod):
        with pytest.raises(ValueError, match='hash does not match'):
            module.parse_vkey(wrong)


@needs_pq
def test_a_node_with_protected_keys_never_gets_a_plaintext_checkpoint_key(node, monkeypatch, tmp_path):
    passphrase = tmp_path / 'passphrase'
    passphrase.write_text('correct horse battery staple 2026\n', encoding='utf-8')
    passphrase.chmod(0o600)
    monkeypatch.setenv('RF_KEY_PASSPHRASE_FILE', str(passphrase))
    node.anchor()  # the node's own signing keys are sealed
    monkeypatch.delenv('RF_KEY_PASSPHRASE_FILE')
    with pytest.raises(ValueError, match='must not be a plaintext file: set RF_KEY_PASSPHRASE_FILE'):
        rf_checkpoint.create_key()
    assert not any(path.exists() for path in rf_checkpoint._paths()), 'nothing was written'
    assert rf_checkpoint.status()['custody'] == 'none'
    # The daily run's hint is the whole command, with the data directory and the passphrase.
    with pytest.raises(ValueError, match=r'no checkpoint key yet: run python3 tools/rf_checkpoint\.py '
                                         r'--data-dir .+? init with RF_KEY_PASSPHRASE_FILE set'):
        rf_checkpoint.load_signer()
    monkeypatch.setenv('RF_KEY_PASSPHRASE_FILE', str(passphrase))
    assert rf_checkpoint.create_key()['custody'] == 'sealed file'


def test_a_node_whose_keys_live_in_a_device_never_gets_a_plaintext_checkpoint_key(node, monkeypatch):
    for variable in (rf_signer.COMMAND_VARIABLES['ed25519'], rf_signer.COMMAND_VARIABLES['mldsa65']):
        monkeypatch.setenv(variable, 'device-signer --sign')
        with pytest.raises(ValueError, match='sealed or held in a device'):
            rf_checkpoint.create_key()
        monkeypatch.delenv(variable)
    assert not any(path.exists() for path in rf_checkpoint._paths())
    assert rf_checkpoint.create_key()['custody'] == 'plaintext file', 'a node with plaintext keys may'


@needs_pq
def test_a_new_log_waits_for_its_witnesses_and_nothing_else_waits(node, witnesses):
    node.anchor(2)
    rf_checkpoint.create_key()
    log_key = _log_vkey()
    # Both witnesses run, but their operators have not added this log yet: they answer 404.
    w1 = witnesses('witness.test/w1')['serve'](log_key)
    w2 = witnesses('witness.test/w2')['serve'](log_key)
    for entry in (w1, w2):
        rf_checkpoint.add_witness(entry['vkey'], entry['url'])
    rf_checkpoint.set_quorum(2)

    def configure(entry, key):  # the witness's operator adds a log key; the witness reloads
        witness_mod.add_log(entry['dir'], key)
        entry['witness'].logs = witness_mod.Witness(entry['dir']).logs

    result = rf_checkpoint.submit()
    assert (result['quorum_met'], result['waiting'], result['cosignatures']) == (False, True, 0)
    assert [item['http_status'] for item in result['witnesses']] == [404, 404]
    configure(w1, log_key)
    result = rf_checkpoint.submit()
    assert (result['cosignatures'], result['quorum_met'], result['waiting']) == (1, False, True)
    # A witness that cosigned this log before and now does not know it: never waiting.
    w1['witness'].logs = {}
    result = rf_checkpoint.submit()
    assert (result['cosignatures'], result['waiting']) == (0, False)
    w1['witness'].logs = witness_mod.Witness(w1['dir']).logs
    # A witness that knows the origin under another key refuses with 403: never waiting.
    configure(w2, rf_checkpoint.vkey(rf_checkpoint.status()['origin'], 0x01,
                                     _raw(Ed25519PrivateKey.generate())))
    result = rf_checkpoint.submit()
    assert [item.get('http_status') for item in result['witnesses']] == [None, 403]
    assert (result['cosignatures'], result['waiting']) == (1, False)
    # An unreachable witness: never waiting.
    w2['server'].shutdown()
    w2['server'].server_close()
    result = rf_checkpoint.submit()
    assert result['witnesses'][1]['status'] == 'unreachable' and result['waiting'] is False
    assert not (node.base / rf_checkpoint.WITNESSED_NAME).exists()
    # Once the quorum has been met, a witness that does not know the log is never waiting.
    rf_checkpoint.remove_witness('witness.test/w2')
    assert rf_checkpoint.submit()['quorum_met']
    w3 = witnesses('witness.test/w3')['serve'](log_key)
    rf_checkpoint.add_witness(w3['vkey'], w3['url'])
    rf_checkpoint.set_quorum(2)
    result = rf_checkpoint.submit()
    assert [item.get('http_status') for item in result['witnesses']] == [None, 404]
    assert (result['quorum_met'], result['waiting']) == (False, False)


@needs_pq
def test_the_command_line_tools_end_to_end(node, witnesses, tmp_path):
    node.anchor(2)
    env = {**os.environ, 'RF_DATA_DIR': str(node.base), 'RF_PQ_SIGNING': 'auto'}
    tool = [sys.executable, str(ROOT / 'tools' / 'rf_checkpoint.py')]

    def run(*args, code=0):
        done = subprocess.run([*tool, *args], env=env, capture_output=True, text=True, timeout=120, check=False)
        assert done.returncode == code, done.stderr + done.stdout
        return done.stdout if code == 0 else done.stdout + done.stderr

    out = run('init')
    vkey = next(line.split(': ', 1)[1] for line in out.splitlines() if line.startswith('log verifier key: '))
    assert 'custody: plaintext file' in out
    request = run('request')
    assert vkey in request and 'participate (at) lists.witness-network.org' in request
    assert 'Contact: (the email address or web page' in request
    request = run('request', '--contact', 'https://example.org/contact')
    assert 'Contact: https://example.org/contact\n' in request
    run('submit', code=1)  # no witnesses yet
    directory = tmp_path / 'cli-witness'
    done = subprocess.run([sys.executable, str(ROOT / 'verifier' / 'rf_witness.py'), 'init', '--dir', str(directory),
                           '--name', 'witness.test/cli'], capture_output=True, text=True, timeout=60, check=True)
    # By default a witness has an ML-DSA-44 and an Ed25519 key: one verifier key per line.
    witness_vkeys = done.stdout.split()
    assert len(witness_vkeys) == 2
    types = sorted(base64.b64decode(key.split('+', 2)[2])[0] for key in witness_vkeys)
    assert types == [0x04, 0x06]
    pq_vkey = next(key for key in witness_vkeys if base64.b64decode(key.split('+', 2)[2])[0] == 0x06)
    witness_vkey = next(key for key in witness_vkeys if key != pq_vkey)
    subprocess.run([sys.executable, str(ROOT / 'verifier' / 'rf_witness.py'), 'add-log', '--dir', str(directory),
                    '--vkey', vkey], capture_output=True, text=True, timeout=60, check=True)
    witness = witness_mod.Witness(directory)
    server = witness_mod.make_server(witness, '127.0.0.1', 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f'http://127.0.0.1:{server.server_address[1]}'
        for key in witness_vkeys:  # one witness with two keys: added twice, asked once
            run('add-witness', '--vkey', key, '--url', url)
        hashes = [anchor['anchor_hash'] for anchor in rf_core._read_anchors()]
        have = tmp_path / 'have'
        have.write_text('', encoding='utf-8')
        out = run('submit', '--out-dir', str(tmp_path / 'first'), '--have-file', str(have))
        assert 'witness: witness.test/cli cosigned' in out and 'quorum_met: yes' in out
        assert 'waiting: no\n' in out
        assert 'published: 00000002.checkpoint' in out
        # Nothing published yet: the leaves list every anchor hash.
        assert (tmp_path / 'first' / '00000002.leaves').read_text() == f'1 {hashes[0]}\n2 {hashes[1]}\n'
        have.write_text('00000001.checkpoint\n00000001.leaves\n', encoding='utf-8')
        out = run('submit', '--out-dir', str(tmp_path / 'publish'), '--have-file', str(have))
        assert 'published: 00000002.checkpoint' in out
        published = (tmp_path / 'publish' / '00000002.checkpoint').read_bytes()
        assert published == (node.base / rf_checkpoint.WITNESSED_NAME).read_bytes()
        # Anchor 1 is published already: only the hash the checkpoint adds.
        assert (tmp_path / 'publish' / '00000002.leaves').read_text() == f'2 {hashes[1]}\n'
        have.write_text('00000002.checkpoint\n', encoding='utf-8')
        assert 'published: none' in run('submit', '--out-dir', str(tmp_path / 'publish'), '--have-file', str(have))
        # A published checkpoint larger than the anchor log: a rolled-back log is not published.
        have.write_text('00000009.checkpoint\n', encoding='utf-8')
        assert 'shorter than the checkpoint already published' in run(
            'submit', '--out-dir', str(tmp_path / 'later'), '--have-file', str(have), code=1)
        assert not (tmp_path / 'later').exists()
        # A pair is written whole or not at all, and never over another file.
        clash = tmp_path / 'clash'
        clash.mkdir()
        (clash / '00000002.checkpoint').write_bytes(b'someone else\n')
        have.write_text('', encoding='utf-8')
        assert 'File exists' in run('submit', '--out-dir', str(clash), '--have-file', str(have), code=1)
        assert [item.name for item in clash.iterdir()] == ['00000002.checkpoint'], 'no half pair is left'
        assert (clash / '00000002.checkpoint').read_bytes() == b'someone else\n'
        shown = run('show')
        assert 'witness: witness.test/cli' in shown and 'witnessed: anchors 1..2' in shown
        assert '[Ed25519 + ML-DSA-44]' in shown and 'witness.test/cli (Ed25519 + ML-DSA-44)' in shown
        stored = (node.base / rf_checkpoint.WITNESSED_NAME).read_bytes()
        assert stored.count(b'\xe2\x80\x94 witness.test/cli ') == 2  # one cosignature per key
        bundle = node.bundle()
        verify_tool = [sys.executable, str(ROOT / 'verifier' / 'rf_verify.py'), bundle]
        for extra in (['--witness', witness_vkey], ['--witness', pq_vkey, '--witness-pq-only'],
                      ['--witness', witness_vkey, '--witness', pq_vkey, '--witness-pq-only']):
            verify = subprocess.run([*verify_tool, *extra, '--require-witnessed-head', '--json'],
                                    capture_output=True, text=True, timeout=120, check=False)
            assert verify.returncode == 0, (extra, verify.stdout)
            report = json.loads(verify.stdout)
            assert report['trust_level'] == 'witnessed' and report['witness_quorum'] == 1
            assert report['witness_cosigners'][0]['name'] == 'witness.test/cli'
        assert report['witness_cosigners'][0]['algorithms'] == ['Ed25519', 'ML-DSA-44']
        refused = subprocess.run([*verify_tool, '--witness', witness_vkey, '--witness-pq-only', '--json'],
                                 capture_output=True, text=True, timeout=120, check=False)
        assert refused.returncode == 1 and 'none of the --witness keys is an ML-DSA-44 key' in refused.stdout
    finally:
        server.shutdown()
        server.server_close()
    server_down = run('submit', code=3)
    assert 'unreachable' in server_down and 'quorum_met: no' in server_down
    assert 'waiting: no\n' in server_down
    assert run('remove-witness', '--name', 'witness.test/cli') == 'witnesses: 0 (witnessing is off)\n'
    assert 'no witnesses configured, so witnessing is off' in run('submit', code=1)


def test_the_witness_serves_over_http(tmp_path):
    directory = tmp_path / 'w'
    witness_mod.init_witness(directory, 'witness.test/http')
    log = Log(_leaves('h', 4))
    witness_mod.add_log(directory, log.vkey)
    server = witness_mod.make_server(witness_mod.Witness(directory), '127.0.0.1', 0, prefix='/rf')
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{server.server_address[1]}/rf'
    try:
        assert rf_checkpoint.http_post(base + '/add-checkpoint', log.body(0, 2), 10)[0] == 200
        code, body = rf_checkpoint.http_post(base + '/add-checkpoint', log.body(0, 3), 10)
        assert (code, body) == (409, b'2\n')
        assert rf_checkpoint.http_post(base + '/elsewhere', log.body(2, 3), 10)[0] == 404
        origin_hash = hashlib.sha256(log.origin.encode()).hexdigest()
        with urllib.request.urlopen(f'{base}/{origin_hash}/checkpoint', timeout=10) as response:
            assert response.headers['Content-Type'] == witness_mod.TEXT
            assert witness_mod.parse_checkpoint(witness_mod.parse_note(response.read())[0])[1] == 2
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------ ML-DSA-44 cosignatures ----

def _mldsa():
    return pytest.importorskip('cryptography.hazmat.primitives.asymmetric.mldsa')


needs_mldsa44 = pytest.mark.skipif(
    importlib.util.find_spec('cryptography.hazmat.primitives.asymmetric.mldsa') is None,
    reason='cryptography build lacks ML-DSA')


def _expected_subtree(name: str, timestamp: int, origin: str, start: int, end: int, root: bytes) -> bytes:
    """c2sp.org/tlog-cosignature CosignedSubtree, written out from the specification by hand."""
    return (b'subtree/v1\n\x00' + bytes([len(name.encode())]) + name.encode()
            + timestamp.to_bytes(8, 'big') + bytes([len(origin.encode())]) + origin.encode()
            + start.to_bytes(8, 'big') + end.to_bytes(8, 'big') + root)


def test_the_cosigned_subtree_is_the_c2sp_structure():
    root = bytes(range(32))
    expected = _expected_subtree('witness.example/pq', 1_700_000_000, 'example.com/log', 0, 13, root)
    assert expected[:12] == b'subtree/v1\n\x00' and len(expected) == 12 + 1 + 18 + 8 + 1 + 15 + 8 + 8 + 32
    assert witness_mod.cosigned_subtree('witness.example/pq', 1_700_000_000, 'example.com/log', 0, 13,
                                        root) == expected
    text = f'example.com/log\n13\n{_b64(root)}\n'.encode()
    assert witness_mod.checkpoint_cosigned_subtree('witness.example/pq', text, 1_700_000_000) == expected
    assert rf_checkpoint.cosigned_subtree('witness.example/pq', 1_700_000_000, text) == expected
    with pytest.raises(ValueError, match='extension lines'):
        witness_mod.checkpoint_cosigned_subtree('w', text + b'ext\n', 1)
    for args in ((5, 'o', 3, 2, root), (5, 'o', 1, 2, root), (0, 'o', 4, 4, root), (0, 'o', 0, 1, b'x' * 31),
                 (0, '', 0, 1, root), (1 << 64, 'o', 0, 1, root)):
        with pytest.raises(ValueError):
            witness_mod.cosigned_subtree('w', *args)
    with pytest.raises(ValueError):
        witness_mod.cosigned_subtree('n' * 256, 0, 'o', 0, 1, root)
    # A subtree that does not start at 0 is cosigned without a time; an empty one has the empty hash.
    assert witness_mod.cosigned_subtree('w', 0, 'o', 4, 9, root)[-48:-32] == (4).to_bytes(8, 'big') + (9).to_bytes(8, 'big')
    assert witness_mod.cosigned_subtree('w', 0, 'o', 7, 7, witness_mod.EMPTY_ROOT)


@needs_mldsa44
def test_ml_dsa_44_cosignatures_verify_and_fail_closed():
    mldsa = _mldsa()
    private = mldsa.MLDSA44PrivateKey.from_seed_bytes(hashlib.sha256(b'rf ml-dsa-44 witness').digest())
    raw = private.public_key().public_bytes_raw()
    assert len(raw) == 1312
    name = 'witness.example/pq'
    vkey = witness_mod.vkey(name, 0x06, raw)
    assert vkey.split('+')[1] == hashlib.sha256(name.encode() + b'\n\x06' + raw).digest()[:4].hex()
    for module in (witness_mod, rf_checkpoint):
        key = module.parse_vkey(vkey, (0x04, 0x06))
        assert key['algorithm'] == 0x06 and key['public_raw'] == raw
        with pytest.raises(ValueError):
            module.parse_vkey(vkey)  # not accepted where only Ed25519 keys are
        with pytest.raises(ValueError):
            module.parse_vkey(witness_mod.vkey(name, 0x06, raw[:-1]), (0x06,))
    log = Log(_leaves('pq', 13))
    text, _ = rf_checkpoint.parse_note(log.note(13))
    signature = witness_mod.sign_cosignature(private, 0x06, name, text, NOW)
    assert len(signature) == 8 + 2420 and signature[:8] == NOW.to_bytes(8, 'big')
    key = witness_mod.parse_vkey(vkey, (0x06,))
    assert witness_mod.verify_key_cosignature(text, key, signature) == NOW
    assert rf_checkpoint.verify_cosignature(text, rf_checkpoint.parse_vkey(vkey, (0x06,)), signature) == NOW
    # Pure ML-DSA with an empty context over exactly the CosignedSubtree.
    origin, size, root, _ = witness_mod.parse_checkpoint(text)
    private.public_key().verify(signature[8:], _expected_subtree(name, NOW, origin, 0, size, root))
    bad = [signature[:7] + bytes([signature[7] ^ 1]) + signature[8:],    # another time
           signature[:-1] + bytes([signature[-1] ^ 1]),                  # a flipped bit
           signature[:-1], signature + b'\x00']                          # wrong length
    for item in bad:
        assert witness_mod.verify_key_cosignature(text, key, item) is None
        with pytest.raises(ValueError):
            rf_checkpoint.verify_cosignature(text, rf_checkpoint.parse_vkey(vkey, (0x06,)), item)
    other = witness_mod.parse_vkey(witness_mod.vkey('witness.example/other', 0x06, raw), (0x06,))
    assert witness_mod.verify_key_cosignature(text, other, signature) is None   # commits to the name
    assert witness_mod.verify_key_cosignature(log.note(12).split(b'\n\n')[0] + b'\n', key, signature) is None
    assert witness_mod.verify_key_cosignature(text + b'ext\n', key, signature) is None
    with pytest.raises(TypeError):
        witness_mod.verify_cosignature(text, key['public'], signature, algorithm=0x06)


@needs_mldsa44
def test_a_witness_with_both_keys_cosigns_once_per_key(tmp_path):
    directory = tmp_path / 'w'
    vkeys = witness_mod.init_witness(directory, 'witness.test/both', (0x04, 0x06)).split('\n')
    keys = [witness_mod.parse_vkey(v, (0x04, 0x06)) for v in vkeys]
    assert [k['algorithm'] for k in keys] == [0x04, 0x06]
    assert {p.name for p in directory.iterdir()} >= {'witness_key.pem', 'witness_key_mldsa44.pem'}
    log = Log(_leaves('b', 6))
    witness_mod.add_log(directory, log.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    assert witness.vkeys == vkeys
    code, _, lines = witness.add_checkpoint(log.body(0, 4))
    assert code == 200 and lines.count(b'\n') == 2
    note = log.note(4) + lines
    checked = witness_mod.verify_rightsframes_checkpoint(note, log.leaves, witnesses=keys, quorum=1, now=NOW)
    assert checked['cosigners'] == [{'name': 'witness.test/both', 'timestamp': NOW,
                                     'algorithms': ['Ed25519', 'ML-DSA-44'], 'post_quantum': True}]
    pq = witness_mod.verify_rightsframes_checkpoint(note, log.leaves, witnesses=keys, quorum=1, now=NOW,
                                                     post_quantum_only=True)
    assert pq['cosigners'][0]['post_quantum']
    # The stored state carries both cosignatures and is checked with both keys.
    again = witness_mod.Witness(directory, clock=Clock(NOW + 60))
    assert again.add_checkpoint(log.body(4, 6))[0] == 200
    # A checkpoint with extension lines: ML-DSA-44 cannot cover them, so only Ed25519 cosigns.
    ext = Log(_leaves('e', 3), origin='example.com/ext')
    witness_mod.add_log(directory, ext.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    text = rf_checkpoint.checkpoint_text(ext.origin, 3, rf_checkpoint.tree_root(ext.leaves)) + b'ext line\n'
    digest = rf_checkpoint.key_hash(ext.origin, 0x01, _raw(ext.key))
    body = rf_checkpoint.add_checkpoint_body(0, [], text + b'\n' + rf_checkpoint.signature_line(
        ext.origin, digest, ext.key.sign(text)))
    code, _, lines = witness.add_checkpoint(body)
    assert code == 200 and lines.count(b'\n') == 1


@needs_mldsa44
def test_an_ml_dsa_44_only_witness_and_an_added_key(tmp_path):
    directory = tmp_path / 'pq'
    vkey = witness_mod.init_witness(directory, 'witness.test/pq', (0x06,))
    log = Log(_leaves('p', 3))
    witness_mod.add_log(directory, log.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    code, _, line = witness.add_checkpoint(log.body(0, 3))
    assert code == 200
    key = witness_mod.parse_vkey(vkey, (0x06,))
    assert witness_mod.verify_rightsframes_checkpoint(log.note(3) + line, log.leaves, witnesses=[key],
                                                      quorum=1, now=NOW, post_quantum_only=True)
    ext = Log(_leaves('x', 2), origin='example.com/x')
    witness_mod.add_log(directory, ext.vkey)
    text = rf_checkpoint.checkpoint_text(ext.origin, 2, rf_checkpoint.tree_root(ext.leaves)) + b'ext\n'
    signed = text + b'\n' + rf_checkpoint.signature_line(ext.origin, rf_checkpoint.key_hash(
        ext.origin, 0x01, _raw(ext.key)), ext.key.sign(text))
    code, _, message = witness_mod.Witness(directory).add_checkpoint(rf_checkpoint.add_checkpoint_body(0, [], signed))
    assert code == 400 and b'extension lines' in message
    # An Ed25519 witness gets an ML-DSA-44 key later and cosigns with both from then on.
    old = tmp_path / 'old'
    witness_mod.init_witness(old, 'witness.test/old')
    new_key = witness_mod.add_key(old, 0x06)
    assert witness_mod.parse_vkey(new_key, (0x06,))['name'] == 'witness.test/old'
    with pytest.raises(ValueError, match='already has'):
        witness_mod.add_key(old, 0x06)
    assert len(witness_mod.Witness(old).vkeys) == 2


@needs_mldsa44
def test_a_log_may_sign_its_checkpoints_with_ml_dsa_44(tmp_path):
    mldsa = _mldsa()
    directory = tmp_path / 'w'
    witness_mod.init_witness(directory, 'witness.test/w')
    leaves = _leaves('l', 5)
    origin = 'example.com/pq-log'
    log_key = mldsa.MLDSA44PrivateKey.generate()
    log_vkey = witness_mod.vkey(origin, 0x06, log_key.public_key().public_bytes_raw())
    witness_mod.add_log(directory, log_vkey)
    text = rf_checkpoint.checkpoint_text(origin, 5, rf_checkpoint.tree_root(leaves))
    signature = witness_mod.sign_cosignature(log_key, 0x06, origin, text, NOW)
    note = text + b'\n' + rf_checkpoint.signature_line(origin, witness_mod.parse_vkey(log_vkey, (0x06,))['key_hash'],
                                                       signature)
    witness = witness_mod.Witness(directory, clock=Clock())
    assert witness.add_checkpoint(rf_checkpoint.add_checkpoint_body(0, [], note))[0] == 200
    forged = note[:-10] + (b'A' if note[-10:-9] != b'A' else b'B') + note[-9:]
    assert witness_mod.Witness(tmp_path / 'w', clock=Clock()).add_checkpoint(
        rf_checkpoint.add_checkpoint_body(0, [], forged))[0] in (400, 403)


@needs_mldsa44
def test_the_quorum_counts_witnesses_and_pq_only_counts_ml_dsa_44(tmp_path):
    log = Log(_leaves('q', 4))
    both, classical = tmp_path / 'both', tmp_path / 'classical'
    keys = [witness_mod.parse_vkey(v, (0x04, 0x06)) for v in
            witness_mod.init_witness(both, 'witness.test/both', (0x04, 0x06)).split('\n')]
    keys.append(witness_mod.parse_vkey(witness_mod.init_witness(classical, 'witness.test/classical')))
    lines = b''
    for directory in (both, classical):
        witness_mod.add_log(directory, log.vkey)
        code, _, line = witness_mod.Witness(directory, clock=Clock()).add_checkpoint(log.body(0, 4))
        assert code == 200
        lines += line
    note = log.note(4) + lines
    check = witness_mod.verify_rightsframes_checkpoint
    assert len(check(note, log.leaves, witnesses=keys, quorum=2, now=NOW)['cosigners']) == 2
    with pytest.raises(ValueError, match=r'1 of the required 2 .*post-quantum.*classical cosigned with Ed25519 only'):
        check(note, log.leaves, witnesses=keys, quorum=2, now=NOW, post_quantum_only=True)
    assert check(note, log.leaves, witnesses=keys, quorum=1, now=NOW, post_quantum_only=True)
    # A bad ML-DSA-44 cosignature fails even where only Ed25519 would be counted.
    text, signatures = witness_mod.parse_note(note)
    broken = b''.join(witness_mod.signature_line(n, k, s if len(s) != 2428 else s[:-1] + bytes([s[-1] ^ 1]))
                      for n, k, s in signatures)
    with pytest.raises(ValueError, match=r'witness.test/both does not verify \(ML-DSA-44\)'):
        check(text + b'\n' + broken, log.leaves, witnesses=keys, quorum=1, now=NOW)


@needs_mldsa44
def test_the_node_asks_a_two_key_witness_once_and_keeps_both_cosignatures(tmp_path):
    directory = tmp_path / 'w'
    vkeys = witness_mod.init_witness(directory, 'witness.test/both', (0x04, 0x06)).split('\n')
    log = Log(_leaves('n', 3))
    witness_mod.add_log(directory, log.vkey)
    witness = witness_mod.Witness(directory, clock=Clock())
    calls = []

    def post(url, body, timeout):
        calls.append(url)
        code, _, data = witness.add_checkpoint(body)
        return code, data

    group = [{**rf_checkpoint.parse_vkey(v, (0x04, 0x06)), 'url': 'https://witness.example/'} for v in vkeys]
    note = log.note(3)
    text, _ = rf_checkpoint.parse_note(note)
    info = {'text': text, 'size': 3, 'hashes': log.leaves}
    result = rf_checkpoint.ask_witness(group, note, info, 0, post=post)
    assert calls == ['https://witness.example/add-checkpoint']
    assert result['status'] == 'cosigned' and result['algorithms'] == ['Ed25519', 'ML-DSA-44']
    assert result['line'].count(b'\n') == 2
    # A response whose ML-DSA-44 cosignature is wrong is refused as a whole.
    def tampered(url, body, timeout):
        code, data = post(url, body, timeout)
        sigs = rf_checkpoint.parse_signature_lines(data)
        return code, b''.join(rf_checkpoint.signature_line(n, k, s if len(s) == 72 else s[:-1] + bytes([s[-1] ^ 1]))
                              for n, k, s in sigs)
    witness = witness_mod.Witness(directory, clock=Clock(NOW + 5))
    bad = rf_checkpoint.ask_witness(group, note, info, 3, post=tampered)
    assert bad['status'] == 'invalid' and 'ML-DSA-44' in bad['error']
