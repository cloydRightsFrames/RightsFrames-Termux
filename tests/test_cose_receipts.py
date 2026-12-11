"""COSE Receipts (RFC 9942): root signatures by the node, receipts checked by the verifier."""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import random
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core, rf_cose  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cose = _load('rf_cose_verifier_test', 'verifier/rf_cose.py')
needs_pq = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')


# ---------------------------------------------------------------- CBOR ---

# RFC 8949 Appendix A, the items both encoders support.
RFC8949 = [(0, '00'), (1, '01'), (10, '0a'), (23, '17'), (24, '1818'), (25, '1819'), (100, '1864'),
           (1000, '1903e8'), (1000000, '1a000f4240'), (1000000000000, '1b000000e8d4a51000'),
           (18446744073709551615, '1bffffffffffffffff'), (-1, '20'), (-10, '29'), (-100, '3863'),
           (-1000, '3903e7'), (False, 'f4'), (True, 'f5'), (None, 'f6'), (b'', '40'),
           (b'\x01\x02\x03\x04', '4401020304'), ('', '60'), ('a', '6161'), ('IETF', '6449455446'),
           ('"\\', '62225c'), ('ü', '62c3bc'), ('水', '63e6b0b4'), ([], '80'),
           ([1, 2, 3], '83010203'), ([1, [2, 3], [4, 5]], '8301820203820405'),
           (list(range(1, 26)), '98190102030405060708090a0b0c0d0e0f101112131415161718181819'),
           ({}, 'a0'), ({1: 2, 3: 4}, 'a201020304'), ({'a': 1, 'b': [2, 3]}, 'a26161016162820203'),
           (['a', {'b': 'c'}], '826161a161626163')]


@pytest.mark.parametrize('value,hexed', RFC8949)
def test_both_cbor_encoders_match_rfc_8949(value, hexed):
    assert cose.cbor_encode(value).hex() == hexed
    assert rf_cose.encode(value).hex() == hexed
    assert cose.cbor_decode(bytes.fromhex(hexed)) == value


def test_map_keys_are_sorted_by_their_encoding_and_tags_round_trip():
    value = {'b': 1, 'a': 2, 10: 3, -1: 4, 100: 5}
    assert cose.cbor_encode(value) == rf_cose.encode(value)
    assert cose.cbor_encode(value).hex() == 'a50a0318640520046161026162' + '01'
    tagged = cose.cbor_encode(cose.Tag(18, [b'', {}, None, b'']))
    assert tagged == rf_cose.encode(rf_cose.Tag(18, [b'', {}, None, b''])) and tagged[0] == 0xd2
    assert cose.cbor_decode(tagged) == cose.Tag(18, [b'', {}, None, b''])


def test_random_structures_encode_alike():
    rng = random.Random(9942)

    def make(depth=0):
        kind = rng.randrange(7 if depth < 3 else 4)
        if kind == 0:
            return rng.randrange(-2**40, 2**40)
        if kind == 1:
            return rng.randbytes(rng.randrange(40))
        if kind == 2:
            return ''.join(chr(rng.randrange(32, 0x3000)) for _ in range(rng.randrange(8)))
        if kind == 3:
            return rng.choice([None, True, False])
        if kind == 4:
            return [make(depth + 1) for _ in range(rng.randrange(5))]
        if kind == 5:
            return {rng.randrange(-50, 500): make(depth + 1) for _ in range(rng.randrange(5))}
        return {''.join(rng.choice('abc') for _ in range(3)): make(depth + 1) for _ in range(rng.randrange(4))}

    for _ in range(300):
        value = make()
        encoded = cose.cbor_encode(value)
        assert encoded == rf_cose.encode(value)
        assert cose.cbor_decode(encoded) == value


@pytest.mark.parametrize('hexed', [
    '1805',            # 5 not in its shortest form
    '190005',          # likewise, two bytes
    '9f01ff',          # indefinite-length array
    '5f4101ff',        # indefinite-length byte string
    'a201020103',      # duplicate key
    'a203040102',      # keys out of order
    'f93c00',          # a float
    'f7',              # undefined
    '0001',            # trailing byte
    '1a00000005',      # 5 in four bytes
    '62c3',            # text ends early
    '61ff',            # text is not UTF-8
    'a1810102',        # an array as a map key
    'a1a001',          # a map as a map key
    'a1c00001',        # a tagged item as a map key
    '',                # nothing
])
def test_the_decoder_accepts_only_deterministic_cbor(hexed):
    with pytest.raises(cose.ReceiptError):
        cose.cbor_decode(bytes.fromhex(hexed))


@pytest.mark.parametrize('hexed, key', [
    ('a10102', 1), ('a12000', -1), ('a1616101', 'a'), ('a14001', b''),
    ('a1f401', False), ('a1f501', True), ('a1f601', None),
])
def test_map_keys_may_be_integers_strings_bytes_or_simple_values(hexed, key):
    assert list(cose.cbor_decode(bytes.fromhex(hexed))) == [key]


def test_deep_nesting_is_refused():
    with pytest.raises(cose.ReceiptError, match='deeply'):
        cose.cbor_decode(b'\x81' * 40 + b'\x00')


# -------------------------------------------------------------- ledger ---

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
def ledger(tmp_path, monkeypatch):
    """7 entries, anchor 1 (covers 4), anchor 2 (covers 7), then 2 unanchored entries."""
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    base = _point(monkeypatch, tmp_path / 'op')
    for i in range(4):
        rf_core.append_entry('evt', {'n': i})
    a1 = rf_core.create_anchor()
    for i in range(4, 7):
        rf_core.append_entry('evt', {'n': i, 'text': 'naive ✓'})
    a2 = rf_core.create_anchor()
    for i in range(7, 9):
        rf_core.append_entry('evt', {'n': i})
    return {'base': base, 'tmp': tmp_path, 'a1': a1, 'a2': a2}


def _entry_hash(base: Path, entry_id: int) -> bytes:
    conn = sqlite3.connect(base / 'ledger.db')
    try:
        return bytes.fromhex(conn.execute('SELECT entry_hash FROM ledger_entries WHERE id = ?',
                                          (entry_id,)).fetchone()[0])
    finally:
        conn.close()


def _public(base: Path, algorithm: str):
    name = {'ed25519': 'signing_key.pub.pem', 'ml-dsa-65': rf_core.PQ_PUBLIC_KEY_NAME,
            'ml-dsa-87': rf_core.PQ87_PUBLIC_KEY_NAME}[algorithm]
    return serialization.load_pem_public_key((base / name).read_bytes())


@needs_pq
def test_roots_are_signed_once_verified_and_never_by_a_new_key(ledger):
    base = ledger['base']
    keys_before = sorted(p.name for p in base.glob('*.pem'))
    result = rf_cose.sign_roots(rf_core)
    assert result['signed'] == [1, 2] and result['stored'] == 2
    assert sorted(p.name for p in base.glob('*.pem')) == keys_before   # no key was created
    assert rf_cose.sign_roots(rf_core)['signed'] == []   # idempotent
    roots = rf_cose.read_roots(base)
    assert set(roots) == {1, 2}
    for seq, anchor in ((1, ledger['a1']), (2, ledger['a2'])):
        item = roots[seq]
        assert item['anchor_hash'] == anchor['anchor_hash'] and item['merkle_root'] == anchor['merkle_root']
        assert [s['alg'] for s in item['signatures']] == [-49, -19]
        assert [s['kid'] for s in item['signatures']] == [anchor['pq_key_id'], anchor['key_id']]
        protected = cose.cbor_decode(base64.b64decode(item['signatures'][0]['protected']))
        assert protected[1] == -49 and protected[395] == 1 and protected[4] == anchor['pq_key_id'].encode()
        assert protected[15][1] == 'rightsframes/anchor-log/' + ledger['a1']['anchor_hash']
        assert protected[15][7] == bytes.fromhex(anchor['anchor_hash'])
        assert protected[-65537] == anchor['ledger_count']   # the tree size is signed
    if os.name == 'posix':
        assert (base / rf_cose.SIDECAR_NAME).stat().st_mode & 0o777 == 0o600


@needs_pq
def test_inclusion_receipts_verify_for_every_entry_and_algorithm(ledger):
    base = ledger['base']
    rf_cose.sign_roots(rf_core)
    for entry_id in range(1, 8):
        built = rf_cose.inclusion_receipts(base, entry_id)
        anchor = built['receipt']['anchor']
        assert [alg for alg, _ in built['cose']] == ['ml-dsa-65', 'ed25519']
        for algorithm, blob in built['cose']:
            report = cose.verify_receipt(blob, _public(base, algorithm), entry_hash=_entry_hash(base, entry_id),
                                         origin='rightsframes/anchor-log/' + ledger['a1']['anchor_hash'])
            assert report['root'] == anchor['merkle_root'] and report['entry_id'] == entry_id
            assert report['tree_size'] == anchor['ledger_count'] and report['anchor_hash'] == anchor['anchor_hash']
    # Against the earlier anchor too.
    built = rf_cose.inclusion_receipts(base, 2, anchor_seq=1)
    assert cose.verify_receipt(built['cose'][0][1], _public(base, 'ml-dsa-65'),
                               entry_hash=_entry_hash(base, 2))['tree_size'] == 4


@needs_pq
def test_every_tampered_receipt_fails(ledger):
    base = ledger['base']
    rf_cose.sign_roots(rf_core)
    blob = rf_cose.inclusion_receipts(base, 3)['cose'][0][1]
    public, entry = _public(base, 'ml-dsa-65'), _entry_hash(base, 3)
    cose.verify_receipt(blob, public, entry_hash=entry)
    tag = cose.cbor_decode(blob)
    protected, unprotected, payload, signature = tag.value
    size, index, path = cose.cbor_decode(unprotected[396][-1][0])

    def rebuild(p=protected, u=unprotected, pl=payload, s=signature, number=18):
        return cose.cbor_encode(cose.Tag(number, [p, u, pl, s]))

    def proof(*items):
        return {396: {-1: [cose.cbor_encode(list(items))]}}

    def header(label, value):
        return cose.cbor_encode({**cose.cbor_decode(protected), label: value})

    bad = {
        'another entry': (blob, _entry_hash(base, 4)),
        'a flipped path hash': (rebuild(u=proof(size, index, [path[0][:-1] + bytes([path[0][-1] ^ 1])] + path[1:])), entry),
        'another index': (rebuild(u=proof(size, index + 1, path)), entry),
        'another size': (rebuild(u=proof(size + 1, index, path)), entry),
        'a shorter path': (rebuild(u=proof(size, index, path[:-1])), entry),
        'index past the size': (rebuild(u=proof(size, size, path)), entry),
        'a flipped signature': (rebuild(s=signature[:-1] + bytes([signature[-1] ^ 1])), entry),
        'another vds': (rebuild(p=header(395, 2)), entry),
        'another time claim': (rebuild(p=header(15, {**cose.cbor_decode(protected)[15], 6: 1})), entry),
        'a critical header': (rebuild(p=header(2, [99])), entry),
        'another signed tree size': (rebuild(p=header(-65537, size + 1)), entry),
        'the signed size dropped': (rebuild(p=cose.cbor_encode({k: v for k, v in cose.cbor_decode(protected).items()
                                                               if k != -65537})), entry),
        'no tag 18': (rebuild(number=98), entry),
        'a wrong attached payload': (rebuild(pl=b'\x00' * 32), entry),
        'no proof': (rebuild(u={}), entry),
        'a consistency proof instead': (rebuild(u={396: {-2: unprotected[396][-1]}}), entry),
        'trailing bytes': (blob + b'\x00', entry),
    }
    for name, (data, leaf) in bad.items():
        with pytest.raises(cose.ReceiptError):
            cose.verify_receipt(data, public, entry_hash=leaf)
            pytest.fail(name)
    # The right key type, the right key, the right pin and the right node only.
    with pytest.raises(cose.ReceiptError, match='signed with ML-DSA-65'):
        cose.verify_receipt(blob, _public(base, 'ed25519'), entry_hash=entry)
    with pytest.raises(cose.ReceiptError, match='pinned'):
        cose.verify_receipt(blob, public, entry_hash=entry, pin_key_id='mldsa65:' + '0' * 64)
    with pytest.raises(cose.ReceiptError, match='another node'):
        cose.verify_receipt(blob, public, entry_hash=entry, origin='rightsframes/anchor-log/' + '0' * 64)
    other = rf_core._keys.generate(rf_core._keys.MLDSA65).public_key()
    with pytest.raises(cose.ReceiptError, match='another key'):
        cose.verify_receipt(blob, other, entry_hash=entry)
    # An attached payload equal to the root is accepted, as RFC 9942 allows.
    assert cose.verify_receipt(rebuild(pl=bytes.fromhex(ledger['a2']['merkle_root'])), public, entry_hash=entry)


@needs_pq
def test_consistency_receipts_prove_the_later_ledger_extends_the_earlier(ledger):
    base = ledger['base']
    rf_cose.sign_roots(rf_core)
    built = rf_cose.consistency_receipts(base, 1, 2)
    old = bytes.fromhex(ledger['a1']['merkle_root'])
    for algorithm, blob in built['cose']:
        report = cose.verify_receipt(blob, _public(base, algorithm), old_root=old)
        assert (report['tree_size_1'], report['tree_size']) == (4, 7)
        assert report['root'] == ledger['a2']['merkle_root']
        with pytest.raises(cose.ReceiptError):
            cose.verify_receipt(blob, _public(base, algorithm), old_root=b'\x00' * 32)
        with pytest.raises(cose.ReceiptError, match='no inclusion proof'):
            cose.verify_receipt(blob, _public(base, algorithm), entry_hash=_entry_hash(base, 1))
    with pytest.raises(cose.ReceiptError, match='not both'):
        cose.verify_receipt(built['cose'][0][1], _public(base, 'ml-dsa-65'))


@needs_pq
def test_no_root_signature_no_receipt_and_a_bad_log_is_never_signed(ledger):
    base = ledger['base']
    with pytest.raises(rf_cose.CoseUnavailable, match='no COSE root signature yet'):
        rf_cose.inclusion_receipts(base, 1)
    # A tampered stored signature is caught by the verifier before any receipt is written.
    rf_cose.sign_roots(rf_core)
    path = base / rf_cose.SIDECAR_NAME
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    sig = base64.b64decode(lines[1]['signatures'][0]['signature'])
    lines[1]['signatures'][0]['signature'] = base64.b64encode(sig[:-1] + bytes([sig[-1] ^ 1])).decode()
    path.write_text(''.join(json.dumps(line) + '\n' for line in lines))
    with pytest.raises(ValueError, match='does not verify'):  # the node loads its own copy of the verifier
        rf_cose.inclusion_receipts(base, 5)
    # An anchor log that does not verify gets no root signature.
    path.unlink()
    anchors = rf_core.ANCHOR_PATH.read_text().splitlines()
    first = json.loads(anchors[0])
    first['merkle_root'] = '0' * 64
    rf_core.ANCHOR_PATH.write_text(json.dumps(first) + '\n' + '\n'.join(anchors[1:]) + '\n')
    with pytest.raises(ValueError, match='does not verify'):
        rf_cose.sign_roots(rf_core)
    assert not path.exists()


@needs_pq
def test_the_tools_end_to_end(ledger, tmp_path):
    base = ledger['base']
    env = {**os.environ, 'RF_DATA_DIR': str(base), 'RF_PQ_SIGNING': 'auto'}

    def run(*args, code=0):
        done = subprocess.run([sys.executable, *args], env=env, capture_output=True, text=True, timeout=180,
                              cwd=ROOT, check=False)
        assert done.returncode == code, done.stdout + done.stderr
        return done.stdout + done.stderr

    out = run('tools/rf_cose_roots.py', 'sign')
    assert 'signed: 2' in out and 'anchors: 1, 2' in out
    assert 'signed: 0' in run('tools/rf_cose_roots.py', 'sign')
    assert 'anchor 2: ml-dsa-65, ed25519' in run('tools/rf_cose_roots.py', 'status')
    folder = tmp_path / 'cose'
    out = run('tools/rf_export_receipt.py', '--data-dir', str(base), '--entry-id', '6', '--cose-dir', str(folder))
    names = sorted(p.name for p in folder.iterdir())
    assert names == ['receipt-6-anchor2.ed25519.cose', 'receipt-6-anchor2.ml-dsa-65.cose'], out
    assert 'refusing' not in out
    run('tools/rf_export_receipt.py', '--data-dir', str(base), '--entry-id', '6', '--cose-dir', str(folder), code=1)
    out = run('tools/rf_export_consistency.py', '--data-dir', str(base), '--from-seq', '1', '--cose-dir', str(folder))
    assert (folder / 'consistency-1-2.ml-dsa-65.cose').exists()
    key = base / rf_core.PQ_PUBLIC_KEY_NAME
    verify = run('verifier/rf_cose.py', str(folder / 'receipt-6-anchor2.ml-dsa-65.cose'), '--key', str(key),
                 '--entry-hash', _entry_hash(base, 6).hex(), '--json')
    report = json.loads(verify)
    assert report['status'] == 'VERIFIED' and report['entry_id'] == 6 and report['algorithm'] == 'ML-DSA-65'
    failed = run('verifier/rf_cose.py', str(folder / 'receipt-6-anchor2.ml-dsa-65.cose'), '--key', str(key),
                 '--entry-hash', _entry_hash(base, 5).hex(), code=1)
    assert 'FAILED' in failed
    verify = run('verifier/rf_cose.py', str(folder / 'consistency-1-2.ed25519.cose'),
                 '--key', str(base / 'signing_key.pub.pem'), '--old-root', ledger['a1']['merkle_root'], '--json')
    assert json.loads(verify)['tree_size'] == 7
