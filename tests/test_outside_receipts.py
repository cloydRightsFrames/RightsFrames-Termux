"""COSE receipts and the signatures of anchors, checked by other projects' libraries.

tests/outside/crosscheck reads the receipts with veraison/go-cose and fxamacker/cbor,
computes the path with transparency-dev/merkle, and checks the signatures with Go's own
crypto packages and cloudflare/circl. It shares no line with the node or the verifier.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core, rf_cose  # noqa: E402
from outside_programs import find, needs  # noqa: E402

pytestmark = [needs('crosscheck'),
              pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')]

_spec = importlib.util.spec_from_file_location('rf_cose_outside_test', ROOT / 'verifier' / 'rf_cose.py')
verifier = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = verifier
_spec.loader.exec_module(verifier)

PUBLIC = {'ed25519': 'signing_key.pub.pem', 'ml-dsa-65': rf_core.PQ_PUBLIC_KEY_NAME,
          'ml-dsa-87': rf_core.PQ87_PUBLIC_KEY_NAME}


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def crosscheck(requests: list[dict]) -> list[dict]:
    lines = [json.dumps({k: b64(v) if isinstance(v, bytes) else v for k, v in r.items()}) for r in requests]
    done = subprocess.run([find('crosscheck')], input='\n'.join(lines) + '\n', capture_output=True, text=True,
                          timeout=300, check=False)
    assert done.returncode == 0, done.stderr
    out = [json.loads(line) for line in done.stdout.splitlines()]
    assert len(out) == len(requests)
    return out


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    """Eleven entries in three anchors, which cover 4, 7 and 11 of them."""
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    base = tmp_path / 'node'
    base.mkdir()
    for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                        ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                        ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'), ('KEY_ID_PATH', base / 'signing_key.id'),
                        ('ANCHOR_PATH', base / 'anchors.jsonl'), ('LOCK_PATH', base / 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, value)
    for count in (4, 3, 4):
        for i in range(count):
            rf_core.append_entry('evt', {'n': i, 'text': 'naive ✓'})
        rf_core.create_anchor()
    rf_cose.sign_roots(rf_core)
    return base


def anchors(base: Path) -> list[dict]:
    return [json.loads(line) for line in (base / 'anchors.jsonl').read_text().splitlines()]


def entry_hashes(base: Path) -> list[bytes]:
    conn = sqlite3.connect(base / 'ledger.db')
    try:
        return [bytes.fromhex(row[0]) for row in conn.execute('SELECT entry_hash FROM ledger_entries ORDER BY id')]
    finally:
        conn.close()


def public(base: Path, algorithm: str):
    return serialization.load_pem_public_key((base / PUBLIC[algorithm]).read_bytes())


def raw(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def receipts(base: Path) -> list[tuple[dict, dict]]:
    """Every receipt the node can make here: what to ask, and what the answer must say."""
    log, hashes, out = anchors(base), entry_hashes(base), []
    for anchor in log:
        for entry_id in range(1, anchor['ledger_count'] + 1):
            for algorithm, blob in rf_cose.inclusion_receipts(base, entry_id, anchor_seq=anchor['seq'])['cose']:
                out.append(({'op': 'receipt', 'receipt': blob, 'key': raw(public(base, algorithm)),
                             'leaf': hashes[entry_id - 1]}, {'algorithm': algorithm, 'anchor': anchor,
                                                             'first': entry_id - 1}))
    for old in log:
        for new in log[old['seq']:]:
            for algorithm, blob in rf_cose.consistency_receipts(base, old['seq'], new['seq'])['cose']:
                out.append(({'op': 'receipt', 'receipt': blob, 'key': raw(public(base, algorithm)),
                             'old_root': bytes.fromhex(old['merkle_root'])},
                            {'algorithm': algorithm, 'anchor': new, 'first': old['ledger_count']}))
    return out


@pytest.mark.parametrize('suite', [pytest.param('v5'), pytest.param('v6', marks=pytest.mark.suite_v6)])
def test_every_receipt_verifies_with_outside_libraries(suite, ledger):
    post_quantum = {'v5': 'ml-dsa-65', 'v6': 'ml-dsa-87'}[suite]
    asked = receipts(ledger)
    assert len(asked) == 2 * (4 + 7 + 11) + 2 * 3
    assert {expected['algorithm'] for _, expected in asked} == {post_quantum, 'ed25519'}
    origin = 'rightsframes/anchor-log/' + anchors(ledger)[0]['anchor_hash']
    for (_, expected), said in zip(asked, crosscheck([r for r, _ in asked]), strict=True):
        assert said.get('ok'), said
        anchor = expected['anchor']
        assert (said['algorithm'], said['first']) == (expected['algorithm'], expected['first'])
        assert (said['root'], said['size']) == (anchor['merkle_root'], anchor['ledger_count'])
        assert (said['anchor_hash'], said['issuer']) == (anchor['anchor_hash'], origin)
        assert said['key_id'] == anchor['key_id' if expected['algorithm'] == 'ed25519' else 'pq_key_id']


def test_both_refuse_every_changed_receipt(ledger):
    """No byte of a receipt can change without both the verifier and the outside libraries refusing it."""
    base, hashes = ledger, entry_hashes(ledger)
    asked = [dict(rf_cose.inclusion_receipts(base, 6)['cose'])['ed25519'],
             dict(rf_cose.consistency_receipts(base, 1, 3)['cose'])['ed25519']]
    key = public(base, 'ed25519')
    given = [{'leaf': hashes[5]}, {'old_root': bytes.fromhex(anchors(base)[0]['merkle_root'])}]
    requests = []
    for blob, proves in zip(asked, given, strict=True):
        for i in range(len(blob)):
            for bit in (0x01, 0x80):
                changed = blob[:i] + bytes([blob[i] ^ bit]) + blob[i + 1:]
                requests.append({'op': 'receipt', 'receipt': changed, 'key': raw(key), **proves})
                with pytest.raises(verifier.ReceiptError):
                    verifier.verify_receipt(changed, key, **{'entry_hash' if k == 'leaf' else k: v
                                                             for k, v in proves.items()})
        # Another entry, another earlier root, another key.
        requests.append({'op': 'receipt', 'receipt': blob, 'key': raw(key), **{k: hashes[0] for k in proves}})
        requests.append({'op': 'receipt', 'receipt': blob, 'key': bytes(32), **proves})
    assert len(requests) > 900
    accepted = [r for r, said in zip(requests, crosscheck(requests), strict=True) if said['ok']]
    assert accepted == []


@pytest.mark.parametrize('suite', [pytest.param('v5'), pytest.param('v6', marks=pytest.mark.suite_v6)])
def test_every_signature_of_an_anchor_verifies_with_outside_libraries(suite, ledger):
    log = anchors(ledger)
    keys = {'signature': ('ed25519', raw(public(ledger, 'ed25519')))}
    if suite == 'v5':
        keys['pq_signature'] = ('ml-dsa-65', raw(public(ledger, 'ml-dsa-65')))
    else:
        keys['pq_signature'] = ('ml-dsa-87', raw(public(ledger, 'ml-dsa-87')))
        keys['slh_signature'] = ('slh-dsa-sha2-256s', slh_public(ledger))
    good, bad = [], []
    for anchor in log:
        assert anchor['schema'] == {'v5': 'rf.anchor.v4', 'v6': 'rf.anchor.v6'}[suite]
        assert {name for name in anchor if name.endswith('signature')} == set(keys)
        for name, (algorithm, key) in keys.items():
            # The post-quantum signatures name the schema of the anchor as their context.
            request = {'op': 'signature', 'algorithm': algorithm, 'message': anchor['anchor_hash'].encode(),
                       'context': '' if algorithm == 'ed25519' else anchor['schema'],
                       'signature': base64.b64decode(anchor[name]), 'key': key}
            good.append(request)
            other = log[anchor['seq'] % len(log)]['anchor_hash'].encode()
            bad.append({**request, 'message': other})
            if algorithm != 'ed25519':
                bad.append({**request, 'context': 'rf.key-rotation.v1'})
    assert [said for said in crosscheck(good) if not said['ok']] == []
    assert [said for said in crosscheck(bad) if said['ok']] == []


def slh_public(base: Path) -> bytes:
    """The raw SLH-DSA key out of its PEM file: the last 64 bytes of the DER structure."""
    pem = (base / rf_core.SLH_PUBLIC_KEY_NAME).read_text()
    return base64.b64decode(''.join(line for line in pem.splitlines() if not line.startswith('-----')))[-64:]
