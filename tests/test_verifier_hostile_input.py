"""Malformed input is rejected with VerificationError, never with another exception type.

Every case below once escaped from verify_bundle / verify_receipt / verify_consistency as a
different exception (ValueError, UnicodeEncodeError, TypeError, lzma.LZMAError,
UnicodeDecodeError). The command line already failed closed on them; callers of the
functions did not get the documented error. Found by fuzzing in RightsFrames.
"""
from __future__ import annotations

import base64
import copy
import importlib.util
import io
import json
import struct
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests' / 'fixtures' / 'v6'


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load('rf_verify_hostile_test', 'rightsframes_verify/rf_verify.py')
INTERNAL = 'internal verifier error'


@pytest.fixture
def world(tmp_path):
    """A genuine suite v6 bundle (ten entries, four anchors), receipt and consistency proof.

    tests/fixtures/README.md says how they were made by a RightsFrames node.
    """
    bundle = tmp_path / 'bundle.zip'
    bundle.write_bytes((FIXTURES / 'bundle.zip').read_bytes())
    with zipfile.ZipFile(bundle) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    return {'tmp': tmp_path, 'bundle': bundle, 'members': members,
            'receipt': json.loads((FIXTURES / 'receipt.json').read_text(encoding='utf-8')),
            'proof': json.loads((FIXTURES / 'consistency.json').read_text(encoding='utf-8'))}


def _zip(members: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=compression) as archive:
        for name, blob in members.items():
            archive.writestr(name, blob)
    return buffer.getvalue()


def _with_manifest(members: dict[str, bytes], **changes) -> dict[str, bytes]:
    """Members with the manifest's file table matching them, then `changes` applied to it."""
    manifest = json.loads(members['manifest.json'])
    manifest['files'] = {name: {'sha256': verifier.sha256_hex(blob), 'bytes': len(blob)}
                         for name, blob in members.items() if name != 'manifest.json'}
    manifest.update(changes)
    return {**members, 'manifest.json': json.dumps(manifest).encode('utf-8')}


def _edit_first_entry(members: dict[str, bytes], **changes) -> dict[str, bytes]:
    lines = members['ledger.jsonl'].decode('utf-8').split('\n')
    entry = json.loads(lines[0])
    entry.update(changes)
    lines[0] = json.dumps(entry)
    return _with_manifest({**members, 'ledger.jsonl': '\n'.join(lines).encode('utf-8')})


def _rejects(world, name: str, blob: bytes, function, match: str, flag: str | None = None) -> None:
    path = world['tmp'] / name
    path.write_bytes(blob)
    with pytest.raises(verifier.VerificationError, match=match):
        function(str(path))
    # The command line reports the same failure, not an unexpected internal error.
    assert verifier.main([str(path), '--json'] + ([flag] if flag else [])) == 1


def test_finite_floats_in_payloads_still_verify(world, capsys):
    report = verifier.verify_bundle(str(world['bundle']))
    assert report['status'] == 'VERIFIED' and report['ledger_entries'] == 10
    assert '\\"ratio\\":2.5' in world['members']['ledger.jsonl'].decode('utf-8')
    path = world['tmp'] / 'receipt.json'
    path.write_bytes((FIXTURES / 'receipt.json').read_bytes())
    assert verifier.verify_receipt(str(path))['entry_id'] == 2


@pytest.mark.parametrize('schema', [[], {}, ['rf.evidence.v2'], 5, None, True])
def test_bundle_manifest_schema_of_any_json_type_is_rejected(world, schema, capsys):
    blob = _zip(_with_manifest(world['members'], schema=schema))
    _rejects(world, 'schema.zip', blob, verifier.verify_bundle, 'unsupported bundle schema')
    assert INTERNAL not in capsys.readouterr().out


def test_bundle_with_corrupt_lzma_member_is_rejected(world, capsys):
    blob = bytearray(_zip(world['members'], zipfile.ZIP_LZMA))
    start = blob.find(b'manifest.json') + len('manifest.json') + 12
    blob[start:start + 40] = b'\xff' * 40
    _rejects(world, 'lzma.zip', bytes(blob), verifier.verify_bundle, 'cannot read bundle')
    assert INTERNAL not in capsys.readouterr().out


def test_bundle_with_undecodable_member_name_is_rejected(world, capsys):
    blob = bytearray(_zip(world['members']))
    directory = blob.find(b'PK\x01\x02')
    flags = struct.unpack_from('<H', blob, directory + 8)[0]
    struct.pack_into('<H', blob, directory + 8, flags | 0x800)  # "name is UTF-8"
    blob[directory + 46] = 0xFF                                  # ... and make it invalid UTF-8
    _rejects(world, 'name.zip', bytes(blob), verifier.verify_bundle, 'cannot read bundle')
    assert INTERNAL not in capsys.readouterr().out


@pytest.mark.parametrize('garbage', [b'', b'PK', b'PK\x05\x06' + b'\x00' * 18, b'\x00' * 4096,
                                     b'PK\x03\x04' + b'\xff' * 200])
def test_bundle_that_is_not_a_zip_is_rejected(world, garbage, capsys):
    # An empty but well-formed archive is readable; it is rejected for its (missing) members.
    _rejects(world, 'garbage.zip', garbage, verifier.verify_bundle,
             'cannot read bundle|unexpected archive members')
    assert INTERNAL not in capsys.readouterr().out


@pytest.mark.parametrize('changes, match', [
    ({'entry_type': '\ud800'}, 'bad entry_type at 1'),
    ({'entry_type': 'evt\udfff'}, 'bad entry_type at 1'),
    ({'payload': '{"a":1e999}'}, 'non-finite JSON number'),
    ({'payload': '{"a":-1e999}'}, 'non-finite JSON number'),
    ({'payload': '{"a":"\\ud800"}'}, 'payload not canonical at 1'),
])
def test_bundle_entry_with_unencodable_content_is_rejected(world, changes, match, capsys):
    blob = _zip(_edit_first_entry(world['members'], **changes))
    _rejects(world, 'entry.zip', blob, verifier.verify_bundle, match)
    assert INTERNAL not in capsys.readouterr().out


def test_bundle_anchor_with_unencodable_field_is_rejected(world, capsys):
    lines = world['members']['anchors.jsonl'].decode('utf-8').split('\n')
    anchor = json.loads(lines[0])
    name = 'pq_key_id' if 'pq_key_id' in anchor else 'schema'
    for value, match in (('\ud800', 'no canonical encoding|unsupported schema'),
                         ('@@INF@@', 'non-finite JSON number')):
        lines[0] = json.dumps({**anchor, name: value}).replace('"@@INF@@"', '1e999')
        members = _with_manifest({**world['members'], 'anchors.jsonl': '\n'.join(lines).encode('utf-8')})
        _rejects(world, 'anchor.zip', _zip(members), verifier.verify_bundle, match)
        assert INTERNAL not in capsys.readouterr().out


@pytest.mark.parametrize('where, value, match', [
    (('entry', 'payload'), '{"a":1e999}', 'non-finite JSON number'),
    (('entry', 'entry_type'), '\ud800', 'bad entry_type'),
    (('entry', 'entry_type'), 'evt\udc00', 'bad entry_type'),
    (('entry', 'payload'), '{"a":"\\udfff"}', 'payload not canonical'),
    (('anchor', 'pq_key_id'), '\udfff', 'no canonical encoding'),
    (('anchor', 'pq_key_id'), '@@INF@@', 'non-finite JSON number'),
    (('anchor', 'pq_key_id'), '@@NEG@@', 'non-finite JSON number'),
    (('anchor', 'pq_key_id'), [], 'anchor hash mismatch'),
    (('anchor', 'pq_key_id'), {'a': None}, 'anchor hash mismatch'),
    (('anchor', 'ledger_count'), '@@INF@@', 'non-finite JSON number'),
    (('anchor', 'key_id'), '\ud800', 'key identity mismatch'),
])
def test_receipt_with_unencodable_content_is_rejected(world, where, value, match, capsys):
    receipt = copy.deepcopy(world['receipt'])
    receipt[where[0]][where[1]] = value
    text = json.dumps(receipt).replace('"@@INF@@"', '1e999').replace('"@@NEG@@"', '-1e999')
    _rejects(world, 'receipt.json', text.encode('ascii'), verifier.verify_receipt, match, '--receipt')
    assert INTERNAL not in capsys.readouterr().out


@pytest.mark.parametrize('anchor, field, value, match', [
    ('first_anchor', 'pq_key_id', '\ud800', 'no canonical encoding'),
    ('second_anchor', 'pq_key_id', '\udfff', 'no canonical encoding'),
    ('first_anchor', 'pq_key_id', '@@INF@@', 'non-finite JSON number'),
    ('second_anchor', 'ledger_count', '@@INF@@', 'non-finite JSON number'),
    ('second_anchor', 'seq', '@@INF@@', 'non-finite JSON number'),
    ('first_anchor', 'pq_key_id', [[]], 'anchor hash mismatch'),
])
def test_consistency_proof_with_unencodable_content_is_rejected(world, anchor, field, value, match, capsys):
    proof = copy.deepcopy(world['proof'])
    proof[anchor][field] = value
    text = json.dumps(proof).replace('"@@INF@@"', '1e999')
    _rejects(world, 'proof.json', text.encode('ascii'), verifier.verify_consistency, match, '--consistency')
    assert INTERNAL not in capsys.readouterr().out


_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'


def _respell(text: str) -> str:
    """The same bytes in another base64 spelling: flip an unused padding bit of the last character.

    b64decode(validate=True) accepts both spellings. An Ed25519 signature (64 bytes) always
    ends in '==', which leaves four unused bits; ML-DSA-65's 3309 bytes leave none.
    """
    body = text.rstrip('=')
    assert len(text) - len(body) in (1, 2), 'needs padding to have unused bits'
    respelled = body[:-1] + _B64[_B64.index(body[-1]) ^ 1] + text[len(body):]
    assert respelled != text and base64.b64decode(respelled) == base64.b64decode(text)
    return respelled


def test_bundle_anchor_with_respelled_signature_is_rejected(world, capsys):
    """Found by fuzz/fuzz_receipt.py and fuzz/fuzz_consistency.py: a signed anchor could be
    rewritten into different bytes that still verified."""
    lines = world['members']['anchors.jsonl'].decode('utf-8').split('\n')
    anchor = json.loads(lines[0])
    lines[0] = json.dumps({**anchor, 'signature': _respell(anchor['signature'])})
    members = _with_manifest({**world['members'], 'anchors.jsonl': '\n'.join(lines).encode('utf-8')})
    _rejects(world, 'respelled.zip', _zip(members), verifier.verify_bundle,
             'signature is not base64 in canonical form')
    assert INTERNAL not in capsys.readouterr().out


def test_receipt_with_respelled_anchor_signature_is_rejected(world, capsys):
    receipt = copy.deepcopy(world['receipt'])
    receipt['anchor']['signature'] = _respell(receipt['anchor']['signature'])
    _rejects(world, 'receipt.json', json.dumps(receipt).encode('ascii'), verifier.verify_receipt,
             'signature is not base64 in canonical form', '--receipt')
    assert INTERNAL not in capsys.readouterr().out


@pytest.mark.parametrize('which', ['first_anchor', 'second_anchor'])
def test_consistency_proof_with_respelled_anchor_signature_is_rejected(world, which, capsys):
    proof = copy.deepcopy(world['proof'])
    proof[which]['signature'] = _respell(proof[which]['signature'])
    _rejects(world, 'proof.json', json.dumps(proof).encode('ascii'), verifier.verify_consistency,
             'signature is not base64 in canonical form', '--consistency')
    assert INTERNAL not in capsys.readouterr().out


@pytest.mark.parametrize('text', ['1e999', '-1e999', '[1e999]', '{"a":{"b":[0,1E400]}}', '1e309'])
def test_strict_loader_rejects_numbers_that_overflow_to_infinity(text):
    with pytest.raises(verifier.VerificationError, match='non-finite JSON number'):
        verifier._loads(text)


@pytest.mark.parametrize('text, expected', [('1e308', 1e308), ('-0.0', -0.0), ('2.5', 2.5),
                                            ('1e-400', 0.0), ('[1,2.0]', [1, 2.0])])
def test_strict_loader_keeps_finite_numbers(text, expected):
    assert verifier._loads(text) == expected
