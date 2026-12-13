"""Genuine evidence from a RightsFrames node verifies, at the trust level its pins earn.

tests/fixtures/<suite>/ holds what a real node made (tests/fixtures/README.md): suite v5
signs Ed25519 + ML-DSA-65, suite v6 adds ML-DSA-87 and SLH-DSA. Each suite has a bundle of
ten entries and four anchors whose checkpoint one witness cosigned through anchor 3, the
same through anchor 3 only, a receipt for entry 2 and an append-only proof from anchor 1
to anchor 4. Every test runs the command line exactly as a user would, and the tampering
tests change one thing an attacker without the keys could change.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from rightsframes_verify import rf_verify as verifier

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
SUITES = ['v5', 'v6']


def run(*args: str) -> tuple[int, dict]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = verifier.main([*args, '--json'])
    return code, json.loads(out.getvalue())


@pytest.fixture(params=SUITES)
def suite(request):
    directory = FIXTURES / request.param
    expected = json.loads((directory / 'expected.json').read_text(encoding='utf-8'))
    return directory, expected


def _members(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _bundle(tmp_path: Path, members: dict[str, bytes]) -> str:
    """Write members back as a bundle, with the manifest's file table matching them."""
    manifest = json.loads(members['manifest.json'])
    manifest['files'] = {name: {'sha256': verifier.sha256_hex(blob), 'bytes': len(blob)}
                         for name, blob in members.items() if name != 'manifest.json'}
    members = {**members, 'manifest.json': json.dumps(manifest).encode('utf-8')}
    path = tmp_path / 'tampered.zip'
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, blob in members.items():
            archive.writestr(name, blob)
    return str(path)


def _lines(blob: bytes) -> list[dict]:
    return [json.loads(line) for line in blob.decode('utf-8').splitlines() if line]


def _jsonl(records: list[dict]) -> bytes:
    return ('\n'.join(json.dumps(record, sort_keys=True, separators=(',', ':')) for record in records)
            + '\n').encode('utf-8')


# ------------------------------------------------------------- what verifies --

def test_a_bundle_alone_is_only_internally_consistent(suite):
    directory, expected = suite
    code, report = run(str(directory / 'bundle.zip'))
    assert (code, report['status'], report['trust_level']) == (10, 'VERIFIED', 'internal_only')
    assert report['ledger_entries'] == expected['entries'] and report['anchors'] == expected['anchors']
    assert report['key_id'] == expected['key_id'] and report['pq_key_id'] == expected['pq_key_id']
    assert report['post_quantum'] == 'hybrid' and report['unanchored_entries'] == 0


@pytest.mark.parametrize('which', [0, -1])
def test_a_bundle_checked_against_an_outside_pin_is_anchor_pinned(suite, which):
    directory, expected = suite
    code, report = run(str(directory / 'bundle.zip'), '--pin-anchor', expected['pins'][which],
                       '--pin-key-id', expected['key_id'], '--require-pq')
    assert (code, report['trust_level']) == (0, 'anchor_pinned')


def test_suite_v6_carries_slh_dsa_and_v5_does_not(suite):
    directory, expected = suite
    code, report = run(str(directory / 'bundle.zip'), '--require-slh-dsa')
    if expected['suite'] == 'v6':
        assert code == 10 and report['slh_key_id'] == expected['slh_key_id']
        assert report['slh_anchors'] == expected['anchors']
    else:
        assert code == 1 and 'SLH-DSA' in report['error']


def test_a_witnessed_bundle_is_witnessed(suite):
    directory, expected = suite
    code, report = run(str(directory / 'witnessed.zip'), '--witness', expected['witness_vkey'],
                       '--require-witnessed-head')
    assert (code, report['trust_level']) == (0, 'witnessed')
    assert report['witnessed_through_anchor'] == expected['witnessed_through_anchor']
    assert [item['name'] for item in report['witness_cosigners']] == [expected['witness_name']]


def test_an_anchor_after_the_witnessed_checkpoint_is_reported(suite):
    directory, expected = suite
    code, report = run(str(directory / 'bundle.zip'), '--witness', expected['witness_vkey'])
    assert (code, report['witnessed_through_anchor']) == (0, 3)
    assert any('not covered by the witnessed checkpoint' in warning for warning in report['warnings'])
    code, report = run(str(directory / 'bundle.zip'), '--witness', expected['witness_vkey'],
                       '--require-witnessed-head')
    assert code == 1 and 'require-witnessed-head' in report['error']


def test_a_receipt_and_a_consistency_proof_verify(suite):
    directory, expected = suite
    code, report = run(str(directory / 'receipt.json'), '--receipt', '--pin-anchor', expected['pins'][-1])
    assert (code, report['trust_level'], report['entry_id']) == (0, 'anchor_pinned', expected['receipt_entry_id'])
    code, report = run(str(directory / 'consistency.json'), '--consistency', '--pin-anchor', expected['pins'][0])
    assert (code, report['trust_level']) == (0, 'anchor_pinned')


# ------------------------------------------------------------ what does not --

def test_a_wrong_pin_fails(suite):
    directory, _ = suite
    code, report = run(str(directory / 'bundle.zip'), '--pin-anchor', '4:' + '0' * 64)
    assert code == 1 and 'pinned anchor 4' in report['error']


def test_a_witness_key_of_another_witness_earns_nothing(suite):
    directory, expected = suite
    other = json.loads((FIXTURES / ('v5' if expected['suite'] == 'v6' else 'v6') / 'expected.json')
                       .read_text(encoding='utf-8'))['witness_vkey']
    code, report = run(str(directory / 'witnessed.zip'), '--witness', other)
    assert code != 0 and report.get('trust_level') != 'witnessed'


def test_an_edited_entry_fails(suite, tmp_path):
    directory, _ = suite
    members = _members(directory / 'bundle.zip')
    entries = _lines(members['ledger.jsonl'])
    payload = entries[1]['payload']
    entries[1]['payload'] = payload.replace('"n":1', '"n":7')
    assert entries[1]['payload'] != payload
    code, report = run(_bundle(tmp_path, {**members, 'ledger.jsonl': _jsonl(entries)}))
    assert code == 1 and report['status'] == 'FAILED'


def test_a_dropped_entry_fails(suite, tmp_path):
    directory, _ = suite
    members = _members(directory / 'bundle.zip')
    entries = _lines(members['ledger.jsonl'])
    code, _report = run(_bundle(tmp_path, {**members, 'ledger.jsonl': _jsonl(entries[:-1])}))
    assert code == 1


def test_a_history_cut_back_to_before_the_pin_fails(suite, tmp_path):
    directory, expected = suite
    members = _members(directory / 'bundle.zip')
    anchors = _lines(members['anchors.jsonl'])[:-1]
    entries = _lines(members['ledger.jsonl'])[:int(anchors[-1]['ledger_count'])]
    members = {name: blob for name, blob in members.items() if name not in ('checkpoint', 'checkpoint_key.pub.pem')}
    members = {**members, 'anchors.jsonl': _jsonl(anchors), 'ledger.jsonl': _jsonl(entries)}
    code, report = run(_bundle(tmp_path, members), '--pin-anchor', expected['pins'][-1])
    assert code == 1 and report['status'] == 'FAILED'


@pytest.mark.parametrize('field', ['signature', 'pq_signature', 'slh_signature'])
def test_a_signature_from_another_anchor_fails(suite, tmp_path, field):
    directory, _ = suite
    members = _members(directory / 'bundle.zip')
    anchors = _lines(members['anchors.jsonl'])
    if field not in anchors[-1]:
        pytest.skip(f'suite has no {field}')
    anchors[-1][field] = anchors[0][field]
    code, _report = run(_bundle(tmp_path, {**members, 'anchors.jsonl': _jsonl(anchors)}))
    assert code == 1


def test_stripping_the_post_quantum_signatures_fails(suite, tmp_path):
    directory, _ = suite
    members = _members(directory / 'bundle.zip')
    anchors = _lines(members['anchors.jsonl'])
    for field in ('pq_signature', 'pq_key_id', 'slh_signature', 'slh_key_id'):
        anchors[-1].pop(field, None)
    code, _report = run(_bundle(tmp_path, {**members, 'anchors.jsonl': _jsonl(anchors)}))
    assert code == 1


def test_an_edited_receipt_fails(suite, tmp_path):
    directory, _ = suite
    receipt = json.loads((directory / 'receipt.json').read_text(encoding='utf-8'))
    payload = receipt['entry']['payload']
    receipt['entry']['payload'] = payload.replace('"n":1', '"n":5')
    assert receipt['entry']['payload'] != payload
    path = tmp_path / 'receipt.json'
    path.write_text(json.dumps(receipt), encoding='utf-8')
    assert run(str(path), '--receipt')[0] == 1


def test_a_consistency_proof_with_its_anchors_swapped_fails(suite, tmp_path):
    directory, _ = suite
    proof = json.loads((directory / 'consistency.json').read_text(encoding='utf-8'))
    proof['first_anchor'], proof['second_anchor'] = proof['second_anchor'], proof['first_anchor']
    path = tmp_path / 'proof.json'
    path.write_text(json.dumps(proof), encoding='utf-8')
    assert run(str(path), '--consistency')[0] == 1


def test_a_flipped_bit_in_a_signature_fails(suite, tmp_path):
    directory, _ = suite
    members = _members(directory / 'bundle.zip')
    anchors = _lines(members['anchors.jsonl'])
    raw = bytearray(base64.b64decode(anchors[-1]['pq_signature']))
    raw[len(raw) // 2] ^= 0x01
    anchors[-1]['pq_signature'] = base64.b64encode(bytes(raw)).decode('ascii')
    assert run(_bundle(tmp_path, {**members, 'anchors.jsonl': _jsonl(anchors)}))[0] == 1
