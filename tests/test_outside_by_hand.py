"""Evidence checked without any program of RightsFrames: with unzip, jq, OpenSSL and git.

tools/check_by_hand.sh states the rules of docs/EVIDENCE-BUNDLE-SPEC.md a second time, in jq, and
leaves every hash and signature to OpenSSL. Here it gets what the verifier gets, and both must come
to the same verdict: on every bundle that the verifier's own tests build, on the demo's attacks, and
on chains of anchors whose rules were broken on purpose and at random. RF_TEST_BY_HAND_CASES=5000 breaks
more of them than the few hundred that every run does.
"""
from __future__ import annotations

import base64
import copy
import datetime as dt
import hashlib
import importlib.util
import itertools
import json
import os
import random
import re
import subprocess
import sys
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import by_hand  # noqa: E402
from core import rf_core, rf_merkle  # noqa: E402
from outside_programs import needs, needs_openssl, openssl  # noqa: E402

pytestmark = [needs('unzip', 'jq', 'git'), needs_openssl(),
              pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')]

ZERO = '0' * 64
PASSED = 'CHECKED_BY_HAND=PASSED\n'


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


@pytest.fixture(autouse=True)
def the_right_openssl(monkeypatch):
    monkeypatch.setenv('OPENSSL', openssl())


# --- the bundles of the verifier's own tests ---

MODULES = ('test_suite_v6', 'test_key_rotation', 'test_key_rotation_core', 'test_post_quantum', 'test_evidence_verifier',
           'test_verifier_hostile_input', 'test_anchor_consistency', 'test_merkle_receipts')


@pytest.fixture(scope='module')
def judged():
    """What the test files of the verifier say when every bundle in them is also checked by hand."""
    def judge(module: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, '-m', 'pytest', '-q', '-p', 'by_hand', '-p', 'no:cacheprovider', f'{module}.py'],
                              cwd=ROOT / 'tests', env={**os.environ, 'OPENSSL': openssl(), 'PYTHONPATH': str(ROOT / 'tests')},
                              capture_output=True, text=True, timeout=600, check=False)
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        yield {module: pool.submit(judge, module) for module in MODULES}


@pytest.mark.parametrize('module', MODULES)
def test_both_judge_every_bundle_of_the_verifiers_tests_alike(judged, module):
    done = judged[module].result()
    assert done.returncode == 0, done.stdout[-4000:]


def test_that_is_a_number_worth_naming(judged):
    total = Counter()
    for run in judged.values():
        total.update(json.loads(re.search(r'^BY_HAND (.*)$', run.result().stdout, re.M).group(1)))
    assert total['accepted'] >= 50 and total['refused'] >= 95, total


@pytest.mark.parametrize('suite', [pytest.param('v5'), pytest.param('v6', marks=pytest.mark.suite_v6)])
def test_the_attacks_of_the_demo(tmp_path, suite):
    done = subprocess.run([sys.executable, str(ROOT / 'tools' / 'rf_demo.py'), '--keep', str(tmp_path / 'demo')],
                          capture_output=True, text=True, timeout=300, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    bundles = {path.stem: path for path in (tmp_path / 'demo').glob('*.zip')}
    pins = {'rotat': by_hand.newest(bundles['rotated']), '': by_hand.newest(bundles['evidence'])}
    said = {name: by_hand.check(path, next(pin for part, pin in pins.items() if part in name)) for name, path in bundles.items()}
    assert {name for name, done in said.items() if done.stdout.endswith(PASSED)} == {'evidence', 'rotated'}
    assert {name for name, done in said.items() if done.returncode == 0} == {'evidence', 'rotated'}
    assert len(said) == {'v5': 11, 'v6': 13}[suite], sorted(said)


# --- the rules for anchors, broken one by one and at random ---
#
# Signatures count as good on both sides here, so that only the rules decide.

T0 = dt.datetime(2026, 11, 1, tzinfo=dt.timezone.utc)
SLH_HEAD = bytes.fromhex('3050300b0609608648016503040318034100')


def _t(days: float, start: dt.datetime = T0) -> str:
    return (start + dt.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


class Keys:
    """The public keys of one key period: Ed25519 and ML-DSA-65, or Ed25519, ML-DSA-87 and SLH-DSA."""

    def __init__(self, suite: int):
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA87PrivateKey
        self.suite, level = suite, {5: 'mldsa65', 6: 'mldsa87'}[suite]
        pair = (Ed25519PrivateKey.generate().public_key(),
                {5: MLDSA65PrivateKey, 6: MLDSA87PrivateKey}[suite].generate().public_key())
        self.raw = [key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) for key in pair]
        pems = [key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo) for key in pair]
        self.files = {'signing_key.pub.pem': pems[0], f'signing_key_{level}.pub.pem': pems[1]}
        self.ids = ['ed25519:' + _sha(self.raw[0]), f'{level}:' + _sha(self.raw[1]), None]
        self.raw.append(os.urandom(64) if suite == 6 else None)
        if suite == 6:
            self.ids[2] = 'slhdsa-sha2-256s:' + _sha(self.raw[2])
            text = _b64(SLH_HEAD + self.raw[2])
            self.files['signing_key_slhdsa.pub.pem'] = '\n'.join(
                ['-----BEGIN PUBLIC KEY-----', text[:64], text[64:], '-----END PUBLIC KEY-----', '']).encode()

    @property
    def digest(self) -> str:
        names = ('key_id', 'pq_key_id', 'slh_key_id')
        return _sha(_canon({name: id for name, id in zip(names, self.ids, strict=True) if id}).encode())


# What an entry can hold, in its type as well: the API has refused some of it since 0.9.0, older records may have it.
TEXTS = ('evt', 'a|b', '\\', '\\c \\n %s \\0000', '\x00', 'x\x00\x00\\y\x00', '\x1b[2J\r\n\x7f', ' ', '\u202e\u200b\ufeff', '\ufffe\uffff',
         '\U0001f600\U0010ffff', '\'"$(id)`id`')


class Rules:
    """A verifier for which every signature that is there is good, and an OpenSSL that says so too."""

    def __init__(self, folder: Path):
        spec = importlib.util.spec_from_file_location('rf_verify_rules_only', ROOT / 'verifier' / 'rf_verify.py')
        self.verifier = v = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = v
        spec.loader.exec_module(v)

        class Good:
            def verify(self, signature: bytes, *_rest) -> None:
                if not signature:
                    raise InvalidSignature

        for name in ('_load_public_key', '_load_pq_public_key', '_load_slh_public_key'):
            setattr(v, name, lambda *args, load=getattr(v, name): (Good(), load(*args)[1]))
        parse = v._rotation
        v._rotation = lambda *args: {name: (Good(), value[1]) if isinstance(value, tuple) else value
                                     for name, value in parse(*args).items()}
        self.openssl = folder / 'openssl'
        self.openssl.write_text(f'#!/bin/sh\n[ "$1" = pkeyutl ] && exit 0\nexec {openssl()} "$@"\n')
        self.openssl.chmod(0o755)
        self.folder, self.numbers = folder, itertools.count()
        self.old, self.new = [Keys(5) for _ in range(4)], [Keys(6) for _ in range(4)]
        self.rows, self.heads = [], [ZERO]
        for n, text in enumerate(TEXTS, 1):
            row = {'id': n, 'ts': _t(n / 100), 'entry_type': text, 'payload': _canon({'n': n, text: text}), 'prev_hash': self.heads[-1]}
            self.heads.append(_sha('|'.join(str(row[name]) for name in ('id', 'prev_hash', 'ts', 'entry_type', 'payload')).encode()))
            self.rows.append({**row, 'entry_hash': self.heads[-1]})

    def covers(self, count: int) -> dict:
        return {'ledger_count': count, 'ledger_head': self.heads[count], 'merkle_root': rf_merkle.merkle_root(self.heads[1:count + 1])}

    def anchor(self, version: int, keys: Keys, count: int, at: str, commit: str | None = None, change: tuple | None = None,
               kit: tuple | None = None) -> dict:
        """One anchor; `change` = (the keys before, mode, the commitment in force), `kit` = (replaced_at, replaces, effective_at)."""
        fields = {'schema': f'rf.anchor.v{version}', 'created_at': at, **self.covers(count), 'key_id': keys.ids[0],
                  'pq_key_id': keys.ids[1], 'next_key_digest': commit, 'slh_key_id': keys.ids[2]}
        since = {'pq_key_id': 3, 'merkle_root': 4, 'next_key_digest': 5, 'slh_key_id': 6}
        fields = {name: value for name, value in fields.items() if since.get(name, 2) <= version}
        if kit:
            fields['kit_replacement'] = dict(zip(('replaced_at', 'replaces', 'effective_at'), kit, strict=True))
        if change:
            before, mode, declared = change
            fields['rotation'] = {
                'mode': mode, 'prev_next_key_digest': declared, 'public_key': _b64(keys.raw[0]), 'pq_public_key': _b64(keys.raw[1]),
                'prev_key_id': before.ids[0], 'prev_public_key': _b64(before.raw[0]),
                'prev_pq_key_id': before.ids[1], 'prev_pq_public_key': _b64(before.raw[1])}
            if version == 6:
                fields['rotation'] |= {'slh_public_key': _b64(keys.raw[2]), 'prev_slh_key_id': before.ids[2],
                                       'prev_slh_public_key': _b64(before.raw[2]) if before.raw[2] else None}
        return fields

    def chains(self) -> dict[str, tuple[list[dict], Keys]]:
        """Chains that keep every rule, and the keys in force at the end of each."""
        a, k, q = self.anchor, self.old, self.new
        return {
            'v2 to v5': ([
                a(2, k[0], 1, _t(0)), a(3, k[0], 2, _t(1)), a(4, k[0], 3, _t(2)), a(5, k[0], 4, _t(3), k[1].digest),
                a(5, k[1], 5, _t(4), k[2].digest, (k[0], 'planned', k[1].digest)), a(5, k[1], 6, _t(5), k[2].digest),
                a(5, k[2], 7, _t(6), k[3].digest, (k[1], 'recovery', k[2].digest)), a(5, k[2], 7, _t(7), k[3].digest)], k[2]),
            'v4 to v6': ([
                a(4, k[0], 1, _t(0)), a(6, q[0], 2, _t(1), q[1].digest, (k[0], 'planned', None)), a(6, q[0], 3, _t(2), q[1].digest),
                a(6, q[1], 4, _t(3), q[2].digest, (q[0], 'planned', q[1].digest)), a(6, q[1], 9, _t(4), q[2].digest)], q[1]),
            'v2 to v6': ([a(2, q[0], 1, _t(0)), a(6, q[0], 2, _t(1)), a(6, q[0], 5, _t(2), q[1].digest)], q[0]),
            'v6': ([
                a(6, q[0], 1, _t(0)), a(6, q[0], 2, _t(1)), a(6, q[0], 3, _t(2), q[1].digest), a(6, q[0], 3, _t(3), q[1].digest),
                a(6, q[1], 4, _t(4), q[2].digest, (q[0], 'recovery', q[1].digest))], q[1]),
            'a lost kit': ([
                a(5, k[0], 1, _t(0), k[1].digest), a(5, k[0], 2, _t(1), k[2].digest, kit=(2, k[1].digest, _t(15))),
                a(5, k[0], 3, _t(8), k[2].digest, kit=(2, k[1].digest, _t(15))), a(5, k[0], 4, _t(15), k[2].digest),
                a(5, k[2], 5, _t(16), k[3].digest, (k[0], 'planned', k[2].digest))], k[2]),
            'a kit found again': ([
                a(6, q[0], 1, _t(0), q[1].digest), a(6, q[0], 2, _t(1), q[2].digest, kit=(2, q[1].digest, _t(15))),
                a(6, q[0], 3, _t(8), q[2].digest, kit=(2, q[1].digest, _t(15))),
                a(6, q[1], 5, _t(9), q[3].digest, (q[0], 'planned', q[1].digest))], q[1]),
        }

    def judge(self, anchors: list[dict], keys: Keys, given: set | None = None) -> tuple[str | None, subprocess.CompletedProcess]:
        """The verdict of both on this chain: number, chain, hash and "sign" the anchors, except in the
        fields `given` as (index, name), and put them into a bundle."""
        given, before = given or set(), ZERO
        for n, anchor in enumerate(anchors):
            def fill(name: str, value: object, n: int = n, anchor: dict = anchor) -> None:
                if (n, name) not in given:
                    anchor[name] = value
            fill('seq', n + 1)
            fill('prev_anchor_hash', before)
            before = _sha(_canon({k: v for k, v in anchor.items() if k != 'anchor_hash' and not k.endswith('signature')}).encode())
            fill('anchor_hash', before)
            before = str(anchor.get('anchor_hash', before))
            change = anchor.get('rotation') if isinstance(anchor.get('rotation'), dict) else {}
            fill('signature', _b64(b'good'))
            for name, wanted in (('pq_signature', 'pq_key_id' in anchor), ('slh_signature', 'slh_key_id' in anchor),
                                 ('rotation_signature', change.get('mode') == 'planned'),
                                 ('rotation_pq_signature', change.get('mode') == 'planned'),
                                 ('rotation_slh_signature', change.get('mode') == 'planned' and change.get('prev_slh_key_id'))):
                if wanted:
                    fill(name, _b64(b'good'))
        files = {'ledger.jsonl': b''.join(_canon(row).encode() + b'\n' for row in self.rows),
                 'anchors.jsonl': b''.join(_canon(anchor).encode() + b'\n' for anchor in anchors), **keys.files}
        manifest = {'schema': {5: 'rf.evidence.v2', 6: 'rf.evidence.v4'}[keys.suite], 'created_at': _t(50),
                    'files': {name: {'sha256': _sha(data), 'bytes': len(data)} for name, data in files.items()},
                    'ledger_count': len(self.rows), 'ledger_head': self.heads[-1], 'anchor_count': len(anchors)}
        manifest |= {name: id for name, id in zip(('key_id', 'pq_key_id', 'slh_key_id'), keys.ids, strict=True) if id}
        path = self.folder / f'{next(self.numbers)}.zip'
        with zipfile.ZipFile(path, 'w') as archive:
            for name, data in {'manifest.json': _canon(manifest).encode(), **files}.items():
                archive.writestr(name, data)
        error, pin = None, by_hand.newest(path) or f'{len(anchors)}:{ZERO}'
        try:
            self.verifier.verify_bundle(str(path))
        except self.verifier.VerificationError as exc:
            error = str(exc)
        done = subprocess.run(['bash', str(by_hand.SCRIPT), str(path), pin], capture_output=True, text=True, timeout=60,
                              check=False, env={**os.environ, 'OPENSSL': str(self.openssl)})
        path.unlink()
        return error, done


@pytest.fixture(scope='module')
def rules(tmp_path_factory):
    return Rules(tmp_path_factory.mktemp('rules'))


def test_chains_that_keep_the_rules(rules):
    for name, (anchors, keys) in rules.chains().items():
        error, done = rules.judge(anchors, keys)
        assert error is None and done.stdout.endswith(PASSED), (name, error, done.stderr)


def _set(**fields):
    """A change of one anchor: fields to set, those of the change of keys as rotation__name; ... takes a field out."""
    def change(anchor: dict) -> set:
        for name, value in fields.items():
            place = anchor
            while '__' in name:
                outer, name = name.split('__', 1)
                place = place[outer]
            if value is ...:
                place.pop(name, None)
            else:
                place[name] = value
        return set(fields)
    return change


# What to do to which anchor (counted from 0) of which chain, and what the script says to it.
BREAKS = [
    ('v2 to v5', 1, lambda r: _set(seq=3), 'anchor 2 has this number'),
    ('v2 to v5', 2, lambda r: _set(**r.covers(1)), 'anchor 3 covers no less than the one before it'),
    ('v2 to v5', 2, lambda r: _set(ledger_head=r.heads[5]), 'anchor 3 names the hash of entry 3'),
    ('v2 to v5', 7, lambda r: _set(**{**r.covers(12), 'ledger_count': 13}), 'anchor 8 names the hash of entry 13'),
    ('v2 to v5', 2, lambda r: _set(created_at=_t(0.5)), 'anchor 3 is no older than the one before it'),
    ('v2 to v5', 2, lambda r: _set(created_at='2026-11-03'), 'anchor 3 is no older than the one before it'),
    ('v2 to v5', 2, lambda r: _set(schema='rf.anchor.v7'), 'anchor 3 has a format this script knows'),
    ('v2 to v5', 2, lambda r: _set(schema=['rf.anchor.v4']), 'anchor 3 names its format'),
    ('v2 to v5', 2, lambda r: _set(note='x'), 'anchor 3 has exactly the fields of its format'),
    ('v2 to v5', 2, lambda r: _set(merkle_root='x'), 'anchor 3 names a Merkle root'),
    ('v2 to v5', 2, lambda r: _set(schema='rf.anchor.v3', merkle_root=...), None),  # still v2, v3, v3, v5: allowed
    ('v2 to v5', 3, lambda r: _set(schema='rf.anchor.v4', next_key_digest=...), 'anchor 5 says which next keys were committed to'),
    ('v2 to v5', 7, lambda r: _set(schema='rf.anchor.v4', next_key_digest=...), 'anchor 8 has no older format than the one before it'),
    ('v2 to v5', 3, lambda r: _set(next_key_digest=None), 'anchor 4 commits to other keys than its own'),
    ('v2 to v5', 3, lambda r: _set(next_key_digest=r.old[0].digest), 'anchor 4 commits to other keys than its own'),
    ('v2 to v5', 5, lambda r: _set(next_key_digest=r.old[3].digest), 'anchor 6 commits to the same next keys as before'),
    ('v2 to v5', 5, lambda r: _set(key_id=r.old[0].ids[0], pq_key_id=r.old[0].ids[1]), 'anchor 6 is signed by the keys in force'),
    ('v2 to v5', 4, lambda r: _set(rotation__note='x'), 'anchor 5 has exactly the fields of a change of keys'),
    ('v2 to v5', 4, lambda r: _set(rotation__prev_public_key='?'), 'anchor 5 has public keys in base64'),
    ('v2 to v5', 4, lambda r: _set(rotation__public_key=_b64(r.old[3].raw[0])), 'every public key has the SHA-256 that its id names'),
    ('v2 to v5', 4, lambda r: _set(rotation__prev_key_id=r.old[3].ids[0]), 'anchor 5 changes the keys in force'),
    ('v2 to v5', 4, lambda r: _set(rotation__prev_next_key_digest=None), 'anchor 5 says which next keys were committed to'),
    ('v2 to v5', 4, lambda r: _set(rotation__mode='forced'), 'anchor 5 is signed by the keys before it, or changes to keys that were'),
    ('v2 to v5', 0, lambda r: _set(signature=['x']), 'anchor 1 has signatures in base64'),
    ('v2 to v5', 0, lambda r: _set(signature='x y z'), 'anchor 1 has signatures in base64'),
    ('v2 to v5', 0, lambda r: _set(signature=_b64(b'good')[:-3] + 'x=='), 'the signature of ed25519'),
    ('v2 to v5', 1, lambda r: _set(signature=...), 'anchor 2 has exactly the fields of its format'),
    ('v2 to v5', 1, lambda r: _set(anchor_hash='f' * 64), 'the hash of every anchor is that of its content'),
    ('v2 to v5', 1, lambda r: _set(prev_anchor_hash='f' * 64), 'every anchor names the hash of the one before it'),
    ('v4 to v6', 1, lambda r: _set(rotation__mode='recovery'), 'anchor 2 is signed by the keys before it, or changes to keys that were'),
    ('v4 to v6', 1, lambda r: _set(next_key_digest=None), 'anchor 2 commits to the keys after its own'),
    ('v4 to v6', 3, lambda r: _set(rotation__prev_slh_key_id=None, rotation__prev_slh_public_key=None), 'anchor 4 changes the keys in force'),
    ('v4 to v6', 3, lambda r: _set(rotation__prev_slh_key_id=None), 'anchor 4 has a public key for each id'),
    ('v4 to v6', 3, lambda r: _set(rotation_slh_signature=...), 'anchor 4 has exactly the fields of its format'),
    ('v4 to v6', 4, lambda r: _set(next_key_digest=None), 'anchor 5 commits to the same next keys as before'),
    ('v2 to v6', 1, lambda r: _set(pq_key_id=r.old[0].ids[1]), 'anchor 2 names keys of the kinds its format has'),
    ('v2 to v6', 1, lambda r: _set(slh_key_id=r.new[1].ids[2]), 'anchor 3 is signed by the keys in force'),
    ('v6', 4, lambda r: _set(rotation=...), 'anchor 5 is signed by the keys in force'),
    ('v6', 4, lambda r: _set(next_key_digest=r.new[1].digest), 'anchor 5 commits to other keys than its own'),
    ('a lost kit', 1, lambda r: _set(kit_replacement__effective_at=_t(14.9)), 'anchor 2 replaces them after 14 to 366 days'),
    ('a lost kit', 1, lambda r: _set(kit_replacement__effective_at='2026-11-31T00:00:00.000000Z'), 'anchor 2 replaces them after 14 to 366 days'),
    ('a lost kit', 1, lambda r: _set(kit_replacement__replaces=r.old[3].digest), 'anchor 2 replaces the next keys that were committed to'),
    ('a lost kit', 1, lambda r: _set(next_key_digest=r.old[1].digest), 'anchor 2 replaces them by others'),
    ('a lost kit', 1, lambda r: _set(kit_replacement__note='x'), 'anchor 2 has exactly the fields of a replacement'),
    ('a lost kit', 1, lambda r: _set(kit_replacement=...), 'anchor 2 commits to the same next keys as before'),
    ('a lost kit', 2, lambda r: _set(kit_replacement=...), 'anchor 3 repeats the replacement of the next keys that is waiting'),
    ('a lost kit', 2, lambda r: _set(kit_replacement=..., next_key_digest=r.old[1].digest), 'anchor 3 repeats the replacement of the next keys that is waiting'),
    ('a lost kit', 2, lambda r: _set(kit_replacement__effective_at=_t(16)), 'anchor 3 repeats the replacement of the next keys that is waiting'),
    ('a lost kit', 2, lambda r: _set(next_key_digest=r.old[3].digest), 'anchor 3 repeats the replacement of the next keys that is waiting'),
    ('a lost kit', 3, lambda r: _set(created_at=_t(14.99)), 'anchor 4 repeats the replacement of the next keys that is waiting'),
    ('a lost kit', 4, lambda r: _set(rotation__prev_next_key_digest=r.old[1].digest), 'anchor 5 says which next keys were committed to'),
    ('a kit found again', 3, lambda r: _set(rotation__prev_next_key_digest=r.new[2].digest), 'anchor 4 says which next keys were committed to'),
]


@pytest.mark.parametrize('chain, index, change, words', BREAKS, ids=[f'{chain}, anchor {n + 1}: {words}' for chain, n, _, words in BREAKS])
def test_a_broken_rule_is_found_by_both(rules, chain, index, change, words):
    anchors, keys = rules.chains()[chain]
    given = {(index, name) for name in change(rules)(anchors[index])}
    error, done = rules.judge(anchors, keys, given)
    if words is None:
        assert error is None and done.stdout.endswith(PASSED), (error, done.stderr)
        return
    assert error is not None and done.returncode == 1 and PASSED not in done.stdout, (error, done.stdout)
    assert words in done.stderr


def test_rules_that_need_more_than_one_change(rules):
    a, k, q, now = rules.anchor, rules.old, rules.new, dt.datetime.now(dt.timezone.utc)
    start = [a(5, k[0], 1, _t(0), k[1].digest)]
    changed = [*start, a(5, k[1], 2, _t(1), k[2].digest, (k[0], 'planned', k[1].digest))]
    soon = _t(14, now)
    cases = {
        'changes to the keys that were committed to':
            ([*start, a(5, k[3], 2, _t(1), k[2].digest, (k[0], 'planned', k[1].digest))], k[3]),
        'anchor 3 is signed by the keys in force':
            ([*changed, a(5, k[0], 3, _t(2), k[2].digest), a(5, k[1], 4, _t(3), k[2].digest)], k[1]),
        'anchor 3 changes to keys never used before':
            ([start[0], a(5, k[1], 2, _t(1), k[0].digest, (k[0], 'planned', k[1].digest)),
              a(5, k[0], 3, _t(2), k[2].digest, (k[1], 'planned', k[0].digest))], k[0]),
        'anchor 1 changes the keys in force': ([a(5, k[1], 1, _t(0), k[2].digest, (k[0], 'planned', None))], k[1]),
        'anchor 2 changes the keys in force':
            ([a(2, k[0], 1, _t(0)), a(5, k[1], 2, _t(1), k[2].digest, (k[0], 'planned', None))], k[1]),
        'anchor 2 is signed by the keys in force':
            ([a(5, k[0], 1, _t(0), q[0].digest), a(6, q[0], 2, _t(1), q[1].digest)], q[0]),
        'anchor 3 does not lie in the future':
            ([a(5, k[0], 1, _t(0, now), k[1].digest), a(5, k[0], 2, _t(0, now), k[2].digest, kit=(2, k[1].digest, soon)),
              a(5, k[0], 3, _t(15, now), k[2].digest)], k[0]),
        'anchor 3 replaces the next keys that were committed to':  # a second time, while the first one waits
            ([*start, a(5, k[0], 2, _t(1), k[2].digest, kit=(2, k[1].digest, _t(15))),
              a(5, k[0], 3, _t(2), k[3].digest, kit=(3, k[1].digest, _t(16)))], k[0]),
    }
    for words, (anchors, keys) in cases.items():
        error, done = rules.judge(anchors, keys)
        assert error is not None and done.returncode == 1 and words in done.stderr, (words, error, done.stdout, done.stderr)


def _break_at_random(rng: random.Random, anchors: list[dict], values: list) -> set:
    """Change, take out, repeat or swap anchors or fields of them; the fields that are not to be filled in again."""
    given = set()
    for _ in range(rng.choice((1, 1, 1, 2))):
        n, what = rng.randrange(len(anchors)), rng.random()
        if what < 0.07 and len(anchors) > 1:
            del anchors[n]
        elif what < 0.14:
            anchors.insert(rng.randrange(len(anchors) + 1), copy.deepcopy(anchors[n]))
        elif what < 0.2:
            other = rng.randrange(len(anchors))
            anchors[n], anchors[other] = anchors[other], anchors[n]
        else:
            outer = rng.choice([name for name in ('', 'rotation', 'kit_replacement') if not name or isinstance(anchors[n].get(name), dict)])
            place = anchors[n][outer] if outer else anchors[n]
            more = [] if outer else ['seq', 'prev_anchor_hash', 'anchor_hash', 'signature', 'pq_signature', 'slh_signature',
                                     'rotation_signature', 'rotation_slh_signature', 'kit_replacement', 'rotation', 'slh_key_id', 'pq_key_id']
            name, how = rng.choice([*sorted(place), *more, 'note']), rng.random()
            others = [a[outer] if outer else a for a in anchors if not outer or isinstance(a.get(outer), dict)]
            if how < 0.2:
                place.pop(name, None)
            elif how < 0.5 and any(name in other for other in others):
                place[name] = copy.deepcopy(rng.choice([other[name] for other in others if name in other]))
            else:
                place[name] = rng.choice(values)
            if not outer:
                given.add((n, name))
    return given


def test_rules_broken_at_random(rules):
    count = int(os.environ.get('RF_TEST_BY_HAND_CASES', '300'))
    every = [*rules.old, *rules.new]
    values = [None, True, 0, 1, 2, 3, -1, 1.5, '', 'x', 'x y', [], {}, ZERO, 'f' * 64, 'F' * 64, 'planned', 'recovery',
              *(f'rf.anchor.v{n}' for n in range(1, 8)), *(_t(day) for day in (-1, 0, 0.5, 2, 7, 15, 40, 400)), *rules.heads[:5],
              *(key.digest for key in every), *(id for key in every for id in key.ids if id),
              *(_b64(raw) for key in every[::4] for raw in key.raw if raw)]
    names = list(rules.chains())

    def one(number: int) -> tuple[str, str]:
        rng = random.Random(number)
        name = rng.choice(names)
        anchors, keys = copy.deepcopy(rules.chains()[name])
        error, done = rules.judge(anchors, keys, _break_at_random(rng, anchors, values))
        if error and 'merkle root mismatch' in error:  # what the script leaves to the verifier
            return 'left to the verifier', ''
        if (error is None) == (done.returncode == 0) == done.stdout.endswith(PASSED):
            return ('refused' if error else 'accepted'), ''
        return 'judged differently', f'case {number} ({name}): the verifier: {error}; by hand: {done.stdout}{done.stderr}'

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        said = list(pool.map(one, range(count)))
    total = Counter(verdict for verdict, _ in said)
    assert not total['judged differently'], '\n'.join(text for _, text in said if text)
    assert total['accepted'] >= count / 10 and total['refused'] >= count / 2, total


# --- the script itself ---

def test_what_the_script_needs(tmp_path, monkeypatch):
    bundle = tmp_path / 'bundle.zip'
    with zipfile.ZipFile(bundle, 'w') as archive:
        archive.writestr('ledger.jsonl', '')
    for args in ([], [bundle], [bundle, '1'], [bundle, '1:abc'], [bundle, f'0:{ZERO}'], [bundle, f'1:{ZERO}', 'x']):
        done = subprocess.run(['bash', str(by_hand.SCRIPT), *map(str, args)], capture_output=True, text=True, timeout=60, check=False)
        assert done.returncode == 2 and not done.stdout and done.stderr, args
    assert by_hand.check(tmp_path / 'none.zip', f'1:{ZERO}').returncode == 1
    done = by_hand.check(bundle, f'1:{ZERO}')
    assert done.returncode == 1 and 'CHECKED_BY_HAND=FAILED (unpacking the bundle)' in done.stderr
    monkeypatch.setenv('OPENSSL', '/nowhere/openssl')
    done = by_hand.check(bundle, f'1:{ZERO}')
    assert done.returncode == 2 and '/nowhere/openssl is not installed' in done.stderr


def test_a_field_named_twice_is_refused(rules, tmp_path):
    """jq, and most programs, would silently take the last one."""
    anchors, keys = rules.chains()['v2 to v5']
    kept = []
    monkey = rules.verifier.verify_bundle
    try:
        rules.verifier.verify_bundle = lambda path: kept.append(Path(path).read_bytes())
        rules.judge(anchors, keys)
    finally:
        rules.verifier.verify_bundle = monkey
    honest = tmp_path / 'honest.zip'
    honest.write_bytes(kept[0])
    with zipfile.ZipFile(honest) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    for name, old, new in (('ledger.jsonl', b'"id":3,', b'"id":2,"id":3,'), ('anchors.jsonl', b'"mode":"planned"', b'"mode":"recovery","mode":"planned"'),
                           ('anchors.jsonl', b'"rotation":{', b'"rotation":{},"rotation":{'), ('ledger.jsonl', b'"id":3,', b'"id":3, ')):
        assert old in members[name]
        path = tmp_path / 'twice.zip'
        with zipfile.ZipFile(path, 'w') as archive:
            for member, data in members.items():
                archive.writestr(member, data.replace(old, new, 1) if member == name else data)
        done = subprocess.run(['bash', str(by_hand.SCRIPT), str(path), by_hand.newest(honest)], capture_output=True, text=True,
                              timeout=60, check=False, env={**os.environ, 'OPENSSL': str(rules.openssl)})
        if new.endswith(b', '):
            assert done.stdout.endswith(PASSED), 'a space more changes nothing that was hashed'
        else:
            assert done.returncode == 1 and 'names no field twice' in done.stderr, (new, done.stdout)


# --- the published record, with git alone ---

def _documented_commands() -> list[str]:
    """The commands of docs/EXTERNAL-VERIFICATION.md that check the published record with git."""
    text = (ROOT / 'docs' / 'EXTERNAL-VERIFICATION.md').read_text(encoding='utf-8')
    [block] = re.findall(r'```bash\n(git clone --single-branch --branch rf-node-pins .*?)```', text, re.S)
    return [line.split('   #')[0].strip() for line in block.splitlines()[2:] if line.strip()]


def test_the_published_record_with_git_alone(tmp_path):
    record = tmp_path / 'record'
    env = {**os.environ, 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_CONFIG_SYSTEM': os.devnull,
           **{f'GIT_{who}_{what}': 'x@example.com' for who in ('AUTHOR', 'COMMITTER') for what in ('NAME', 'EMAIL')}}

    def git(*args: str) -> None:
        subprocess.run(['git', '-C', str(record), *args], env=env, check=True, capture_output=True, timeout=60)

    def publish(name: str, text: str | None) -> None:
        path = record / name
        path.parent.mkdir(exist_ok=True)
        path.unlink(missing_ok=True) if text is None else path.write_text(text)
        git('add', '-A')
        git('commit', '-m', name)

    def shown() -> list[str]:
        commands = _documented_commands()
        assert len(commands) == 4
        return [subprocess.run(['bash', '-c', command], cwd=record, env=env, capture_output=True, text=True, timeout=60, check=False).stdout
                for command in commands]

    record.mkdir()
    git('init', '-q', '-b', 'rf-node-pins')
    pins = ''
    for seq in range(1, 5):
        pins += json.dumps({'seq': seq, 'anchor_hash': _sha(str(seq).encode())}) + '\n'
        publish('node-pins.jsonl', pins)
        publish('README.md', f'as of anchor {seq}')
        publish(f'proofs/{seq:08d}.json', str(seq))
    good = ''.join(f'{seq}:{_sha(str(seq).encode())}\n' for seq in range(1, 5))
    assert shown() == ['', '', '', good]
    git('branch', 'honest')

    for break_it, expected in (
            (lambda: publish('proofs/00000002.json', 'another'), 1),
            (lambda: publish('proofs/00000002.json', None), 1),
            (lambda: publish('node-pins.jsonl', pins.replace('"seq": 2', '"seq": 9')), 2),
            (lambda: publish('node-pins.jsonl', pins.splitlines(True)[0]), 2),
            (lambda: publish('node-pins.jsonl', ''.join([*pins.splitlines(True)[:3], '{"seq": 9}\n', pins.splitlines(True)[3]])), 2),
            (lambda: (git('checkout', '-q', '-b', 'side', 'honest~2'), publish('x', 'x'), git('checkout', '-q', 'work'),
                      git('merge', '-q', '--no-edit', 'side')), 0)):
        git('checkout', '-q', '-B', 'work', 'honest')
        break_it()
        said = shown()[:3]
        assert [bool(text) for text in said] == [n == expected for n in range(3)], (expected, said)
