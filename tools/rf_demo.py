#!/usr/bin/env python3
"""RightsFrames one-command evaluation demo.

Builds a fresh ledger in a temporary directory, exports a signed evidence
bundle, verifies it with the independent verifier (verifier/rf_verify.py, run
as a separate isolated process), then mounts tampering attacks in which the
attacker recomputes everything that does not need the operator's private key
(entry hashes, hash links, manifest digests and summaries). Every attack must
be rejected; an unpinned forgery must be reported as internal_only, never as
anchor_pinned.

When the installed cryptography supports ML-DSA, anchors carry post-quantum
signatures too. A new node signs with suite v6: Ed25519 + ML-DSA-87 +
SLH-DSA-SHA2-256s (rf.anchor.v6, RFC 9162 Merkle root); with
RF_SIGNATURE_SUITE=v5 it signs with suite v5: Ed25519 + ML-DSA-65 (rf.anchor.v4,
v5). Two post-quantum attacks are added: a "quantum forger" who holds the
operator's Ed25519 private key (as if recovered by a quantum computer) but not
the post-quantum keys, and a downgrade that strips the post-quantum signatures.
Both must be rejected without any anchor pin. Suite v6 adds two more: a forger
who holds the Ed25519 AND the ML-DSA-87 keys (curves and lattices both broken)
but not the SLH-DSA key, and a downgrade by that forger that strips the SLH-DSA
signatures. SLH-DSA rests on SHA-2 alone, and both must be rejected.

Hybrid ledgers also get three key-rotation checks (rf.anchor.v5, v6): a node that
committed to its next keys in advance rotates to them and verifies against a pin of
its first key; a thief holding the stolen pre-rotation keys who rotates the ledger to
keys of their own is rejected, whether the forged rotation is "planned" (co-signed with
the stolen keys) or a "recovery".

Hybrid ledgers also get four single-entry inclusion receipt checks
(rf.receipt.v1, selective disclosure of one entry): an honest pinned receipt
verifies; a receipt whose entry is edited and re-hashed, a receipt re-signed by
the quantum forger, and an attacker ledger's receipt checked against the
operator's pin are all rejected. Suite v6 adds a receipt re-signed by the
Ed25519 + ML-DSA-87 forger.

The demo's nodes keep their keys in plain files in the work directory, whatever
RF_KEY_PASSPHRASE or signer commands are set, because the attackers read them.
Suite v6 signing takes about a second per anchor (SLH-DSA in pure Python).

Usage:
    python tools/rf_demo.py [--entries N] [--keep DIR] [--json]

Exit status: 0 when every expectation holds, 1 otherwise.
Requires: Python 3.10+ and the `cryptography` package (core/requirements.txt).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / 'verifier' / 'rf_verify.py'
EXPORTER = ROOT / 'tools' / 'rf_export_evidence.py'
RECEIPT_EXPORTER = ROOT / 'tools' / 'rf_export_receipt.py'
ZERO_HASH = '0' * 64
ANCHOR_V2 = 'rf.anchor.v2'
ANCHOR_V3 = 'rf.anchor.v3'
ANCHOR_V4 = 'rf.anchor.v4'
ANCHOR_V5 = 'rf.anchor.v5'
ANCHOR_V6 = 'rf.anchor.v6'
HYBRID = (ANCHOR_V3, ANCHOR_V4, ANCHOR_V5, ANCHOR_V6)
MERKLE = (ANCHOR_V4, ANCHOR_V5, ANCHOR_V6)
ANCHOR_CORE_V2 = ('schema', 'seq', 'created_at', 'ledger_count', 'ledger_head',
                  'prev_anchor_hash', 'key_id')
ANCHOR_CORE_V3 = ANCHOR_CORE_V2 + ('pq_key_id',)
ANCHOR_CORE_V4 = ANCHOR_CORE_V3 + ('merkle_root',)
ANCHOR_CORE_V5 = ANCHOR_CORE_V4 + ('next_key_digest',)
ANCHOR_CORE_V6 = ANCHOR_CORE_V5 + ('slh_key_id',)
CORE_FIELDS = {ANCHOR_V2: ANCHOR_CORE_V2, ANCHOR_V3: ANCHOR_CORE_V3, ANCHOR_V4: ANCHOR_CORE_V4,
               ANCHOR_V5: ANCHOR_CORE_V5, ANCHOR_V6: ANCHOR_CORE_V6}
SLH_CONTEXT = b'rf.anchor.v6'
ROTATION_CONTEXT = b'rf.key-rotation.v1'
ROTATION_ED25519_PREFIX = b'rf.key-rotation.v1:'
# A demo node's keys stay in plain files: the attackers read them. So it gets no
# passphrase, no signer command, and no RF_REQUIRE_SEALED_KEYS, which would refuse
# plain keys (termux/rf.sh exports it as 1).
KEY_CUSTODY_PREFIXES = ('RF_KEY_PASSPHRASE',)
KEY_CUSTODY_SUFFIX = '_SIGNER_COMMAND'
KEY_CUSTODY_NAMES = frozenset({'RF_REQUIRE_SEALED_KEYS'})
POST_QUANTUM = {'v5': 'hybrid ML-DSA-65', 'v6': 'hybrid ML-DSA-87 + SLH-DSA-SHA2-256s'}

_LEDGER_SCRIPT = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
from core import rf_core
count = int(sys.argv[2])
tag = sys.argv[3]
for index in range(count):
    rf_core.append_entry('demo.event', {'actor': tag, 'n': index})
anchor = rf_core.create_anchor()
ok_chain, _ = rf_core.verify_chain()
ok_anchors, _ = rf_core.verify_anchors()
print(json.dumps({'anchor': anchor, 'chain_ok': ok_chain, 'anchors_ok': ok_anchors}))
'''


_ROTATION_SCRIPT = r'''
import json, shutil, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from core import rf_core
work = Path(sys.argv[2])
def grow(n):
    rf_core.append_entry('demo.event', {'actor': 'rotating', 'n': n})
    return rf_core.create_anchor()
for n in range(3):
    rf_core.append_entry('demo.event', {'actor': 'rotating', 'n': n})
rf_core.create_anchor()
first = rf_core.key_status()
rf_core.prepare_next_keys(work / 'kit-1')
grow(3)
# The thief copies the node's keys before the owner rotates.
(work / 'stolen').mkdir()
for role in rf_core.node_suite().roles:
    private = rf_core.role_key_paths(role)[0]
    shutil.copy2(private, work / 'stolen' / private.name)
rotated = rf_core.rotate_keys(work / 'kit-1', work / 'kit-2')
after = grow(4)
print(json.dumps({'first': first, 'rotated': rotated, 'after': after,
                  'chain_ok': rf_core.verify_chain()[0], 'anchors_ok': rf_core.verify_anchors()[0]}))
'''


class DemoError(RuntimeError):
    pass


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(entry_hashes: Sequence[str]) -> str:
    """RFC 9162 root over raw entry hashes: anything an attacker can recompute without a key."""
    def leaf(h: str) -> bytes:
        return hashlib.sha256(b'\x00' + bytes.fromhex(h)).digest()

    def tree(lo: int, hi: int) -> bytes:
        if hi - lo == 1:
            return leaf(entry_hashes[lo])
        split = lo + (1 << ((hi - lo - 1).bit_length() - 1))
        return hashlib.sha256(b'\x01' + tree(lo, split) + tree(split, hi)).digest()

    return tree(0, len(entry_hashes)).hex() if entry_hashes else hashlib.sha256(b'').hexdigest()


def node_env(data_dir: Path) -> dict[str, str]:
    """The environment of a demo node: its own data directory, its keys in plain files."""
    env = {name: value for name, value in os.environ.items()
           if not name.startswith(KEY_CUSTODY_PREFIXES) and not name.endswith(KEY_CUSTODY_SUFFIX)
           and name not in KEY_CUSTODY_NAMES}
    env['RF_DATA_DIR'] = str(data_dir)
    return env


def rf_keys() -> Any:
    """core/rf_keys.py: the attackers use the node's own primitives (it reads no data directory)."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from core import rf_keys as keys
    return keys


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def steal_keys(directory: Path, roles: Sequence[str]) -> dict[str, Any]:
    """The private keys of `roles` copied from a node: what a thief or a quantum computer holds."""
    keys = rf_keys()
    return {role: keys.load_private_pem((directory / keys.KEY_FILES[role][0]).read_bytes())
            for role in roles}


def anchor_core(anchor: dict[str, Any]) -> dict[str, Any]:
    fields = CORE_FIELDS[anchor['schema']] + (('rotation',) if 'rotation' in anchor else ())
    return {name: anchor[name] for name in fields}


def rehash_and_sign(anchor: dict[str, Any], stolen: dict[str, Any]) -> None:
    """Recompute the anchor hash and re-sign it with every stolen key.

    A signature by a key the forger does not hold is left as it was, so it no longer
    matches: that is the forger's problem the demo shows.
    """
    keys = rf_keys()
    anchor['anchor_hash'] = sha256_hex(canonical_json(anchor_core(anchor)).encode('utf-8'))
    message = anchor['anchor_hash'].encode('ascii')
    for role, private in stolen.items():
        alg = keys.ALGORITHMS[role]
        if alg is keys.ED25519:
            anchor['signature'] = b64(private.sign(message))
        elif alg is keys.SLHDSA:
            if 'slh_signature' in anchor:
                anchor['slh_signature'] = b64(private.sign(message, SLH_CONTEXT))
        elif 'pq_signature' in anchor:  # ML-DSA, under the context of the anchor's schema
            anchor['pq_signature'] = b64(private.sign(message, anchor['schema'].encode('ascii')))


def build_ledger(data_dir: Path, entries: int, tag: str) -> dict[str, Any]:
    """Create a ledger in its own process so RF_DATA_DIR is honoured at import."""
    data_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, '-c', _LEDGER_SCRIPT, str(ROOT), str(entries), tag],
        cwd=str(ROOT), env=node_env(data_dir), text=True, capture_output=True, timeout=600,
    )
    if proc.returncode != 0:
        raise DemoError(f'ledger build failed ({tag}): {proc.stderr.strip()[-800:]}')
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    if not (result['chain_ok'] and result['anchors_ok']):
        raise DemoError(f'freshly built ledger failed self-verification ({tag})')
    return result['anchor']


def export_bundle(data_dir: Path, out: Path) -> dict[str, Any]:
    spec = importlib.util.spec_from_file_location('rf_export_evidence_demo', EXPORTER)
    if spec is None or spec.loader is None:
        raise DemoError(f'cannot load exporter: {EXPORTER}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.export_bundle(data_dir, out)


def export_receipt(data_dir: Path, entry_id: int, out: Path) -> dict[str, Any]:
    spec = importlib.util.spec_from_file_location('rf_export_receipt_demo', RECEIPT_EXPORTER)
    if spec is None or spec.loader is None:
        raise DemoError(f'cannot load receipt exporter: {RECEIPT_EXPORTER}')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.export_receipt(data_dir, entry_id, out)


def verify(bundle: Path, pins: Sequence[str] = (), receipt: bool = False) -> tuple[int, dict[str, Any]]:
    cmd = [sys.executable, '-I', str(VERIFIER), str(bundle), '--json', *pins]
    if receipt:
        cmd.append('--receipt')
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
    lines = proc.stdout.strip().splitlines()
    if not lines:
        raise DemoError(f'verifier produced no output: {proc.stderr.strip()[-800:]}')
    return proc.returncode, json.loads(lines[-1])


def read_bundle(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def write_bundle(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, blob in members.items():
            archive.writestr(zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)), blob)


def split_jsonl(blob: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in blob.decode('utf-8').splitlines() if line.strip()]


def join_jsonl(rows: list[dict[str, Any]]) -> bytes:
    return b''.join((canonical_json(row) + '\n').encode('utf-8') for row in rows)


def rechain(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recompute every hash link exactly as an attacker without the key could."""
    previous = ZERO_HASH
    out = []
    for index, row in enumerate(rows, 1):
        row = dict(row, id=index, prev_hash=previous)
        material = f"{index}|{previous}|{row['ts']}|{row['entry_type']}|{row['payload']}"
        row['entry_hash'] = sha256_hex(material.encode('utf-8'))
        previous = row['entry_hash']
        out.append(row)
    return out


def reseal_manifest(members: dict[str, bytes]) -> dict[str, bytes]:
    """Make the unsigned manifest consistent with forged members."""
    manifest = json.loads(members['manifest.json'])
    ledger = split_jsonl(members['ledger.jsonl'])
    anchors = split_jsonl(members['anchors.jsonl'])
    for name in list(manifest['files']):
        manifest['files'][name] = {'sha256': sha256_hex(members[name]), 'bytes': len(members[name])}
    manifest['ledger_count'] = len(ledger)
    manifest['ledger_head'] = ledger[-1]['entry_hash'] if ledger else ZERO_HASH
    manifest['anchor_count'] = len(anchors)
    members = dict(members)
    members['manifest.json'] = canonical_json(manifest).encode('utf-8')
    return members


def attack_edit_keep_hashes(members: dict[str, bytes]) -> dict[str, bytes]:
    """Content edit with every stored hash and link left intact (pointer-only checks miss this)."""
    rows = split_jsonl(members['ledger.jsonl'])
    payload = json.loads(rows[1]['payload'])
    payload['n'] = 999_999
    rows[1]['payload'] = canonical_json(payload)
    members = dict(members, **{'ledger.jsonl': join_jsonl(rows)})
    return reseal_manifest(members)


def attack_edit_and_rechain(members: dict[str, bytes]) -> dict[str, bytes]:
    rows = split_jsonl(members['ledger.jsonl'])
    target = rows[1]
    payload = json.loads(target['payload'])
    payload['n'] = 999_999
    target['payload'] = canonical_json(payload)
    members = dict(members, **{'ledger.jsonl': join_jsonl(rechain(rows))})
    return reseal_manifest(members)


def attack_truncate(members: dict[str, bytes]) -> dict[str, bytes]:
    rows = split_jsonl(members['ledger.jsonl'])[:-1]
    members = dict(members, **{'ledger.jsonl': join_jsonl(rows)})
    return reseal_manifest(members)


def attack_strip_anchors(members: dict[str, bytes]) -> dict[str, bytes]:
    members = dict(members, **{'anchors.jsonl': b''})
    return reseal_manifest(members)


def forge_history(members: dict[str, bytes], stolen: dict[str, Any],
                  downgrade: str | None = None) -> dict[str, bytes]:
    """Rewrite entry 2, re-chain, and re-sign every anchor with the stolen keys.

    The keys missing from `stolen` are NOT available to this attacker: either their
    signatures are kept (they no longer match), or, with `downgrade`, every hybrid
    anchor is relabelled to that older schema and stripped of the fields and
    signatures it lacks (rf.anchor.v2: every post-quantum signature; rf.anchor.v4:
    the SLH-DSA signature).
    """
    rows = split_jsonl(members['ledger.jsonl'])
    payload = json.loads(rows[1]['payload'])
    payload['n'] = 999_999
    rows[1]['payload'] = canonical_json(payload)
    rows = rechain(rows)
    heads = [ZERO_HASH] + [row['entry_hash'] for row in rows]
    previous = ZERO_HASH
    anchors = []
    for anchor in split_jsonl(members['anchors.jsonl']):
        anchor = dict(anchor, ledger_head=heads[anchor['ledger_count']], prev_anchor_hash=previous)
        if downgrade and anchor.get('schema') in HYBRID:
            kept = set(CORE_FIELDS[downgrade]) | {'signature'} | \
                ({'pq_signature'} if downgrade in HYBRID else set())
            anchor = {name: value for name, value in anchor.items() if name in kept}
            anchor['schema'] = downgrade
        if anchor.get('schema') in MERKLE:
            anchor['merkle_root'] = merkle_root(heads[1:anchor['ledger_count'] + 1])
        rehash_and_sign(anchor, stolen)
        previous = anchor['anchor_hash']
        anchors.append(anchor)
    members = dict(members, **{'ledger.jsonl': join_jsonl(rows), 'anchors.jsonl': join_jsonl(anchors)})
    return reseal_manifest(members)


def build_rotated_ledger(workdir: Path) -> dict[str, Any]:
    """A node that commits to its next keys, then rotates to them (planned)."""
    data_dir = workdir / 'rotating'
    data_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([sys.executable, '-c', _ROTATION_SCRIPT, str(ROOT), str(workdir)],
                          cwd=str(ROOT), env=node_env(data_dir), text=True, capture_output=True,
                          timeout=600)
    if proc.returncode != 0:
        raise DemoError(f'rotating ledger build failed: {proc.stderr.strip()[-800:]}')
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    if not (result['chain_ok'] and result['anchors_ok']):
        raise DemoError('freshly rotated ledger failed self-verification')
    return result


def rotation_theft(members: dict[str, bytes], stolen: Path, mode: str) -> dict[str, bytes]:
    """Fork after the commitment anchor: rotate to the thief's own keys, signed by stolen keys.

    The thief holds every key the node had before the rotation (suite v5: Ed25519 and
    ML-DSA-65; suite v6: Ed25519, ML-DSA-87 and SLH-DSA), not the committed kit.
    """
    keys = rf_keys()
    anchors = split_jsonl(members['anchors.jsonl'])
    rotation_at = next(i for i, a in enumerate(anchors) if 'rotation' in a)
    suite = keys.SUITE_V6 if anchors[rotation_at]['schema'] == ANCHOR_V6 else keys.SUITE_V5
    old = steal_keys(stolen, suite.roles)  # the demo rotates within one suite
    new = {role: keys.generate(keys.ALGORITHMS[role]) for role in suite.roles}

    def raw(private: Any) -> bytes:
        return keys.raw_public(private.public_key())

    def ids(private_keys: dict[str, Any]) -> list[str]:
        return [keys.key_id(keys.ALGORITHMS[role], raw(private_keys[role])) for role in suite.roles]

    old_ids, new_ids = ids(old), ids(new)
    ed, pq = suite.roles[:2]
    forged = anchors[:rotation_at]
    commitment = forged[-1]['next_key_digest']
    following = sha256_hex(b'the thief commits to more keys of their own')
    for index, honest in enumerate(anchors[rotation_at:]):
        anchor = {name: honest[name] for name in CORE_FIELDS[suite.schema]}
        anchor.update(prev_anchor_hash=forged[-1]['anchor_hash'], key_id=new_ids[0],
                      pq_key_id=new_ids[1], next_key_digest=following,
                      signature='', pq_signature='')
        if suite.slh is not None:
            anchor.update(slh_key_id=new_ids[2], slh_signature='')
        if index == 0:
            anchor['rotation'] = {
                'mode': mode, 'prev_key_id': old_ids[0], 'prev_pq_key_id': old_ids[1],
                'prev_public_key': b64(raw(old[ed])), 'prev_pq_public_key': b64(raw(old[pq])),
                'prev_next_key_digest': commitment if mode == 'planned' else None,
                'public_key': b64(raw(new[ed])), 'pq_public_key': b64(raw(new[pq]))}
            if suite.slh is not None:
                slh = suite.slh.role
                anchor['rotation'].update(prev_slh_key_id=old_ids[2], prev_slh_public_key=b64(raw(old[slh])),
                                          slh_public_key=b64(raw(new[slh])))
        rehash_and_sign(anchor, new)
        if index == 0 and mode == 'planned':
            digest = anchor['anchor_hash'].encode('ascii')
            anchor['rotation_signature'] = b64(old[ed].sign(ROTATION_ED25519_PREFIX + digest))
            anchor['rotation_pq_signature'] = b64(old[pq].sign(digest, ROTATION_CONTEXT))
            if suite.slh is not None:
                anchor['rotation_slh_signature'] = b64(old[suite.slh.role].sign(digest, ROTATION_CONTEXT))
        forged.append(anchor)
    manifest = json.loads(members['manifest.json'])
    manifest.update(key_id=new_ids[0], pq_key_id=new_ids[1])
    replaced = {'anchors.jsonl': join_jsonl(forged)}
    for role in suite.roles:
        replaced[keys.KEY_FILES[role][1]] = keys.public_pem(new[role].public_key())
    if suite.slh is not None:
        manifest['slh_key_id'] = new_ids[2]
    replaced['manifest.json'] = canonical_json(manifest).encode('utf-8')
    return reseal_manifest(dict(members, **replaced))


def _write_json(path: Path, value: dict[str, Any]) -> Path:
    path.write_text(canonical_json(value) + '\n', encoding='utf-8')
    return path


def receipt_edit_entry(receipt: dict[str, Any]) -> dict[str, Any]:
    """Edit the disclosed entry and recompute its hash; the signed Merkle root is untouched."""
    forged = json.loads(json.dumps(receipt))
    entry = forged['entry']
    payload = json.loads(entry['payload'])
    payload['n'] = 999_999
    entry['payload'] = canonical_json(payload)
    material = f"{entry['id']}|{entry['prev_hash']}|{entry['ts']}|{entry['entry_type']}|{entry['payload']}"
    entry['entry_hash'] = sha256_hex(material.encode('utf-8'))
    return forged


def receipt_quantum_forger(receipt: dict[str, Any], stolen: dict[str, Any]) -> dict[str, Any]:
    """Edit the entry, re-root the tree from the proof, re-sign the anchor with the stolen keys."""
    forged = receipt_edit_entry(receipt)
    index, size = forged['leaf_index'], forged['tree_size']
    digest = hashlib.sha256(b'\x00' + bytes.fromhex(forged['entry']['entry_hash'])).digest()
    fn, sn = index, size - 1
    for item in forged['inclusion_path']:
        sibling = bytes.fromhex(item)
        if fn & 1 or fn == sn:
            digest = hashlib.sha256(b'\x01' + sibling + digest).digest()
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            digest = hashlib.sha256(b'\x01' + digest + sibling).digest()
        fn >>= 1
        sn >>= 1
    anchor = forged['anchor']
    anchor['merkle_root'] = digest.hex()
    if forged['entry']['id'] == size:
        anchor['ledger_head'] = forged['entry']['entry_hash']
    rehash_and_sign(anchor, stolen)
    return forged


def run_demo(workdir: Path, entries: int) -> dict[str, Any]:
    if entries < 3:
        raise DemoError('--entries must be at least 3')
    operator_anchor = build_ledger(workdir / 'operator', entries, 'operator')
    bundle = workdir / 'evidence.zip'
    manifest = export_bundle(workdir / 'operator', bundle)

    key_id = manifest['key_id']
    pq_key_id = manifest.get('pq_key_id')
    slh_key_id = manifest.get('slh_key_id')  # suite v6 only
    key_pins = ['--pin-key-id', key_id]
    if pq_key_id:
        key_pins += ['--pin-pq-key-id', pq_key_id, '--require-pq']
    slh_pins = ['--pin-slh-key-id', slh_key_id, '--require-slh-dsa'] if slh_key_id else []
    key_pins += slh_pins
    pin_args = key_pins + ['--pin-anchor',
                           f"{operator_anchor['seq']}:{operator_anchor['anchor_hash']}"]
    original = read_bundle(bundle)
    results: list[dict[str, Any]] = []

    def check(name: str, path: Path, pins: Sequence[str], expect_code: int,
              expect_trust: str | None = None, receipt: bool = False) -> None:
        code, report = verify(path, pins, receipt)
        held = code == expect_code and (expect_trust is None or report.get('trust_level') == expect_trust)
        outcome = (f"VERIFIED ({report.get('trust_level')})" if report.get('status') == 'VERIFIED'
                   else f"REJECTED: {report.get('error')}")
        results.append({'check': name, 'expected_exit': expect_code, 'exit': code,
                        'outcome': outcome, 'held': held})

    check('honest bundle, operator pins held externally', bundle, pin_args, 0, 'anchor_pinned')
    check('honest bundle, no pins (self-consistency only)', bundle, [], 10, 'internal_only')

    attacks: list[tuple[str, Callable[[dict[str, bytes]], dict[str, bytes]]]] = [
        ('edit past entry, keep stored hashes + reseal manifest', attack_edit_keep_hashes),
        ('edit past entry + recompute every hash + reseal manifest', attack_edit_and_rechain),
        ('delete an anchored entry + reseal manifest', attack_truncate),
        ('strip all signed anchors + reseal manifest', attack_strip_anchors),
    ]
    for index, (name, mutate) in enumerate(attacks, 1):
        forged = workdir / f'attack-{index}.zip'
        write_bundle(forged, mutate(original))
        check(name, forged, pin_args, 1)

    forged_dir = workdir / 'attacker'
    build_ledger(forged_dir, entries, 'attacker')
    forged_bundle = workdir / 'attack-forged-history.zip'
    export_bundle(forged_dir, forged_bundle)
    check('rewrite entire history with attacker key, no pins', forged_bundle, [], 10, 'internal_only')
    check('rewrite entire history with attacker key, operator pins', forged_bundle, pin_args, 1)

    if pq_key_id:
        operator = workdir / 'operator'
        roles = ('ed25519', pq_key_id.split(':', 1)[0]) + (('slhdsa',) if slh_key_id else ())
        curve_only = steal_keys(operator, roles[:1])  # Ed25519, as if a quantum computer found it
        quantum = workdir / 'attack-quantum-forger.zip'
        write_bundle(quantum, forge_history(original, curve_only))
        check('quantum forger: stolen Ed25519 key, re-sign anchors, key pins only',
              quantum, key_pins, 1)
        stripped = workdir / 'attack-pq-downgrade.zip'
        write_bundle(stripped, forge_history(original, curve_only, downgrade=ANCHOR_V2))
        check(f"downgrade: strip {'ML-DSA-87 + SLH-DSA' if slh_key_id else 'ML-DSA-65'} signatures, "
              're-sign Ed25519, key pins only', stripped, key_pins, 1)
        lattice: dict[str, Any] = {}
        if slh_key_id:
            # Curves AND lattices broken: only the hash-based SLH-DSA signature still stands.
            lattice = steal_keys(operator, roles[:2])
            backstop = workdir / 'attack-hash-backstop.zip'
            write_bundle(backstop, forge_history(original, lattice))
            check('SLH-DSA backstop: stolen Ed25519 + ML-DSA-87 keys, re-sign anchors, key pins only',
                  backstop, key_pins, 1)
            no_slh = workdir / 'attack-slh-downgrade.zip'
            write_bundle(no_slh, forge_history(original, lattice, downgrade=ANCHOR_V4))
            check('downgrade: strip SLH-DSA signatures, re-sign Ed25519 + ML-DSA-87, key pins only',
                  no_slh, key_pins, 1)

        honest_receipt = workdir / 'receipt-entry-2.json'
        receipt = export_receipt(operator, 2, honest_receipt)
        receipt_key_pins = ['--pin-key-id', key_id, '--pin-pq-key-id', pq_key_id] + slh_pins
        receipt_pins = receipt_key_pins + [
            '--pin-anchor', f"{receipt['anchor']['seq']}:{receipt['anchor']['anchor_hash']}"]
        check('receipt: disclose one entry only, operator pin held externally',
              honest_receipt, receipt_pins, 0, 'anchor_pinned', receipt=True)
        check('receipt: edit disclosed entry + recompute its hash',
              _write_json(workdir / 'attack-receipt-edit.json', receipt_edit_entry(receipt)),
              receipt_pins, 1, receipt=True)
        check('receipt: quantum forger re-roots Merkle tree, re-signs Ed25519, key pins only',
              _write_json(workdir / 'attack-receipt-quantum.json',
                          receipt_quantum_forger(receipt, curve_only)),
              receipt_key_pins, 1, receipt=True)
        if lattice:
            check('receipt: Ed25519 + ML-DSA-87 forger re-roots Merkle tree, re-signs both, key pins only',
                  _write_json(workdir / 'attack-receipt-backstop.json',
                              receipt_quantum_forger(receipt, lattice)),
                  receipt_key_pins, 1, receipt=True)
        attacker_receipt = workdir / 'attack-receipt-attacker-ledger.json'
        export_receipt(forged_dir, 2, attacker_receipt)
        check('receipt: attacker ledger receipt, operator pins', attacker_receipt,
              receipt_pins, 1, receipt=True)

        rotation = build_rotated_ledger(workdir)
        rotated_bundle = workdir / 'rotated.zip'
        export_bundle(workdir / 'rotating', rotated_bundle)
        first = rotation['first']
        first_pins = ['--pin-key-id', first['key_id'], '--pin-pq-key-id', first['pq_key_id']]
        if first.get('slh_key_id'):
            first_pins += ['--pin-slh-key-id', first['slh_key_id']]
        after = rotation['after']
        check('key rotation: committed next keys, first key + post-rotation anchor pinned',
              rotated_bundle, first_pins + ['--pin-anchor', f"{after['seq']}:{after['anchor_hash']}"],
              0, 'anchor_pinned')
        rotated_members = read_bundle(rotated_bundle)
        for mode in ('planned', 'recovery'):
            theft = workdir / f'attack-rotation-theft-{mode}.zip'
            write_bundle(theft, rotation_theft(rotated_members, workdir / 'stolen', mode))
            check(f'key rotation: thief with stolen keys rotates to own keys ({mode}), key pins only',
                  theft, first_pins, 1)
    suite = ('v6' if slh_key_id else 'v5') if pq_key_id else None
    return {'results': results, 'signature_suite': suite, 'pq_key_id': pq_key_id,
            'post_quantum': POST_QUANTUM.get(suite, 'unavailable')}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='RightsFrames tamper-evidence demo.')
    parser.add_argument('--entries', type=int, default=5)
    parser.add_argument('--keep', metavar='DIR', help='keep bundles in DIR (must not exist)')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)

    try:
        if args.keep:
            workdir = Path(args.keep)
            workdir.mkdir(parents=True, exist_ok=False)
            outcome = run_demo(workdir, args.entries)
        else:
            with tempfile.TemporaryDirectory(prefix='rf-demo-', ignore_cleanup_errors=True) as tmp:
                outcome = run_demo(Path(tmp), args.entries)
    except (DemoError, OSError, ValueError, TypeError, subprocess.TimeoutExpired) as exc:
        print(f'rf-demo: error: {exc}', file=sys.stderr)
        return 1

    results = outcome['results']
    passed = all(item['held'] for item in results)
    if args.json:
        print(json.dumps({'passed': passed, 'post_quantum': outcome['post_quantum'],
                          'signature_suite': outcome['signature_suite'], 'results': results},
                         sort_keys=True))
    else:
        print(f"post-quantum anchor signatures: {outcome['post_quantum']}"
              + ('' if outcome['pq_key_id'] else
                 ' (ML-DSA missing from this cryptography build, or RF_PQ_SIGNING=off;'
                 ' post-quantum attacks skipped)') + '\n')
        width = max(len(item['check']) for item in results)
        for item in results:
            mark = 'PASS' if item['held'] else 'FAIL'
            print(f"[{mark}] {item['check']:<{width}}  exit={item['exit']}  {item['outcome']}")
        print(f"\n{sum(i['held'] for i in results)}/{len(results)} expectations held"
              + ('' if passed else ' -- DEMO FAILED'))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
