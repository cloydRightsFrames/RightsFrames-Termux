#!/usr/bin/env python3
"""Read-only exporter: ledger.db + anchors.jsonl + PUBLIC key(s) -> evidence bundle.

Writes rf.evidence.v1, or rf.evidence.v2 when the data directory holds an ML-DSA-65
post-quantum public key (signing_key_mldsa65.pub.pem); v2 adds that key as a fifth
member and its pq_key_id to the manifest. When the node's anchor log is witnessed
(witnessed_checkpoint.txt, core/rf_checkpoint.py), writes rf.evidence.v3: v2 plus the
newest witnessed checkpoint and the checkpoint public key, checked first against the
exported anchors with the independent verifier's code (verifier/rf_witness.py);
--no-checkpoint writes v2 instead. A node without an ML-DSA-65 key cannot write v3: its
bundle leaves the checkpoint out (with a note), and a verifier checks a checkpoint from
rf-node-pins or a witness with --checkpoint FILE.

A node with signature suite v6 keys (signing_key_mldsa87.pub.pem and
signing_key_slhdsa.pub.pem: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s, rf.anchor.v6)
writes rf.evidence.v4: both of those public keys instead of the ML-DSA-65 one, their
key ids in the manifest (pq_key_id, slh_key_id), and the witnessed checkpoint when
there is one. Anchors signed before a rotation into suite v6 carry their keys in the
rotation anchors, so the bundle needs only the current keys. Never reads a private key. Refuses to overwrite an
existing output file. Entries are exported exactly as stored (forensic export); judging
them is the verifier's job. The checkpoint is read BEFORE the anchors and the anchors
BEFORE the ledger snapshot, so every exported anchor refers to a ledger prefix present
in the snapshot and the checkpoint to anchors present in the bundle (both only grow).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import sqlite3
import sys
import zipfile
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BUNDLE_SCHEMA = 'rf.evidence.v1'
BUNDLE_SCHEMA_V2 = 'rf.evidence.v2'
BUNDLE_SCHEMA_V3 = 'rf.evidence.v3'
BUNDLE_SCHEMA_V4 = 'rf.evidence.v4'
PQ_PUBLIC_KEY_NAME = 'signing_key_mldsa65.pub.pem'
PQ87_PUBLIC_KEY_NAME = 'signing_key_mldsa87.pub.pem'
SLH_PUBLIC_KEY_NAME = 'signing_key_slhdsa.pub.pem'
WITNESSED_NAME = 'witnessed_checkpoint.txt'
CHECKPOINT_PUBLIC_NAME = 'checkpoint_key.pub.pem'
ZERO_HASH = '0' * 64
# What the independent verifier reads of one file in a bundle (verifier/rf_verify.py).
MAX_MEMBER_BYTES = 256 * 1024 * 1024


class BundleTooLarge(ValueError):
    """The independent verifier would refuse this bundle for its size, so nobody could check it."""


def _verifier_module(name: str):
    """A module of the independent verifier, loaded from its file: rf_witness (checkpoint
    checks) or rf_slhdsa (SLH-DSA keys)."""
    path = Path(__file__).resolve().parents[1] / 'verifier' / f'{name}.py'
    spec = importlib.util.spec_from_file_location(f'rf_export_{name}', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _witness_module():
    return _verifier_module('rf_witness')


def _pq_key_id(pem: bytes, level: str = 'mldsa65') -> str:
    """The key id of an ML-DSA-65 (level 'mldsa65') or ML-DSA-87 ('mldsa87') public key."""
    name, class_name = {'mldsa65': ('ML-DSA-65', 'MLDSA65PublicKey'),
                        'mldsa87': ('ML-DSA-87', 'MLDSA87PublicKey')}[level]
    try:  # by name, so that a module blocked in sys.modules counts as missing
        cls = getattr(importlib.import_module('cryptography.hazmat.primitives.asymmetric.mldsa'), class_name)
    except (ImportError, AttributeError) as exc:
        raise RuntimeError(f'post-quantum key present but this cryptography build '
                           f'lacks {name}; upgrade cryptography to export it') from exc
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, cls):
        raise TypeError(f'post-quantum public key is not {name}')
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return f'{level}:' + _sha(raw)


def _slh_key_id(pem: bytes) -> str:
    """The key id of an SLH-DSA-SHA2-256s public key."""
    module = _verifier_module('rf_slhdsa')
    try:
        key = module.load_pem_public_key(pem)
    except ValueError as exc:
        raise TypeError(f'{SLH_PUBLIC_KEY_NAME} does not hold an SLH-DSA public key') from exc
    if key.params is not module.SLH_DSA_SHA2_256S:
        raise TypeError('SLH-DSA public key is not SLH-DSA-SHA2-256s')
    return 'slhdsa-sha2-256s:' + _sha(key.public_bytes_raw())


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def export_bundle(data_dir: str | os.PathLike, out_path: str | os.PathLike,
                  include_checkpoint: bool | None = None, any_size: bool = False) -> dict[str, Any]:
    """Write the bundle and return its manifest.

    include_checkpoint: None (the default) includes the node's witnessed checkpoint when
    the bundle can carry it (rf.evidence.v3 needs the ML-DSA-65 key, v4 the suite v6
    keys); True requires it; False leaves it out.
    any_size: also a bundle that is larger than the verifier reads, for a check of the
    node's own that has no such limit (tools/rf_pin_anchor.py); otherwise BundleTooLarge.
    """
    data = Path(data_dir).resolve()
    out = Path(out_path)
    db_path, anchors_path, pub_path = data / 'ledger.db', data / 'anchors.jsonl', data / 'signing_key.pub.pem'
    if not db_path.is_file():
        raise FileNotFoundError(f'ledger database not found: {db_path}')
    if not pub_path.is_file():
        raise FileNotFoundError(f'public key not found: {pub_path}')

    pub_pem = pub_path.read_bytes()
    public_key = serialization.load_pem_public_key(pub_pem)
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError('public key is not Ed25519')
    key_id = 'ed25519:' + _sha(public_key.public_bytes(serialization.Encoding.Raw,
                                                        serialization.PublicFormat.Raw))
    # Suite v6 keys (ML-DSA-87 + SLH-DSA) when the node has them; any ML-DSA-65 key left
    # from before a rotation into suite v6 is not the node's key any more.
    v6 = (data / PQ87_PUBLIC_KEY_NAME).is_file()
    pq_name = PQ87_PUBLIC_KEY_NAME if v6 else PQ_PUBLIC_KEY_NAME
    pq_path = data / pq_name
    pq_pem = pq_path.read_bytes() if pq_path.is_file() else None
    pq_key_id = _pq_key_id(pq_pem, 'mldsa87' if v6 else 'mldsa65') if pq_pem is not None else None
    slh_pem = slh_key_id = None
    if v6:
        slh_path = data / SLH_PUBLIC_KEY_NAME
        if not slh_path.is_file():
            raise FileNotFoundError(f'{PQ87_PUBLIC_KEY_NAME} exists but {SLH_PUBLIC_KEY_NAME} does not: '
                                    'a suite v6 node has both')
        slh_pem = slh_path.read_bytes()
        slh_key_id = _slh_key_id(slh_pem)

    checkpoint_note = checkpoint_pem = None
    witnessed = (data / WITNESSED_NAME).is_file()
    if include_checkpoint and not witnessed:
        raise FileNotFoundError(f'no witnessed checkpoint ({WITNESSED_NAME}) to include')
    if witnessed and include_checkpoint is not False:
        if pq_pem is None and include_checkpoint is None:
            print(f'note: {WITNESSED_NAME} left out: rf.evidence.v3 needs the ML-DSA-65 key; check a '
                  'witnessed checkpoint with rf_verify.py --checkpoint FILE instead', file=sys.stderr)
        elif pq_pem is None:
            raise ValueError('a witnessed checkpoint goes in rf.evidence.v3, which needs the '
                             'ML-DSA-65 key (or v4, which needs the suite v6 keys); export with '
                             '--no-checkpoint')
        else:
            checkpoint_note = (data / WITNESSED_NAME).read_bytes()
            if not (data / CHECKPOINT_PUBLIC_NAME).is_file():
                raise FileNotFoundError(f'{WITNESSED_NAME} exists but {CHECKPOINT_PUBLIC_NAME} does not')
            checkpoint_pem = (data / CHECKPOINT_PUBLIC_NAME).read_bytes()

    anchor_bytes = b''
    anchor_count = 0
    if anchors_path.is_file():
        raw = anchors_path.read_bytes()
        cut = raw.rfind(b'\n')
        complete = raw[:cut + 1] if cut >= 0 else b''
        lines = [line.strip() for line in complete.split(b'\n') if line.strip()]
        anchor_bytes = b''.join(line + b'\n' for line in lines)
        anchor_count = len(lines)

    conn = sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True, timeout=5)
    try:
        ledger_bytes, ledger_count, ledger_head = bytearray(), 0, ZERO_HASH
        conn.execute('BEGIN')
        for r in conn.execute('SELECT id, ts, entry_type, payload, prev_hash, entry_hash '
                              'FROM ledger_entries ORDER BY id ASC'):
            ledger_bytes += (_canonical({'id': r[0], 'ts': r[1], 'entry_type': r[2], 'payload': r[3],
                                         'prev_hash': r[4], 'entry_hash': r[5]}) + '\n').encode('utf-8')
            ledger_count, ledger_head = ledger_count + 1, str(r[5])
    finally:
        conn.close()

    checkpoint_summary: dict[str, Any] = {}
    if checkpoint_note is not None:
        checkpoint_key = serialization.load_pem_public_key(checkpoint_pem)
        if not isinstance(checkpoint_key, Ed25519PublicKey):
            raise TypeError('the checkpoint public key is not Ed25519')
        checkpoint_raw = checkpoint_key.public_bytes(serialization.Encoding.Raw,
                                                     serialization.PublicFormat.Raw)
        hashes = [json.loads(line)['anchor_hash'] for line in anchor_bytes.splitlines()]
        try:
            checked = _witness_module().verify_rightsframes_checkpoint(
                checkpoint_note, hashes, log_public_raw=checkpoint_raw)
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f'{WITNESSED_NAME} does not match the anchor log ({exc}); refusing to '
                             'export it (export with --no-checkpoint)') from exc
        checkpoint_summary = {'checkpoint_size': checked['size'],
                              'checkpoint_key_id': 'ed25519:' + _sha(checkpoint_raw)}

    members = {'ledger.jsonl': ledger_bytes, 'anchors.jsonl': anchor_bytes,
               'signing_key.pub.pem': pub_pem}
    if pq_pem is not None:
        members[pq_name] = pq_pem
    if slh_pem is not None:
        members[SLH_PUBLIC_KEY_NAME] = slh_pem
    if checkpoint_note is not None:
        members['checkpoint'] = checkpoint_note
        members[CHECKPOINT_PUBLIC_NAME] = checkpoint_pem
    for name, blob in members.items():
        if len(blob) > MAX_MEMBER_BYTES and not any_size:
            raise BundleTooLarge(
                f'{name} would have {len(blob) / 1e6:.0f} MB, and the independent verifier reads at most '
                f'{MAX_MEMBER_BYTES / 1e6:.0f} MB of a file: nobody could check this bundle. A receipt for '
                'an entry (tools/rf_export_receipt.py) and a proof that the record only grew '
                '(tools/rf_export_consistency.py) stay small at any size of the ledger')
    if v6:
        schema = BUNDLE_SCHEMA_V4
    elif pq_pem is not None:
        schema = BUNDLE_SCHEMA_V3 if checkpoint_note is not None else BUNDLE_SCHEMA_V2
    else:
        schema = BUNDLE_SCHEMA
    manifest = {
        'schema': schema,
        'created_at': dt.datetime.now(dt.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z'),
        'files': {name: {'sha256': _sha(blob), 'bytes': len(blob)} for name, blob in members.items()},
        'ledger_count': ledger_count,
        'ledger_head': ledger_head,
        'anchor_count': anchor_count,
        'key_id': key_id,
    }
    if pq_key_id is not None:
        manifest['pq_key_id'] = pq_key_id
    if slh_key_id is not None:
        manifest['slh_key_id'] = slh_key_id
    manifest.update(checkpoint_summary)
    members = {'manifest.json': _canonical(manifest).encode('utf-8'), **members}

    try:
        with open(out, 'xb') as handle, zipfile.ZipFile(handle, 'w') as archive:
            for name, blob in members.items():
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o600 << 16
                archive.writestr(info, blob)
    except FileExistsError:
        raise
    except Exception:
        try:
            out.unlink()
        except OSError as cleanup_err:
            print(f'warning: failed to remove incomplete output {out}: {cleanup_err}', file=sys.stderr)
        raise
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description='Export a RightsFrames evidence bundle.')
    parser.add_argument('--data-dir', default=os.environ.get('RF_DATA_DIR'))
    parser.add_argument('--out', required=True)
    parser.add_argument('--no-checkpoint', action='store_true',
                        help='leave the witnessed checkpoint out (rf.evidence.v2, for older verifiers)')
    args = parser.parse_args()
    if not args.data_dir:
        parser.error('--data-dir or RF_DATA_DIR is required')
    try:
        manifest = export_bundle(args.data_dir, args.out, include_checkpoint=False if args.no_checkpoint else None)
    except BundleTooLarge as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    print(f"exported {manifest['ledger_count']} entries, {manifest['anchor_count']} anchors, "
          f"key {manifest['key_id']}")
    if 'pq_key_id' in manifest:
        print(f"post-quantum key: {manifest['pq_key_id']} ({manifest['schema']})")
    if 'slh_key_id' in manifest:
        print(f"SLH-DSA key: {manifest['slh_key_id']}")
    if 'checkpoint_size' in manifest:
        print(f"witnessed checkpoint: anchors 1..{manifest['checkpoint_size']}")
    print(f"ledger_head: {manifest['ledger_head']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())