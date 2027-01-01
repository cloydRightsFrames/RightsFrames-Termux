#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""RightsFrames independent evidence-bundle verifier (rf.evidence.v1 to v4).

Dependencies: Python 3.10+ and `cryptography` (Ed25519; ML-DSA for v2 to v4 bundles),
plus verifier/rf_slhdsa.py next to this file for SLH-DSA (rf.anchor.v6, rf.evidence.v4).
Imports nothing from RightsFrames, so it can be reviewed or rewritten independently.

Post-quantum: rf.anchor.v3 to v5 anchors carry an Ed25519 signature AND an ML-DSA-65
(FIPS 204) signature over the same anchor hash; both must verify. Once a post-quantum
anchor appears, every later anchor must be one too (downgrade = failure). Because each
anchor hash-chains to its predecessor and commits to a ledger head, the newest
post-quantum anchor protects the whole ledger prefix it covers. --require-pq fails
unless the newest anchor is post-quantum; --pin-pq-key-id pins the ML-DSA key.

Signature suite v6: rf.anchor.v6 anchors carry three signatures over the anchor hash,
Ed25519, ML-DSA-87 (FIPS 204, the level CNSA 2.0 names for national security systems)
and SLH-DSA-SHA2-256s (FIPS 205, which rests on SHA-256 alone), and all three must
verify, so an anchor stays unforgeable while any one of the three algorithms holds. A
ledger never returns from v6, and a ledger with post-quantum anchors enters v6 only
through a key rotation signed by its keys in force. --require-slh-dsa fails unless the
newest anchor is v6; --pin-slh-key-id pins the SLH-DSA key. The report lists which
anchors rely on which algorithms (signature_suites).

Pin coverage: anchor pins prove history only up to the newest pinned anchor. Entries
after it are reported as entries_beyond_pin (warning); --require-full-pin fails then.

Trust levels reported (exit code 0 ONLY for anchor_pinned and witnessed):
  internal_only : bundle is self-consistent. An attacker holding the operator's data
                  directory can regenerate a fully consistent bundle, so this alone
                  proves nothing about history.
  key_pinned    : internal_only AND the signing key id matches --pin-key-id.
  anchor_pinned : key_pinned/internal AND every --pin-anchor SEQ:HASH, held outside
                  the operator's infrastructure, matches. Each anchor hash chains to
                  its predecessor and commits to a ledger head, so pinning the newest
                  anchor pins the whole anchored ledger prefix.
  witnessed     : a quorum of the witnesses named with --witness VKEY cosigned a checkpoint
                  of this node's anchor log whose root is the root of the bundle's anchors
                  1..N. A witness never cosigns two diverging histories of one log, so
                  everyone who requires these witnesses sees this same history: the
                  witnesses hold the pin, and no party has to compare pins with another.
Entries after the last anchor are NOT protected; they are reported as unanchored.

Witnessed checkpoints: an rf.evidence.v3 bundle carries the node's newest witnessed
checkpoint (c2sp.org/tlog-checkpoint with c2sp.org/tlog-cosignature cosignatures) and its
checkpoint key; --checkpoint FILE checks a checkpoint fetched elsewhere instead, such as
from a witness. --witness VKEY (repeatable) names a trusted witness key, ML-DSA-44 (type
0x06, post-quantum) or Ed25519 (type 0x04); a witness with both is named twice and counts
once. --witness-quorum N says how many witnesses must have cosigned (default: all named),
--witness-pq-only counts only their ML-DSA-44 cosignatures, --witness-max-age HOURS how
recent the cosignatures must be, and --require-witnessed-head fails unless the checkpoint
covers every anchor. Checked by verifier/rf_witness.py, which must sit next to this file.

Kit replacement: when the kit of committed next keys is lost, a plain rf.anchor.v5 or v6
anchor signed by the keys in force may replace that commitment with one to a new kit
("kit_replacement": replaced_at, replaces, effective_at). It takes effect no sooner than
14 days after the anchor that makes it, every anchor until then restates it, and until
then the old kit can still rotate the keys, which voids it. An anchor dated past the
waiting period is refused while this computer's clock has not reached it, so nobody can
skip the wait by dating anchors ahead. The report lists every replacement
(kit_replacements) and warns about it: if the owner did not make it, the keys in force
were stolen.

--receipt verifies an rf.receipt.v1 single-entry inclusion receipt. --consistency
verifies an rf.consistency.v1 append-only proof: the ledger signed by a later anchor
is the ledger signed by an earlier one with entries appended, shown with an RFC 9162
consistency path and no ledger entry. A holder of a pin for the earlier anchor learns
that nothing it covered was edited, removed or reordered, and gets the next pin.

--disclosure FILE (repeatable), with a bundle or a receipt, checks an rf.disclosure.v1
document: the private part of one entry, which the ledger holds only as a salted digest
(private_sha256 in the payload). It fails unless the document is exactly what that entry
committed to and the entry is covered by what the caller holds (the newest pin or witnessed
checkpoint, else the newest anchor). The operator can delete a private part and its salt;
the ledger stays whole, and the digest then says nothing about what it stood for.

Size: the ledger and the anchors of a bundle are read as streams, twice: once to compare
each file with the manifest, once to check what it says. The memory this takes stays the
same however long the ledger is.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as _dt
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import sys
import time
import zipfile
from typing import Any, Callable, Iterable, Iterator, NoReturn, Sequence, TypeGuard

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BUNDLE_SCHEMA = 'rf.evidence.v1'
BUNDLE_SCHEMA_V2 = 'rf.evidence.v2'
BUNDLE_SCHEMA_V3 = 'rf.evidence.v3'
# v4: the keys of signature suite v6 (Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s), with or
# without a witnessed checkpoint.
BUNDLE_SCHEMA_V4 = 'rf.evidence.v4'
PQ_MEMBER = 'signing_key_mldsa65.pub.pem'
PQ87_MEMBER = 'signing_key_mldsa87.pub.pem'
SLH_MEMBER = 'signing_key_slhdsa.pub.pem'
CHECKPOINT_MEMBER = 'checkpoint'
CHECKPOINT_KEY_MEMBER = 'checkpoint_key.pub.pem'
MEMBERS = ('manifest.json', 'ledger.jsonl', 'anchors.jsonl', 'signing_key.pub.pem')
MEMBERS_V2 = MEMBERS + (PQ_MEMBER,)
MEMBERS_V3 = MEMBERS_V2 + (CHECKPOINT_MEMBER, CHECKPOINT_KEY_MEMBER)
MEMBERS_V4 = MEMBERS + (PQ87_MEMBER, SLH_MEMBER)
MEMBERS_V4_WITNESSED = MEMBERS_V4 + (CHECKPOINT_MEMBER, CHECKPOINT_KEY_MEMBER)
DATA_MEMBERS = MEMBERS[1:]
DATA_MEMBERS_V2 = MEMBERS_V2[1:]
DATA_MEMBERS_V3 = MEMBERS_V3[1:]
# Each bundle schema's possible member sets (besides manifest.json).
SCHEMA_MEMBERS = {BUNDLE_SCHEMA: (DATA_MEMBERS,), BUNDLE_SCHEMA_V2: (DATA_MEMBERS_V2,),
                  BUNDLE_SCHEMA_V3: (DATA_MEMBERS_V3,),
                  BUNDLE_SCHEMA_V4: (MEMBERS_V4[1:], MEMBERS_V4_WITNESSED[1:])}
MAX_CHECKPOINT_BYTES = 65536
PQ_SIGNATURE_CONTEXT = b'rf.anchor.v3'
PQ_KEY_PREFIX = 'mldsa65:'
# ledger.jsonl and anchors.jsonl are read as streams, in little memory at any size, so their
# limit only bounds how long a hostile bundle can keep its reader busy (--max-member-gib). The
# other members, the manifest and the public keys, are held in memory.
MAX_MEMBER_BYTES = 16 * 1024 ** 3
MAX_SMALL_MEMBER_BYTES = 1024 * 1024
MAX_ANCHORS = 1_000_000
MAX_LINE_BYTES = 2 * 1024 * 1024
CHUNK_BYTES = 256 * 1024
MAX_READ_BYTES = 1024 * 1024
MAX_PAYLOAD_BYTES = 262144
MAX_ENTRY_TYPE = 128
ZERO_HASH = '0' * 64
_HEX64 = re.compile(r'^[0-9a-f]{64}\Z')
_TS = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z')
LEDGER_KEYS = frozenset({'id', 'ts', 'entry_type', 'payload', 'prev_hash', 'entry_hash'})
ANCHOR_CORE_V2 = ('schema', 'seq', 'created_at', 'ledger_count', 'ledger_head',
                  'prev_anchor_hash', 'key_id')
ANCHOR_CORE_LEGACY = ANCHOR_CORE_V2[:-1]
ANCHOR_CORE_V3 = ANCHOR_CORE_V2 + ('pq_key_id',)
ANCHOR_CORE_V4 = ANCHOR_CORE_V3 + ('merkle_root',)
# v5 = v4 + a commitment to the NEXT key pair (pre-rotation). A key rotation is a v5
# anchor whose core also holds a `rotation` object; see _rotation and _link_rotation.
ANCHOR_CORE_V5 = ANCHOR_CORE_V4 + ('next_key_digest',)
# v6 = v5 + an SLH-DSA key: signature suite v6, Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s.
ANCHOR_CORE_V6 = ANCHOR_CORE_V5 + ('slh_key_id',)
ANCHOR_SCHEMA_V2 = 'rf.anchor.v2'
ANCHOR_SCHEMA_V3 = 'rf.anchor.v3'
ANCHOR_SCHEMA_V4 = 'rf.anchor.v4'
ANCHOR_SCHEMA_V5 = 'rf.anchor.v5'
ANCHOR_SCHEMA_V6 = 'rf.anchor.v6'
HYBRID_SCHEMAS = (ANCHOR_SCHEMA_V3, ANCHOR_SCHEMA_V4, ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
MERKLE_SCHEMAS = (ANCHOR_SCHEMA_V4, ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
COMMITTING_SCHEMAS = (ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
PQ_CONTEXTS = {ANCHOR_SCHEMA_V3: b'rf.anchor.v3', ANCHOR_SCHEMA_V4: b'rf.anchor.v4',
               ANCHOR_SCHEMA_V5: b'rf.anchor.v5', ANCHOR_SCHEMA_V6: b'rf.anchor.v6'}
SLH_CONTEXT = b'rf.anchor.v6'
# Key rotation (rf.anchor.v5 and v6). The rotation object carries the previous and the
# new public keys, so every rotation is verifiable on its own; a planned rotation is
# also signed by every previous key over the rotation anchor's hash.
ROTATION_KEYS = frozenset({'mode', 'prev_key_id', 'prev_pq_key_id', 'prev_public_key',
                           'prev_pq_public_key', 'prev_next_key_digest', 'public_key',
                           'pq_public_key'})
# v6: the SLH-DSA keys too; the previous ones are null when the previous keys were
# Ed25519 + ML-DSA-65 keys (suite v5), which had none.
ROTATION_KEYS_V6 = ROTATION_KEYS | {'prev_slh_key_id', 'prev_slh_public_key', 'slh_public_key'}
ROTATION_MODES = ('planned', 'recovery')
ROTATION_SIGNATURES = frozenset({'rotation_signature', 'rotation_pq_signature'})
ROTATION_SLH_SIGNATURE = 'rotation_slh_signature'
ROTATION_CONTEXT = b'rf.key-rotation.v1'
ROTATION_ED25519_PREFIX = b'rf.key-rotation.v1:'
ED25519_KEY_BYTES = 32
MLDSA65_KEY_BYTES = 1952
# key id prefix -> (name, cryptography class, raw public key bytes)
MLDSA_LEVELS = {'mldsa65': ('ML-DSA-65', 'MLDSA65PublicKey', MLDSA65_KEY_BYTES),
                'mldsa87': ('ML-DSA-87', 'MLDSA87PublicKey', 2592)}
SLHDSA_KEY_BYTES = 64
SLH_KEY_PREFIX = 'slhdsa-sha2-256s:'
_KEY_ID = re.compile(r'^ed25519:[0-9a-f]{64}\Z')
_PQ_KEY_ID = re.compile(r'^mldsa65:[0-9a-f]{64}\Z')
_PQ87_KEY_ID = re.compile(r'^mldsa87:[0-9a-f]{64}\Z')
_SLH_KEY_ID = re.compile(r'^slhdsa-sha2-256s:[0-9a-f]{64}\Z')
RECEIPT_SCHEMA = 'rf.receipt.v1'
RECEIPT_KEYS = frozenset({'schema', 'entry', 'leaf_index', 'tree_size', 'inclusion_path',
                          'anchor', 'signing_key_pem', 'pq_signing_key_pem'})
# The SLH-DSA public key, present exactly when the anchor (a consistency proof: the
# first anchor) is rf.anchor.v6.
SLH_KEY_FIELD = 'slh_signing_key_pem'
# A consistency proof can carry 2 + MAX_ROTATIONS anchors, and a node writes anchors of
# up to 256 KiB (an rf.anchor.v6 rotation anchor is about 100 KiB).
MAX_RECEIPT_BYTES = 32 * 1024 * 1024
CONSISTENCY_SCHEMA = 'rf.consistency.v1'
CONSISTENCY_KEYS = frozenset({'schema', 'first_anchor', 'second_anchor', 'consistency_path',
                              'signing_key_pem', 'pq_signing_key_pem'})
# Present (non-empty) only when the keys changed between the two anchors: every key
# rotation anchor after first_anchor and before second_anchor, in order.
CONSISTENCY_OPTIONAL = frozenset({'rotations', 'kit_replacements', SLH_KEY_FIELD})
MAX_ROTATIONS = 64
MAX_KIT_REPLACEMENTS = 64
KIT_REPLACEMENT = 'kit_replacement'
KIT_REPLACEMENT_KEYS = frozenset({'replaced_at', 'replaces', 'effective_at'})
KIT_REPLACEMENT_MIN = _dt.timedelta(days=14)
KIT_REPLACEMENT_MAX = _dt.timedelta(days=366)
# How far this computer's clock may lag the node's when a replacement takes effect.
KIT_REPLACEMENT_CLOCK_SKEW = _dt.timedelta(hours=1)
DISCLOSURE_SCHEMA = 'rf.disclosure.v1'
DISCLOSURE_KEYS = frozenset({'schema', 'entry_id', 'entry_hash', 'salt', 'content'})
DISCLOSURE_HEX = {'entry_hash': 32, 'salt': 64}  # their sizes in bytes
# Where the payload of an entry holds the digest of its private part, and what goes into that
# digest before the salt and the content.
PRIVATE_FIELD = 'private_sha256'
PRIVATE_CONTEXT = b'rf.private.v1\x00'
MAX_DISCLOSURE_BYTES = 2 * 1024 * 1024
MAX_DISCLOSURES = 10_000
EMPTY_MERKLE_ROOT = hashlib.sha256(b'').hexdigest()
MAX_PATH_LENGTH = 64


class VerificationError(Exception):
    """Raised on the first violated property. The verifier fails closed."""


def _fail(message: str) -> NoReturn:
    raise VerificationError(message)


def _b64_canonical(text: Any) -> bytes:
    """Decode base64 only in the one form base64.b64encode produces.

    b64decode(validate=True) still accepts non-zero padding bits in the last character,
    so one signature has several spellings. Accepting only the canonical one keeps every
    verified anchor byte-identical to the anchor that was signed.
    """
    if not isinstance(text, str):
        raise ValueError('base64 text must be a string')
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode('ascii') != text:
        raise ValueError('base64 is not in canonical form')
    return raw


def _is_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


_CANONICAL = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def canonical_json(value: Any) -> str:
    return _CANONICAL.encode(value)


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail(f'duplicate JSON key {key!r}')
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    _fail(f'non-finite JSON constant {name}')


def _finite_float(text: str) -> float:
    """A JSON number such as 1e999 overflows to infinity, which has no canonical encoding."""
    value = float(text)
    if not math.isfinite(value):
        _fail(f'non-finite JSON number {text[:32]}')
    return value


_STRICT = json.JSONDecoder(object_pairs_hook=_no_duplicates, parse_constant=_reject_constant,
                           parse_float=_finite_float)


def _loads(text: str) -> Any:
    try:
        return _STRICT.decode(text)
    except (ValueError, RecursionError) as exc:
        _fail(f'invalid JSON: {exc}')
        raise  # unreachable; keeps control flow explicit for static analysis


class _Source:
    """The bundle's file as zipfile sees it: it never hands out more than MAX_READ_BYTES at once.

    zipfile reads an archive's directory in one piece, as large as the archive says it is.
    Without this a hostile file could fill the memory before any other limit applies.
    """

    def __init__(self, handle: Any) -> None:
        self._handle = handle
        self.seek, self.tell, self.seekable = handle.seek, handle.tell, handle.seekable

    def read(self, size: int = -1) -> bytes:
        bounded = 0 <= size <= MAX_READ_BYTES
        data: bytes = self._handle.read(size if bounded else MAX_READ_BYTES + 1)
        if not bounded and len(data) > MAX_READ_BYTES:
            raise ValueError('the archive directory is too large')
        return data


def _zip(function: Any, *args: Any) -> Any:
    """Call zipfile, or the decompressor behind it. They report a malformed archive with many
    exception types (BadZipFile, OSError, EOFError, NotImplementedError, RuntimeError, zlib.error,
    UnicodeDecodeError, struct.error, ...). Each of them means the same here: this is not a
    readable bundle."""
    try:
        return function(*args)
    except Exception as exc:
        _fail(f'cannot read bundle: {type(exc).__name__}: {exc}')


class _Bundle:
    """An open bundle, whose members are read as streams.

    A member is read more than once: first to compare it with the manifest, then to check
    what it says. Every reading is of the same open file and has to have the same SHA-256,
    so nothing can change between them.
    """

    def __init__(self, handle: Any, max_member_bytes: int) -> None:
        self._archive = _zip(zipfile.ZipFile, _Source(handle))
        self._sha256: dict[str, str] = {}
        infos = self._archive.infolist()
        names = [info.filename for info in infos]
        if len(names) != len(set(names)) or sorted(names) not in (
                sorted(MEMBERS), sorted(MEMBERS_V2), sorted(MEMBERS_V3),
                sorted(MEMBERS_V4), sorted(MEMBERS_V4_WITNESSED)):
            _fail(f'unexpected archive members: {names[:20]}')
        self._infos = {info.filename: info for info in infos}
        self._limits = {name: max_member_bytes if name in ('ledger.jsonl', 'anchors.jsonl')
                        else MAX_SMALL_MEMBER_BYTES for name in names}
        for info in infos:
            # The other methods can unpack to gigabytes in one step, which no limit here could stop.
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                _fail(f'cannot read bundle: {info.filename} is neither stored nor deflated')
            if info.file_size > self._limits[info.filename]:
                _fail(f'member {info.filename} exceeds size limit')

    def __contains__(self, name: str) -> bool:
        return name in self._infos

    @property
    def names(self) -> set[str]:
        return set(self._infos)

    def _chunks(self, name: str) -> Iterator[bytes]:
        """A member's bytes, unpacked, piece by piece."""
        size, digest = 0, hashlib.sha256()
        with _zip(self._archive.open, self._infos[name]) as handle:
            while chunk := _zip(handle.read, CHUNK_BYTES):
                size += len(chunk)
                if size > self._limits[name]:
                    _fail(f'member {name} exceeds size limit')
                digest.update(chunk)
                yield chunk
        if self._sha256.setdefault(name, digest.hexdigest()) != digest.hexdigest():
            _fail('the bundle changed while it was being checked')

    def fingerprint(self, name: str) -> tuple[str, int]:
        """A member's SHA-256 and size."""
        size = sum(len(chunk) for chunk in self._chunks(name))
        return self._sha256[name], size

    def read(self, name: str) -> bytes:
        """A small member whole: the manifest, a public key or the checkpoint."""
        return b''.join(self._chunks(name))

    def objects(self, name: str, what: str) -> Iterator[dict[str, Any]]:
        """The JSON objects of ledger.jsonl or anchors.jsonl, one per line."""
        number, rest = 0, b''
        for chunk in self._chunks(name):
            lines = (rest + chunk).split(b'\n')
            rest = lines.pop()
            for raw in lines:
                number += 1
                yield _parse_line(raw, what, number)
            if len(rest) > MAX_LINE_BYTES:
                _fail(f'{what} line {number + 1} exceeds size limit')
        if rest:
            _fail(f'{what} is not newline-terminated')


def _parse_line(raw: bytes, what: str, number: int) -> dict[str, Any]:
    if not raw.strip():
        _fail(f'{what} line {number} is blank')
    if len(raw) > MAX_LINE_BYTES:
        _fail(f'{what} line {number} exceeds size limit')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        _fail(f'{what} line {number} is not UTF-8')
    item = _loads(text)
    if not isinstance(item, dict):
        _fail(f'{what} line {number} is not an object')
    return item


def _load_public_key(pem: bytes) -> tuple[Ed25519PublicKey, str]:
    try:
        key = serialization.load_pem_public_key(pem)
    except Exception as exc:
        _fail(f'public key unreadable: {type(exc).__name__}')
    if not isinstance(key, Ed25519PublicKey):
        _fail('public key is not Ed25519')
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, 'ed25519:' + sha256_hex(raw)


def _mldsa_class(level: str) -> Any:
    """cryptography's public key class for an ML-DSA level ('mldsa65', 'mldsa87'). Fails
    closed when this cryptography build lacks it (imported by name, so that a module
    blocked in sys.modules counts as missing)."""
    name, class_name, _ = MLDSA_LEVELS[level]
    try:
        module = importlib.import_module('cryptography.hazmat.primitives.asymmetric.mldsa')
    except ImportError:
        module = None
    cls = getattr(module, class_name, None)
    if cls is None:
        _fail(f'verifying {name} signatures needs ML-DSA, but this cryptography build lacks it; '
              'upgrade cryptography')
    return cls


def _load_pq_public_key(pem: bytes, level: str = 'mldsa65') -> tuple[Any, str]:
    """An ML-DSA-65 (level 'mldsa65') or ML-DSA-87 ('mldsa87') public key and its key id."""
    name = MLDSA_LEVELS[level][0]
    cls = _mldsa_class(level)
    try:
        key = serialization.load_pem_public_key(pem)
    except Exception as exc:
        _fail(f'post-quantum public key unreadable: {type(exc).__name__}')
    if not isinstance(key, cls):
        _fail(f'post-quantum public key is not {name}')
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, f'{level}:' + sha256_hex(raw)


_SLH_MODULE: Any = None


def _slh_module() -> Any:
    """verifier/rf_slhdsa.py (FIPS 205), loaded from beside this file (never from sys.path)."""
    global _SLH_MODULE
    if _SLH_MODULE is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rf_slhdsa.py')
        if not os.path.isfile(path):
            _fail('verifying SLH-DSA signatures needs verifier/rf_slhdsa.py next to rf_verify.py')
        spec = importlib.util.spec_from_file_location('rf_verify_slhdsa', path)
        if spec is None or spec.loader is None:
            _fail('verifier/rf_slhdsa.py is not a Python module')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SLH_MODULE = module
    return _SLH_MODULE


def _load_slh_public_key(pem: bytes) -> tuple[Any, str]:
    """An SLH-DSA-SHA2-256s public key (RFC 9909 SubjectPublicKeyInfo) and its key id."""
    module = _slh_module()
    try:
        key = module.load_pem_public_key(pem)
    except ValueError as exc:
        _fail(f'SLH-DSA public key unreadable: {exc}')
    if key.params is not module.SLH_DSA_SHA2_256S:
        _fail('SLH-DSA public key is not SLH-DSA-SHA2-256s')
    return key, SLH_KEY_PREFIX + sha256_hex(key.public_bytes_raw())


# --- RFC 9162 Merkle tree (independent implementation; leaves are raw entry hashes) ---

def _mt_leaf(entry_hash: str) -> bytes:
    return hashlib.sha256(b'\x00' + bytes.fromhex(entry_hash)).digest()


def _mt_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b'\x01' + left + right).digest()


class _Tree:
    """The tree over entry hashes added one by one. It holds only the roots of its complete
    subtrees, at most one per bit of its size, and gives the root of the whole at any time."""

    def __init__(self) -> None:
        self._peaks: list[tuple[int, bytes]] = []

    def add(self, entry_hash: str) -> None:
        height, digest = 0, _mt_leaf(entry_hash)
        while self._peaks and self._peaks[-1][0] == height:
            digest = _mt_node(self._peaks.pop()[1], digest)
            height += 1
        self._peaks.append((height, digest))

    def root(self) -> str:
        if not self._peaks:
            return EMPTY_MERKLE_ROOT
        digest = self._peaks[-1][1]
        for _, left in reversed(self._peaks[:-1]):
            digest = _mt_node(left, digest)
        return digest.hex()


def _root_from_path(entry_hash: str, index: int, size: int, path: list[Any]) -> str:
    """RFC 9162 section 2.1.3.2 inclusion verification; fails on any malformed proof."""
    if not 0 <= index < size:
        _fail('receipt leaf index is outside the tree')
    if len(path) > MAX_PATH_LENGTH:
        _fail('receipt inclusion path is too long')
    fn, sn, digest = index, size - 1, _mt_leaf(entry_hash)
    for item in path:
        if not isinstance(item, str) or not _HEX64.match(item):
            _fail('receipt inclusion path element is malformed')
        if sn == 0:
            _fail('receipt inclusion path is longer than the tree requires')
        sibling = bytes.fromhex(item)
        if fn & 1 or fn == sn:
            digest = _mt_node(sibling, digest)
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            digest = _mt_node(digest, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        _fail('receipt inclusion path is shorter than the tree requires')
    return digest.hex()


def _roots_from_consistency_path(first_size: int, second_size: int, path: list[Any],
                                 first_root: str) -> tuple[str, str]:
    """RFC 9162 section 2.1.4.2 for 0 < first_size < second_size: the two roots a path implies."""
    if not path:
        _fail('consistency path is empty but the second anchor covers more entries')
    if len(path) > MAX_PATH_LENGTH:
        _fail('consistency path is too long')
    nodes: list[bytes] = []
    for item in path:
        if not isinstance(item, str) or not _HEX64.match(item):
            _fail('consistency path element is malformed')
        nodes.append(bytes.fromhex(item))
    if first_size & (first_size - 1) == 0:
        # The first tree is a complete subtree of the second; its root is not repeated.
        nodes.insert(0, bytes.fromhex(first_root))
    fn, sn = first_size - 1, second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    first = second = nodes[0]
    for sibling in nodes[1:]:
        if sn == 0:
            _fail('consistency path is longer than the trees require')
        if fn & 1 or fn == sn:
            first = _mt_node(sibling, first)
            second = _mt_node(sibling, second)
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            second = _mt_node(second, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        _fail('consistency path is shorter than the trees require')
    return first.hex(), second.hex()


def _verify_manifest(bundle: _Bundle) -> dict[str, Any]:
    try:
        text = bundle.read('manifest.json').decode('utf-8')
    except UnicodeDecodeError:
        _fail('manifest is not UTF-8')
    manifest = _loads(text)
    if not isinstance(manifest, dict):
        _fail('manifest is not an object')
    schema = manifest.get('schema')
    if not isinstance(schema, str) or schema not in SCHEMA_MEMBERS:
        _fail(f'unsupported bundle schema {schema!r}')
    data_members = next((names for names in SCHEMA_MEMBERS[schema]
                         if bundle.names == {'manifest.json', *names}), None)
    if data_members is None:
        _fail(f'archive members do not match bundle schema {schema}')
    files = manifest.get('files')
    if not isinstance(files, dict) or set(files) != set(data_members):
        _fail('manifest file table is invalid')
    for name in data_members:
        entry = files[name]
        if not isinstance(entry, dict) or set(entry) != {'sha256', 'bytes'}:
            _fail(f'manifest entry for {name} is invalid')
        digest, size = bundle.fingerprint(name)
        if entry['sha256'] != digest:
            _fail(f'manifest sha256 mismatch for {name}')
        if not _is_int(entry['bytes']) or entry['bytes'] != size:
            _fail(f'manifest size mismatch for {name}')
    return manifest


def _check_entry(entry: dict[str, Any], index: int) -> dict[str, Any]:
    """Check one entry's format and that entry_hash is the hash of its content at `index`.
    Returns its payload."""
    ts, entry_type, payload = entry['ts'], entry['entry_type'], entry['payload']
    prev_hash, entry_hash = entry['prev_hash'], entry['entry_hash']
    if not isinstance(ts, str) or not _TS.match(ts):
        _fail(f'bad timestamp at {index}')
    if not isinstance(entry_type, str) or not entry_type or len(entry_type) > MAX_ENTRY_TYPE:
        _fail(f'bad entry_type at {index}')
    try:
        entry_type.encode('utf-8')
    except UnicodeEncodeError:
        _fail(f'bad entry_type at {index}')
    if not isinstance(payload, str):
        _fail(f'payload is not a string at {index}')
    try:
        raw = payload.encode('utf-8')
    except UnicodeEncodeError:
        _fail(f'payload not encodable at {index}')
    if len(raw) > MAX_PAYLOAD_BYTES:
        _fail(f'payload too large at {index}')
    for value in (prev_hash, entry_hash):
        if not isinstance(value, str) or not _HEX64.match(value):
            _fail(f'malformed hash at {index}')
    parsed = _loads(payload)
    if not isinstance(parsed, dict):
        _fail(f'payload is not an object at {index}')
    try:
        canonical = canonical_json(parsed)
    except (ValueError, RecursionError):
        canonical = None
    if canonical != payload:
        _fail(f'payload not canonical at {index}')
    expected = sha256_hex(f'{index}|{prev_hash}|{ts}|{entry_type}|{payload}'.encode('utf-8'))
    if not hmac.compare_digest(expected, entry_hash):
        _fail(f'hash mismatch at {index}')
    return parsed


def _read_disclosures(paths: Sequence[str]) -> dict[int, list[dict[str, Any]]]:
    """The disclosures in these files, by the number of their entry. They are not checked against
    that entry yet: _check_disclosures does that."""
    if len(paths) > MAX_DISCLOSURES:
        _fail(f'more than {MAX_DISCLOSURES} disclosures')
    found: dict[int, list[dict[str, Any]]] = {}
    for path in paths:
        what = f'disclosure {path}'
        document = _read_document(path, what, MAX_DISCLOSURE_BYTES)
        if not isinstance(document, dict) or set(document) != DISCLOSURE_KEYS:
            _fail(f'{what} has unexpected fields')
        if document['schema'] != DISCLOSURE_SCHEMA:
            _fail(f'{what}: unsupported schema {document["schema"]!r}')
        if not _is_int(document['entry_id']) or document['entry_id'] < 1:
            _fail(f'{what} has an invalid entry_id')
        for name, size in DISCLOSURE_HEX.items():
            if not isinstance(document[name], str) or not re.fullmatch(f'[0-9a-f]{{{2 * size}}}', document[name]):
                _fail(f'{what} has a malformed {name}')
        if not isinstance(document['content'], str):
            _fail(f'{what}: content is not a string')
        try:
            content = document['content'].encode('utf-8')
        except UnicodeEncodeError:
            _fail(f'{what}: content is not encodable')
        digest = sha256_hex(PRIVATE_CONTEXT + bytes.fromhex(document['salt']) + content)
        found.setdefault(document['entry_id'], []).append(
            {'what': what, 'entry_hash': document['entry_hash'], 'digest': digest})
    return found


def _check_disclosures(disclosures: Iterable[dict[str, Any]], entry: dict[str, Any], payload: dict[str, Any]) -> None:
    """Check that each of these disclosures is what `entry`, whose payload is `payload`, committed to."""
    for disclosure in disclosures:
        if disclosure['entry_hash'] != entry['entry_hash']:
            _fail(f'{disclosure["what"]} is for another entry {entry["id"]} (entry_hash differs)')
        committed = payload.get(PRIVATE_FIELD)
        if not isinstance(committed, str) or not _HEX64.match(committed):
            _fail(f'{disclosure["what"]}: entry {entry["id"]} has no private part')
        if not hmac.compare_digest(committed, disclosure['digest']):
            _fail(f'{disclosure["what"]} is not what entry {entry["id"]} committed to')


def _verify_ledger(entries: Iterable[dict[str, Any]], counts: set[int],
                   disclosures: dict[int, list[dict[str, Any]]]) -> tuple[int, dict[int, tuple[str, str]], str]:
    """Check every entry, the hash chain and the disclosures. Returns how many entries there are,
    the ledger head and the Merkle root after each number of entries in `counts`, and the ledger
    head."""
    tree, last = _Tree(), max(counts, default=0)
    states = {0: (ZERO_HASH, tree.root())}
    total, previous = 0, ZERO_HASH
    for index, entry in enumerate(entries, 1):
        if set(entry) != LEDGER_KEYS:
            _fail(f'ledger entry {index} has unexpected fields')
        entry_id = entry['id']
        if not _is_int(entry_id) or entry_id != index:
            _fail(f'id discontinuity at {entry_id!r}')
        prev_hash = entry['prev_hash']
        if not isinstance(prev_hash, str) or not _HEX64.match(prev_hash):
            _fail(f'malformed hash at {index}')
        if prev_hash != previous:
            _fail(f'previous hash mismatch at {index}')
        payload = _check_entry(entry, index)
        if index in disclosures:
            _check_disclosures(disclosures[index], entry, payload)
        total, previous = index, entry['entry_hash']
        if index <= last:
            tree.add(previous)
            if index in counts:
                states[index] = (previous, tree.root())
    return total, states, previous


def next_key_digest(key_id: str, pq_key_id: str, slh_key_id: str | None = None) -> str:
    """The commitment to the keys the next rotation must install: SHA-256 of the canonical
    JSON {"key_id", "pq_key_id"} (suite v5 keys) or {"key_id", "pq_key_id", "slh_key_id"}
    (suite v6 keys)."""
    ids = {'key_id': key_id, 'pq_key_id': pq_key_id}
    if slh_key_id is not None:
        ids['slh_key_id'] = slh_key_id
    return sha256_hex(canonical_json(ids).encode('utf-8'))


def _raw_key(text: Any, size: int, what: str, index: int) -> bytes:
    try:
        raw = _b64_canonical(text)
    except ValueError:
        _fail(f'anchor {index} rotation {what} is not base64 in canonical form')
    if len(raw) != size:
        _fail(f'anchor {index} rotation {what} has the wrong length')
    return raw


def _rotation(anchor: dict[str, Any], index: int) -> dict[str, Any]:
    """Parse a rotation anchor's `rotation` object: the previous and the new keys.

    Every public key must hash to the key id it stands for, so the object cannot name
    one key and carry another. Returns {'mode', 'declared', 'ed', 'pq', 'slh', 'prev_ed',
    'prev_pq', 'prev_slh'}: each key a (public key, key id) pair, the SLH-DSA ones None
    for suite v5 keys, and `declared` the next-key commitment the rotation says was in
    force (None: there was none). A v5 rotation replaces Ed25519 + ML-DSA-65 keys with
    the same; a v6 rotation installs Ed25519 + ML-DSA-87 + SLH-DSA keys, replacing keys
    of either suite.
    """
    rotation = anchor.get('rotation')
    v6 = anchor.get('schema') == ANCHOR_SCHEMA_V6
    if not isinstance(rotation, dict) or set(rotation) != (ROTATION_KEYS_V6 if v6 else ROTATION_KEYS):
        _fail(f'anchor {index} has a malformed rotation')
    if rotation['mode'] not in ROTATION_MODES:
        _fail(f'anchor {index} has an unknown rotation mode')
    prev_pq_id = rotation['prev_pq_key_id']
    if not isinstance(rotation['prev_key_id'], str) or not _KEY_ID.match(rotation['prev_key_id']) \
            or not isinstance(prev_pq_id, str) \
            or not (_PQ_KEY_ID.match(prev_pq_id) or (v6 and _PQ87_KEY_ID.match(prev_pq_id))):
        _fail(f'anchor {index} rotation has malformed previous key ids')
    prev_v6 = prev_pq_id.startswith('mldsa87:')
    if v6:
        prev_slh_id, prev_slh_key = rotation['prev_slh_key_id'], rotation['prev_slh_public_key']
        if prev_v6 and (not isinstance(prev_slh_id, str) or not _SLH_KEY_ID.match(prev_slh_id)
                        or not isinstance(prev_slh_key, str)):
            _fail(f'anchor {index} rotation has a malformed previous SLH-DSA key')
        if not prev_v6 and (prev_slh_id is not None or prev_slh_key is not None):
            _fail(f'anchor {index} rotation names a previous SLH-DSA key, but its previous keys '
                  'are Ed25519 + ML-DSA-65 keys, which have none')
    declared = rotation['prev_next_key_digest']
    if declared is not None and (not isinstance(declared, str) or not _HEX64.match(declared)):
        _fail(f'anchor {index} rotation has a malformed prev_next_key_digest')
    keys: dict[str, Any] = {'mode': rotation['mode'], 'declared': declared, 'slh': None, 'prev_slh': None}
    for name, field, claimed in (('ed', 'public_key', anchor.get('key_id')),
                                 ('prev_ed', 'prev_public_key', rotation['prev_key_id'])):
        raw = _raw_key(rotation[field], ED25519_KEY_BYTES, field, index)
        key_id = 'ed25519:' + sha256_hex(raw)
        if key_id != claimed:
            _fail(f'anchor {index} rotation {field} does not match its key id')
        keys[name] = (Ed25519PublicKey.from_public_bytes(raw), key_id)
    for name, field, claimed, level in (
            ('pq', 'pq_public_key', anchor.get('pq_key_id'), 'mldsa87' if v6 else 'mldsa65'),
            ('prev_pq', 'prev_pq_public_key', prev_pq_id, 'mldsa87' if prev_v6 else 'mldsa65')):
        raw = _raw_key(rotation[field], MLDSA_LEVELS[level][2], field, index)
        key_id = f'{level}:' + sha256_hex(raw)
        if key_id != claimed:
            _fail(f'anchor {index} rotation {field} does not match its key id')
        keys[name] = (_mldsa_class(level).from_public_bytes(raw), key_id)
    slh_fields = ((('slh', 'slh_public_key', anchor.get('slh_key_id')),) if v6 else ()) + \
        ((('prev_slh', 'prev_slh_public_key', rotation['prev_slh_key_id']),) if v6 and prev_v6 else ())
    for name, field, claimed in slh_fields:
        raw = _raw_key(rotation[field], SLHDSA_KEY_BYTES, field, index)
        key_id = SLH_KEY_PREFIX + sha256_hex(raw)
        if key_id != claimed:
            _fail(f'anchor {index} rotation {field} does not match its key id')
        keys[name] = (_slh_module().SLHDSAPublicKey.from_public_bytes(raw), key_id)
    if keys['ed'][1] == keys['prev_ed'][1] or keys['pq'][1] == keys['prev_pq'][1] or \
            (keys['prev_slh'] is not None and keys['slh'][1] == keys['prev_slh'][1]):
        _fail(f'anchor {index} rotation does not replace every key')
    return keys


def _label(key_id: str) -> str:
    """The algorithm a key id names, for messages."""
    for prefix, label in (('mldsa65:', 'ML-DSA-65'), ('mldsa87:', 'ML-DSA-87'),
                          (SLH_KEY_PREFIX, 'SLH-DSA'), ('ed25519:', 'Ed25519')):
        if key_id.startswith(prefix):
            return label
    return 'unknown'


def _check_rotation_signatures(anchor: dict[str, Any], index: int, keys: dict[str, Any]) -> None:
    """A planned rotation is signed by every previous key too; a recovery rotation by none."""
    digest = anchor['anchor_hash'].encode('ascii')
    if keys['mode'] == 'recovery':
        return
    checks = [('rotation_signature', 'prev_ed', ROTATION_ED25519_PREFIX + digest),
              ('rotation_pq_signature', 'prev_pq', digest)]
    if keys['prev_slh'] is not None:
        checks.append((ROTATION_SLH_SIGNATURE, 'prev_slh', digest))
    for field, _, _ in checks:
        if not isinstance(anchor.get(field), str):
            _fail(f'anchor {index} has malformed {field}')
    for field, name, message in checks:
        try:
            signature = _b64_canonical(anchor[field])
        except ValueError:
            _fail(f'anchor {index} rotation signature is not base64 in canonical form')
        key, key_id = keys[name]
        try:
            if name == 'prev_ed':
                key.verify(signature, message)
            else:
                key.verify(signature, message, ROTATION_CONTEXT)
        except InvalidSignature:
            _fail(f'rotation signature of the previous {_label(key_id)} key invalid at anchor {index}')


def _committed(anchor: Any) -> bool:
    """True for an anchor that carries a next-key commitment (v5, or v6 with one)."""
    return isinstance(anchor, dict) and anchor.get('schema') in COMMITTING_SCHEMAS \
        and anchor.get('next_key_digest') is not None


def _moment(text: str, index: Any) -> _dt.datetime:
    """An anchor time (already matching _TS) as an aware datetime, microseconds exact."""
    try:
        return _dt.datetime.strptime(text, '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        _fail(f'anchor {index} has a malformed time')
    raise AssertionError  # unreachable: _fail raises


def _kit_replacement(anchor: dict[str, Any], index: Any) -> dict[str, Any] | None:
    """An anchor's kit replacement, checked on its own, or None if it has none.

    A plain (not rotating) rf.anchor.v5 or v6 anchor may carry {"replaced_at": SEQ,
    "replaces": DIGEST, "effective_at": TIME} and commit (next_key_digest) to next keys
    other than the replaced ones. The anchor that makes it (replaced_at = its own seq)
    sets a waiting period of 14 to 366 days from its created_at; an anchor restating it
    is dated before effective_at. Whether it follows from the key period in force
    depends on the chain: see _advance_epoch.
    """
    if not isinstance(anchor, dict) or KIT_REPLACEMENT not in anchor:
        return None
    seq = anchor.get('seq')
    if anchor.get('schema') not in COMMITTING_SCHEMAS or 'rotation' in anchor:
        _fail(f'anchor {index} carries a kit replacement, which only a plain rf.anchor.v5 or v6 '
              'anchor can')
    value = anchor[KIT_REPLACEMENT]
    if not isinstance(value, dict) or set(value) != KIT_REPLACEMENT_KEYS:
        _fail(f'anchor {index} has a malformed kit replacement')
    replaced_at, replaces, effective_at = value['replaced_at'], value['replaces'], value['effective_at']
    created = anchor.get('created_at')
    if not _is_int(replaced_at) or not _is_int(seq) or not 1 <= replaced_at <= seq \
            or not isinstance(replaces, str) or not _HEX64.match(replaces) \
            or not isinstance(effective_at, str) or not _TS.match(effective_at) \
            or not isinstance(created, str) or not _TS.match(created):
        _fail(f'anchor {index} has a malformed kit replacement')
    digest = anchor.get('next_key_digest')
    if not isinstance(digest, str) or not _HEX64.match(digest):
        _fail(f'anchor {index} replaces the next-key commitment without committing to other next keys')
    if digest == replaces:
        _fail(f'anchor {index} replaces the next-key commitment with itself')
    effective = _moment(effective_at, index)
    original = replaced_at == seq
    if original and not KIT_REPLACEMENT_MIN <= effective - _moment(created, index) <= KIT_REPLACEMENT_MAX:
        _fail(f'anchor {index} replaces the next-key commitment with a waiting period outside '
              f'{KIT_REPLACEMENT_MIN.days} to {KIT_REPLACEMENT_MAX.days} days')
    if not original and created >= effective_at:
        _fail(f'anchor {index} restates the kit replacement of anchor {replaced_at} after it took effect')
    return {'replaced_at': replaced_at, 'replaces': replaces, 'effective_at': effective_at,
            'effective': effective, 'original': original, 'digest': digest}


def _check_anchor(anchor: dict[str, Any], index: int, public_key: Ed25519PublicKey,
                  key_id: str, pq: tuple[Any, str] | None, where: str = 'bundle',
                  chain: tuple[str, int, str] | None = None,
                  slh: tuple[Any, str] | None = None) -> tuple[bool, bool, bool]:
    """Validate one anchor's fields, hash and signature(s). Returns (legacy, hybrid, merkle).

    With `chain` = (previous anchor hash, previous ledger_count, previous created_at) the
    anchor is also checked as the index-th link of a chain, before any hashing. A rotation
    anchor (v5 or v6 with `rotation`) is signed by its NEW keys, which the caller passes;
    its rotation object and, for a planned rotation, the previous keys' signatures are
    verified here. Whether the rotation was authorised (its previous keys are the ones in
    force, its new keys were committed to) depends on the chain: see _link_rotation.
    An rf.anchor.v6 anchor must carry valid Ed25519, ML-DSA-87 (`pq`) and SLH-DSA (`slh`)
    signatures.
    """
    if not isinstance(anchor, dict):
        _fail(f'anchor {index} is not an object')
    legacy = 'key_id' not in anchor
    schema = anchor.get('schema')
    hybrid = schema in HYBRID_SCHEMAS
    merkle = schema in MERKLE_SCHEMAS
    committing = schema in COMMITTING_SCHEMAS
    v6 = schema == ANCHOR_SCHEMA_V6
    rotating = committing and 'rotation' in anchor
    if legacy and hybrid:
        _fail(f'anchor {index} claims {schema} without a key identity')
    core_keys = (ANCHOR_CORE_LEGACY if legacy else
                 (ANCHOR_CORE_V6 if v6 else ANCHOR_CORE_V5) + (('rotation',) if rotating else ())
                 + ((KIT_REPLACEMENT,) if KIT_REPLACEMENT in anchor else ())
                 if committing else
                 ANCHOR_CORE_V4 if merkle else ANCHOR_CORE_V3 if hybrid else ANCHOR_CORE_V2)
    signatures = {'anchor_hash', 'signature'} | ({'pq_signature'} if hybrid else set()) \
        | ({'slh_signature'} if v6 else set())
    if rotating and isinstance(anchor['rotation'], dict) and anchor['rotation'].get('mode') == 'planned':
        signatures |= ROTATION_SIGNATURES
        if v6 and anchor['rotation'].get('prev_slh_key_id') is not None:
            signatures.add(ROTATION_SLH_SIGNATURE)
    if set(anchor) != set(core_keys) | signatures:
        _fail(f'anchor {index} has unexpected fields')
    if not _is_int(anchor['seq']) or anchor['seq'] < 1:
        _fail(f'anchor {index} has invalid seq')
    if chain is not None and anchor['seq'] != index:
        _fail(f'anchor sequence mismatch at {index}')
    if not _is_int(anchor['ledger_count']) or anchor['ledger_count'] < 0:
        _fail(f'anchor {index} has invalid ledger_count')
    # A v6 anchor carries next_key_digest null until its ledger first commits to next keys.
    hashes = ('ledger_head', 'prev_anchor_hash', 'anchor_hash') + (('merkle_root',) if merkle else ()) \
        + (('next_key_digest',) if committing and not (v6 and anchor['next_key_digest'] is None) else ())
    for name in hashes:
        value = anchor[name]
        if not isinstance(value, str) or not _HEX64.match(value):
            _fail(f'anchor {index} has malformed {name}')
    created = anchor['created_at']
    if not isinstance(created, str) or not _TS.match(created):
        _fail(f'anchor {index} has malformed created_at')
    if not isinstance(schema, str) or not isinstance(anchor['signature'], str):
        _fail(f'anchor {index} has malformed fields')
    if not legacy:
        if schema not in (ANCHOR_SCHEMA_V2,) + HYBRID_SCHEMAS:
            _fail(f'anchor {index} has unsupported schema')
        if anchor['key_id'] != key_id:
            _fail(f'key identity mismatch at anchor {index}')
    if chain is not None:
        previous_hash, previous_count, previous_ts = chain
        if anchor['prev_anchor_hash'] != previous_hash:
            _fail(f'anchor chain broken at {index}')
        if anchor['ledger_count'] < previous_count:
            _fail(f'ledger count regressed at anchor {index}')
        if created < previous_ts:
            _fail(f'anchor time regressed at {index}')
    rotation = _rotation(anchor, index) if rotating else None
    _kit_replacement(anchor, index)  # its form; whether it follows from the chain: _advance_epoch
    if rotating and anchor['next_key_digest'] is None:
        _fail(f'anchor {index} rotates keys without committing to the keys after them')
    # Only well-formed key ids can be hashed; any other id fails the key checks below.
    own = None
    if committing and isinstance(anchor.get('key_id'), str) and _KEY_ID.match(anchor['key_id']) \
            and isinstance(anchor.get('pq_key_id'), str):
        if not v6 and _PQ_KEY_ID.match(anchor['pq_key_id']):
            own = next_key_digest(anchor['key_id'], anchor['pq_key_id'])
        elif v6 and _PQ87_KEY_ID.match(anchor['pq_key_id']) and isinstance(anchor.get('slh_key_id'), str) \
                and _SLH_KEY_ID.match(anchor['slh_key_id']):
            own = next_key_digest(anchor['key_id'], anchor['pq_key_id'], anchor['slh_key_id'])
    if own is not None and anchor['next_key_digest'] == own:
        _fail(f'anchor {index} commits to its own keys as the next keys')
    core = {name: anchor[name] for name in core_keys}
    try:
        material = (json.dumps(core, sort_keys=True) if legacy else canonical_json(core)).encode('utf-8')
    except (ValueError, RecursionError):  # UnicodeEncodeError is a ValueError
        _fail(f'anchor {index} has a field with no canonical encoding')
    if not hmac.compare_digest(sha256_hex(material), anchor['anchor_hash']):
        _fail(f'anchor hash mismatch at {index}')
    message = anchor['anchor_hash'].encode('ascii')
    try:
        signature = _b64_canonical(anchor['signature'])
    except ValueError:
        _fail(f'anchor {index} signature is not base64 in canonical form')
    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        _fail(f'anchor signature invalid at {index}')
    if hybrid:
        level = 'mldsa87' if v6 else 'mldsa65'
        if pq is None or not pq[1].startswith(f'{level}:'):
            _fail(f'anchor {index} is post-quantum but the {where} has no {MLDSA_LEVELS[level][0]} key')
        if anchor['pq_key_id'] != pq[1]:
            _fail(f'post-quantum key identity mismatch at anchor {index}')
        if not isinstance(anchor['pq_signature'], str):
            _fail(f'anchor {index} has malformed pq_signature')
        try:
            pq_signature = _b64_canonical(anchor['pq_signature'])
        except ValueError:
            _fail(f'anchor {index} pq_signature is not base64 in canonical form')
        try:
            pq[0].verify(pq_signature, message, PQ_CONTEXTS[schema])
        except InvalidSignature:
            _fail(f'post-quantum signature invalid at anchor {index}')
    if v6:
        if slh is None:
            _fail(f'anchor {index} is rf.anchor.v6 but the {where} has no SLH-DSA key')
        if anchor['slh_key_id'] != slh[1]:
            _fail(f'SLH-DSA key identity mismatch at anchor {index}')
        if not isinstance(anchor['slh_signature'], str):
            _fail(f'anchor {index} has malformed slh_signature')
        try:
            slh_signature = _b64_canonical(anchor['slh_signature'])
        except ValueError:
            _fail(f'anchor {index} slh_signature is not base64 in canonical form')
        try:
            slh[0].verify(slh_signature, message, SLH_CONTEXT)
        except InvalidSignature:
            _fail(f'SLH-DSA signature invalid at anchor {index}')
    if rotation is not None:
        _check_rotation_signatures(anchor, index, rotation)
    return legacy, hybrid, merkle


def _epoch(ed: tuple[Any, str], pq: tuple[Any, str] | None, known: bool = True,
           slh: tuple[Any, str] | None = None) -> dict[str, Any]:
    """A key period: the keys in force, the next-key commitment (once an anchor makes it)
    and every key id used so far, which may never return. `known` is False while the
    commitment in force cannot be seen (a proof that starts at a v4 anchor: a v5 anchor
    it does not include may have made one)."""
    return {'ed': ed, 'pq': pq, 'slh': slh, 'commitment': None, 'known': known, 'hybrid': False,
            'used': {ed[1]} | {k[1] for k in (pq, slh) if k}, 'key_ids': [ed[1]],
            'pq_key_ids': [pq[1]] if pq else [], 'slh_key_ids': [slh[1]] if slh else [],
            'rotated_at': [], 'uncommitted': [],
            # Kit replacements: the one pending, the one that made the commitment in force,
            # every one so far (across key periods), and the clock their waits are held to.
            'pending': None, 'replaced_at': None, 'replacements': [],
            'now': _dt.datetime.now(_dt.timezone.utc)}


def _ids(epoch: dict[str, Any]) -> tuple[Any, Any, Any]:
    ed, pq, slh = (epoch[k][1] if epoch[k] else None for k in ('ed', 'pq', 'slh'))
    return ed, pq, slh


def _link_rotation(keys: dict[str, Any], index: int, epoch: dict[str, Any]) -> dict[str, Any]:
    """Check that a rotation follows from the key period in force; return the new period.

    The rotation must name the keys in force as its previous keys, after a hybrid
    anchor. It may not reuse any key id used before. It states the commitment in force
    (prev_next_key_digest), which must be the period's real one wherever that can be
    seen. If there is a commitment, the new keys must be exactly the committed ones; a
    recovery rotation, not signed by the previous keys, is valid ONLY then.
    """
    previous = tuple(keys[k][1] if keys[k] else None for k in ('prev_ed', 'prev_pq', 'prev_slh'))
    if previous != _ids(epoch):
        _fail(f'anchor {index} rotates from keys that are not the keys in force')
    if not epoch['hybrid']:
        _fail(f'anchor {index} rotates keys after an anchor without a post-quantum signature')
    new_ids = [keys[k][1] for k in ('ed', 'pq', 'slh') if keys[k]]
    if any(key_id in epoch['used'] for key_id in new_ids):
        _fail(f'anchor {index} rotates back to a key used before')
    commitment = keys['declared']
    pending = epoch['pending']
    if pending is not None and commitment == pending['digest']:
        _fail(f'anchor {index} rotates to the keys of the kit replacement at anchor {pending["seq"]} '
              f'before it takes effect ({pending["effective_at"]})')
    if epoch['known'] and commitment != epoch['commitment']:
        _fail(f'anchor {index} misstates the next-key commitment that was in force')
    if commitment is not None:
        if next_key_digest(*new_ids) != commitment:
            _fail(f'anchor {index} rotates to keys the previous key period did not commit to')
    elif keys['mode'] == 'recovery':
        _fail(f'anchor {index} is a recovery rotation, but no next-key commitment was in force')
    following = _epoch(keys['ed'], keys['pq'], slh=keys['slh'])
    following['used'] = epoch['used'] | following['used']
    for name in ('key_ids', 'pq_key_ids', 'slh_key_ids'):
        following[name] = epoch[name] + following[name]
    following['rotated_at'] = epoch['rotated_at'] + [index]
    following['uncommitted'] = epoch['uncommitted'] + ([index] if commitment is None else [])
    following['replacements'], following['now'] = epoch['replacements'], epoch['now']
    for entry in epoch['replacements']:
        if entry['seq'] == epoch['replaced_at']:
            entry['used_at'] = index  # this rotation installed the replacement kit's keys
    if pending is not None:  # the old kit was used after all: the replacement is void
        pending['entry'].update(status='void', voided_at=index)
    return following


def _settle(epoch: dict[str, Any], anchor: Any, index: Any) -> None:
    """Before an anchor: a pending kit replacement takes effect if the anchor is dated
    from its effective_at on. This computer's clock must have reached effective_at too
    (within an hour): otherwise whoever holds the keys in force could date anchors
    ahead and skip the waiting period, which is what gives the owner time to act."""
    pending = epoch['pending']
    if pending is None:
        return
    created = anchor.get('created_at') if isinstance(anchor, dict) else None
    if not isinstance(created, str) or not _TS.match(created):
        _fail(f'anchor {index} has malformed created_at')
    if created < pending['effective_at']:
        return
    if epoch['now'] + KIT_REPLACEMENT_CLOCK_SKEW < pending['effective']:
        _fail(f'anchor {index} is dated after the waiting period of the kit replacement at anchor '
              f'{pending["seq"]} (until {pending["effective_at"]}), which by this computer\'s clock '
              'has not passed yet')
    epoch['commitment'], epoch['known'], epoch['replaced_at'] = pending['digest'], True, pending['seq']
    pending['entry']['status'] = 'effective'
    epoch['pending'] = None


def _pend(epoch: dict[str, Any], replacement: dict[str, Any], seq: int) -> None:
    """Record a kit replacement made at anchor `seq` as pending. Where the commitment in
    force cannot be seen (a proof that starts inside the waiting period), the
    replacement names it."""
    if not epoch['known']:
        epoch['commitment'], epoch['known'] = replacement['replaces'], True
    entry = {'seq': seq, 'replaces': replacement['replaces'], 'next_key_digest': replacement['digest'],
             'effective_at': replacement['effective_at'], 'status': 'pending'}
    epoch['replacements'].append(entry)
    epoch['pending'] = {'seq': seq, 'replaces': replacement['replaces'], 'digest': replacement['digest'],
                        'effective_at': replacement['effective_at'],
                        'effective': replacement['effective'], 'entry': entry}


def _replacement_warnings(epoch: dict[str, Any]) -> list[str]:
    """What each kit replacement means for whoever relies on the record."""
    warnings = []
    for entry in epoch['replacements']:
        if entry['status'] == 'pending':
            warnings.append(f'anchor {entry["seq"]} replaces the committed next keys (a lost kit) from '
                            f'{entry["effective_at"]} on. Until then the kit committed before it can '
                            'still rotate the keys, which voids the replacement. If the owner did not '
                            'make it, the keys in force were stolen: rotate with that kit before then.')
        elif entry['status'] == 'effective':
            warnings.append(f'anchor {entry["seq"]} replaced the committed next keys (a lost kit), in '
                            f'effect since {entry["effective_at"]}: the kit committed before it no '
                            'longer controls key rotation'
                            + (f'; the key rotation at anchor {entry["used_at"]} installed the new '
                               'kit\'s keys.' if 'used_at' in entry else '.'))
        else:
            warnings.append(f'the replacement of the committed next keys at anchor {entry["seq"]} is '
                            f'void: the key rotation at anchor {entry["voided_at"]} used the kit '
                            'committed before it.')
    return warnings


def _rotation_warnings(epoch: dict[str, Any], pin_key_id: str | None,
                       pin_pq_key_id: str | None, pin_slh_key_id: str | None = None) -> list[str]:
    """Warnings about rotations: those made without a commitment, and pins of retired keys."""
    warnings = []
    if epoch['uncommitted']:
        warnings.append(f'key rotations at anchors {epoch["uncommitted"]} were not committed to in '
                        'advance: they are authorised only by the signatures of the keys they '
                        'replaced, so they cannot be told apart from a rotation by someone who had '
                        'stolen those keys.')
    rotated = epoch['rotated_at']
    for pin, ids in ((pin_key_id, epoch['key_ids']), (pin_pq_key_id, epoch['pq_key_ids']),
                     (pin_slh_key_id, epoch['slh_key_ids'])):
        if pin is not None and pin in ids[:-1]:
            # SLH-DSA keys start with the first v6 key period, so count back from the newest.
            retired = rotated[len(rotated) - (len(ids) - 1) + ids.index(pin)]
            warnings.append(f'pinned key {pin} was retired by the key rotation at anchor {retired}. '
                            'Anyone who obtained it later could sign a fork from before that anchor: '
                            'pin the current key, or an anchor from after the rotation.')
    return warnings


def _advance_epoch(anchor: dict[str, Any], index: int, epoch: dict[str, Any], hybrid: bool) -> None:
    """After a verified anchor: the first committing anchor of a key period fixes its
    next-key commitment, and every later anchor of the period must repeat it unchanged.
    A v6 anchor without one shows only that its ledger had made no commitment YET: a
    later anchor of the same key period may make one, so it leaves an unknown
    commitment unknown."""
    if anchor.get('schema') in COMMITTING_SCHEMAS:
        digest = anchor['next_key_digest']
        replacement = _kit_replacement(anchor, index)
        pending = epoch['pending']
        if replacement is not None and replacement['original']:
            if pending is not None:
                _fail(f'anchor {index} replaces the next-key commitment while the kit replacement at '
                      f'anchor {pending["seq"]} is pending')
            if epoch['known'] and epoch['commitment'] is None:
                _fail(f'anchor {index} replaces the next-key commitment, but none was in force')
            if epoch['known'] and replacement['replaces'] != epoch['commitment']:
                _fail(f'anchor {index} replaces a next-key commitment that is not the one in force')
            _pend(epoch, replacement, index)
        elif replacement is not None:
            if pending is None and not epoch['known']:
                _pend(epoch, replacement, replacement['replaced_at'])
            elif pending is None or (replacement['replaced_at'], replacement['replaces'],
                                     replacement['effective_at'], replacement['digest']) != \
                    (pending['seq'], pending['replaces'], pending['effective_at'], pending['digest']):
                _fail(f'anchor {index} restates a kit replacement that is not the one pending')
        elif pending is not None:
            _fail(f'anchor {index} drops the kit replacement pending since anchor {pending["seq"]} '
                  f'before it takes effect ({pending["effective_at"]})')
        if digest is None:
            if epoch['commitment'] is not None:
                _fail(f'next-key commitment downgrade at anchor {index}')
        elif epoch['pending'] is not None:
            # While a replacement is pending, anchors commit to its new keys; the
            # commitment in force stays the replaced one until it takes effect.
            if digest != epoch['pending']['digest']:
                _fail(f'next-key commitment changed within a key period at anchor {index}')
        else:
            if epoch['commitment'] is None:
                epoch['commitment'] = digest
            elif digest != epoch['commitment']:
                _fail(f'next-key commitment changed within a key period at anchor {index}')
            epoch['known'] = True
    epoch['hybrid'] = hybrid


def _is_rotation(anchor: Any) -> bool:
    return isinstance(anchor, dict) and anchor.get('schema') in COMMITTING_SCHEMAS and 'rotation' in anchor


def _suite_label(anchor: dict[str, Any]) -> str:
    schema = anchor.get('schema')
    if schema == ANCHOR_SCHEMA_V6:
        return 'Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s'
    return 'Ed25519 + ML-DSA-65' if schema in HYBRID_SCHEMAS else 'Ed25519'


def _check_transition(anchor: Any, index: int, previous: Any) -> None:
    """The downgrade rules between consecutive anchors (`previous` None for the first one)."""
    schema = anchor.get('schema') if isinstance(anchor, dict) else None
    before = previous.get('schema') if isinstance(previous, dict) else None
    if before in HYBRID_SCHEMAS and schema not in HYBRID_SCHEMAS:
        _fail(f'post-quantum downgrade at anchor {index}')
    if before in MERKLE_SCHEMAS and schema not in MERKLE_SCHEMAS:
        _fail(f'merkle commitment downgrade at anchor {index}')
    if _committed(previous) and not _committed(anchor):
        _fail(f'next-key commitment downgrade at anchor {index}')
    if before == ANCHOR_SCHEMA_V6 and schema != ANCHOR_SCHEMA_V6:
        _fail(f'signature suite downgrade at anchor {index}')
    if schema == ANCHOR_SCHEMA_V6 and before in HYBRID_SCHEMAS and before != ANCHOR_SCHEMA_V6 \
            and not _is_rotation(anchor):
        _fail(f'anchor {index} changes to rf.anchor.v6 without a key rotation')


def _survey_anchors(anchors: Iterable[dict[str, Any]]) -> tuple[set[int], tuple[int, dict[str, Any]] | None]:
    """What has to be known of the anchors before the ledger and the anchors are checked: every
    ledger_count they name, and the first key rotation, as (its place, the anchor), if any."""
    counts: set[int] = set()
    rotation = None
    for index, anchor in enumerate(anchors, 1):
        if index > MAX_ANCHORS:
            _fail(f'bundle has more than {MAX_ANCHORS} anchors')
        if _is_int(anchor.get('ledger_count')):
            counts.add(anchor['ledger_count'])
        if rotation is None and _is_rotation(anchor):
            rotation = (index, anchor)
    return counts, rotation


def _verify_anchors(anchors: Iterable[dict[str, Any]], first_rotation: tuple[int, dict[str, Any]] | None,
                    states: dict[int, tuple[str, str]], total: int,
                    public_key: Ed25519PublicKey, key_id: str,
                    pq: tuple[Any, str] | None = None,
                    slh: tuple[Any, str] | None = None,
                    now: _dt.datetime | None = None) -> dict[str, Any]:
    """Verify the anchor chain against the ledger of `total` entries, whose head and Merkle root
    after each number of entries an anchor names are in `states`. The bundle's keys are the
    CURRENT keys: with rotations, the first key period's keys come from the first rotation
    (which carries them) and every rotation must follow from the period before; the last
    period must be the bundle's. `now` is the clock kit replacements' waiting periods are
    held to (default: this computer's)."""
    if first_rotation is not None:
        start = _rotation(first_rotation[1], first_rotation[0])
        epoch = _epoch(start['prev_ed'], start['prev_pq'], slh=start['prev_slh'])
    else:
        epoch = _epoch((public_key, key_id), pq, slh=slh)
    if now is not None:
        epoch['now'] = now
    previous_hash = ZERO_HASH
    previous_count = 0
    previous_ts = ''
    legacy_count = 0
    pq_count = 0
    pq_through = 0
    merkle_count = 0
    merkle_through = 0
    slh_count = 0
    slh_through = 0
    rotations = 0
    suites: list[dict[str, Any]] = []
    hashes: list[str] = []
    counts: list[int] = []
    previous: Any = None
    for index, anchor in enumerate(anchors, 1):
        _check_transition(anchor, index, previous)
        _settle(epoch, anchor, index)
        if _is_rotation(anchor):
            if index == 1:
                _fail('anchor 1 cannot rotate keys: there are no previous keys')
            epoch = _link_rotation(_rotation(anchor, index), index, epoch)
            rotations += 1
        legacy, hybrid, merkle = _check_anchor(
            anchor, index, epoch['ed'][0], epoch['ed'][1], epoch['pq'],
            chain=(previous_hash, previous_count, previous_ts), slh=epoch['slh'])
        _advance_epoch(anchor, index, epoch, hybrid)
        count, created = anchor['ledger_count'], anchor['created_at']
        legacy_count += legacy
        if count > total:
            _fail(f'ledger shorter than anchor {index}')
        if count not in states:  # not what _survey_anchors read
            _fail('the bundle changed while it was being checked')
        ledger_head, merkle_root = states[count]
        if not hmac.compare_digest(ledger_head, anchor['ledger_head']):
            _fail(f'anchor {index} ledger_head does not match ledger entry {count}')
        if hybrid:
            pq_count += 1
            pq_through = count
        if merkle:
            merkle_count += 1
            merkle_through = count
            if not hmac.compare_digest(merkle_root, anchor['merkle_root']):
                _fail(f'merkle root mismatch at anchor {index}')
        if anchor['schema'] == ANCHOR_SCHEMA_V6:
            slh_count += 1
            slh_through = count
        label = _suite_label(anchor)
        if suites and suites[-1]['algorithms'] == label:
            suites[-1]['to_anchor'] = index
        else:
            suites.append({'from_anchor': index, 'to_anchor': index, 'algorithms': label})
        hashes.append(anchor['anchor_hash'])
        counts.append(count)
        previous_hash = anchor['anchor_hash']
        previous_count = count
        previous_ts = created
        previous = anchor
    bundle_ids = (key_id, pq[1] if pq else None, slh[1] if slh else None)
    if rotations and _ids(epoch) != bundle_ids:
        _fail('the bundle keys are not the keys of the newest key period')
    return {'hashes': hashes, 'counts': counts, 'newest': previous,
            'legacy': legacy_count, 'pq_anchors': pq_count, 'pq_through': pq_through,
            'merkle_anchors': merkle_count, 'merkle_through': merkle_through,
            'slh_anchors': slh_count, 'slh_through': slh_through, 'suites': suites,
            'rotations': rotations, 'key_ids': epoch['key_ids'], 'pq_key_ids': epoch['pq_key_ids'],
            'slh_key_ids': epoch['slh_key_ids'],
            'next_key_committed': epoch['commitment'] is not None, 'epoch': epoch}


_WITNESS_MODULE: Any = None


def _witness_module() -> Any:
    """verifier/rf_witness.py, loaded from beside this file (never from sys.path)."""
    global _WITNESS_MODULE
    if _WITNESS_MODULE is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rf_witness.py')
        if not os.path.isfile(path):
            _fail('checking a witnessed checkpoint needs verifier/rf_witness.py next to rf_verify.py')
        spec = importlib.util.spec_from_file_location('rf_verify_witness', path)
        if spec is None or spec.loader is None:
            _fail('verifier/rf_witness.py is not a Python module')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _WITNESS_MODULE = module
    return _WITNESS_MODULE


def parse_witness_keys(texts: Sequence[str]) -> list[dict[str, Any]]:
    """--witness verifier keys, ML-DSA-44 (0x06) or Ed25519 cosignature/v1 (0x04), checked.
    One witness may be named with one key of each type; a key type named twice fails."""
    module = _witness_module()
    keys: list[dict[str, Any]] = []
    for text in texts:
        try:
            key = module.parse_vkey(text, module.COSIGNER_ALGORITHMS)
        except ValueError as exc:
            _fail(f'--witness: {exc}')
        if any(item['name'] == key['name'] and item['algorithm'] == key['algorithm'] for item in keys):
            _fail(f'--witness names {key["name"]} twice with an {key["algorithm_name"]} key')
        keys.append(key)
    return keys


def _check_checkpoint(note: bytes, anchor_hashes: list[str], log_raw: bytes | None,
                      witnesses: Sequence[dict[str, Any]], quorum: int, now: int,
                      max_age: int | None, post_quantum_only: bool = False) -> dict[str, Any]:
    if not anchor_hashes:
        _fail('witnessed checkpoint: the bundle has no anchors for it to cover')
    try:
        checked: dict[str, Any] = _witness_module().verify_rightsframes_checkpoint(
            note, anchor_hashes, log_public_raw=log_raw,
            witnesses=witnesses, quorum=quorum, now=now, max_age=max_age,
            post_quantum_only=post_quantum_only)
    except ValueError as exc:
        _fail(f'witnessed checkpoint: {exc}')
    return checked


def _utc(timestamp: int) -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(timestamp))


def verify_bundle(path: str, pin_key_id: str | None = None,
                  pin_anchors: Sequence[tuple[int, str]] = (),
                  min_anchors: int = 0,
                  pin_pq_key_id: str | None = None,
                  require_pq: bool = False,
                  require_full_pin: bool = False,
                  witnesses: Sequence[str] = (),
                  witness_quorum: int | None = None,
                  checkpoint: bytes | None = None,
                  require_witnessed_head: bool = False,
                  witness_max_age_hours: float | None = None,
                  now: int | None = None,
                  pin_slh_key_id: str | None = None,
                  require_slh: bool = False,
                  witness_pq_only: bool = False,
                  max_member_bytes: int | None = None,
                  disclosures: Sequence[str] = ()) -> dict[str, Any]:
    """Check a bundle and say what it proves, or raise VerificationError.

    `path` names the bundle, or is a file opened for reading bytes. The ledger and the anchors
    are read as streams: the memory this takes does not grow with the ledger, and by some 200
    bytes per anchor. `max_member_bytes` is the largest ledger.jsonl or anchors.jsonl to read
    (default MAX_MEMBER_BYTES). `disclosures` names rf.disclosure.v1 files.
    """
    # What the caller asked for, before any reading: a large bundle takes minutes.
    keys = parse_witness_keys(witnesses) if witnesses else []
    named = list(dict.fromkeys(key['name'] for key in keys))
    counted = [name for name in named if not witness_pq_only
               or any(k['name'] == name and k['post_quantum'] for k in keys)]
    if witness_quorum is not None and not (keys and 1 <= witness_quorum <= len(counted)):
        _fail('--witness-quorum must be between 1 and the number of witnesses named with --witness'
              + (' that have an ML-DSA-44 key (--witness-pq-only)' if witness_pq_only else ''))
    if (witness_max_age_hours is not None or require_witnessed_head or witness_pq_only) and not keys:
        _fail('--witness-max-age, --witness-pq-only and --require-witnessed-head need at least one --witness')
    if witness_pq_only and not counted:
        _fail('--witness-pq-only: none of the --witness keys is an ML-DSA-44 key (type 0x06)')
    if witness_max_age_hours is not None and not (isinstance(witness_max_age_hours, (int, float))
                                                  and 0 < witness_max_age_hours < 1e6):
        _fail('--witness-max-age must be a positive number of hours')
    if require_full_pin and not pin_anchors:
        _fail('--require-full-pin needs at least one --pin-anchor')
    current = int(time.time()) if now is None else now
    disclosed = _read_disclosures(disclosures)

    try:
        opened = contextlib.nullcontext(path) if hasattr(path, 'read') else open(path, 'rb')
    except Exception as exc:
        _fail(f'cannot read bundle: {type(exc).__name__}: {exc}')
    with opened as handle:
        bundle = _Bundle(handle, MAX_MEMBER_BYTES if max_member_bytes is None else max_member_bytes)
        manifest = _verify_manifest(bundle)
        public_key, key_id = _load_public_key(bundle.read('signing_key.pub.pem'))
        pq = _load_pq_public_key(bundle.read(PQ_MEMBER)) if PQ_MEMBER in bundle else \
            _load_pq_public_key(bundle.read(PQ87_MEMBER), 'mldsa87') if PQ87_MEMBER in bundle else None
        slh = _load_slh_public_key(bundle.read(SLH_MEMBER)) if SLH_MEMBER in bundle else None
        embedded = bundle.read(CHECKPOINT_MEMBER) if CHECKPOINT_MEMBER in bundle else None
        checkpoint_pem = bundle.read(CHECKPOINT_KEY_MEMBER) if CHECKPOINT_KEY_MEMBER in bundle else None
        note = checkpoint if checkpoint is not None else embedded
        if keys and note is None:
            _fail('--witness given, but the bundle carries no witnessed checkpoint (rf.evidence.v3); '
                  'pass --checkpoint FILE')
        states_at, first_rotation = _survey_anchors(bundle.objects('anchors.jsonl', 'anchors'))
        total, states, head = _verify_ledger(bundle.objects('ledger.jsonl', 'ledger'), states_at, disclosed)
        stats = _verify_anchors(bundle.objects('anchors.jsonl', 'anchors'), first_rotation, states,
                                total, public_key, key_id, pq, slh,
                                now=_dt.datetime.fromtimestamp(current, _dt.timezone.utc))
    # The hash of each anchor and the number of entries it covers, in order, and the newest anchor.
    hashes, counts, newest = stats['hashes'], stats['counts'], stats['newest'] or {}

    if manifest.get('ledger_count') != total or manifest.get('ledger_head') != head:
        _fail('manifest ledger summary does not match ledger')
    if manifest.get('anchor_count') != len(hashes) or manifest.get('key_id') != key_id:
        _fail('manifest anchor/key summary does not match bundle')
    if manifest.get('pq_key_id') != (pq[1] if pq else None):
        _fail('manifest post-quantum key summary does not match bundle')
    if manifest.get('slh_key_id') != (slh[1] if slh else None):
        _fail('manifest SLH-DSA key summary does not match bundle')

    # Witnessed checkpoint (rf.evidence.v3, or --checkpoint): checked against the anchors.
    log_raw = None
    if checkpoint_pem is not None:
        checkpoint_key, checkpoint_key_id = _load_public_key(checkpoint_pem)
        log_raw = checkpoint_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if manifest.get('checkpoint_key_id') != checkpoint_key_id:
            _fail('manifest checkpoint key summary does not match bundle')
    elif 'checkpoint_key_id' in manifest or 'checkpoint_size' in manifest:
        _fail('manifest names a witnessed checkpoint the bundle does not carry')
    checked = None
    if embedded is not None:
        checked = _check_checkpoint(embedded, hashes, log_raw, (), 0, current, None)
        if manifest.get('checkpoint_size') != checked['size']:
            _fail('manifest checkpoint size does not match the checkpoint')
    quorum = 0
    if keys:
        quorum = len(counted) if witness_quorum is None else witness_quorum
        max_age = None if witness_max_age_hours is None else int(witness_max_age_hours * 3600)
        checked = _check_checkpoint(note or b'', hashes, log_raw, keys, quorum, current, max_age, witness_pq_only)
        if require_witnessed_head and checked['size'] != len(hashes):
            _fail(f'the witnessed checkpoint covers anchors 1..{checked["size"]} of {len(hashes)} '
                  '(--require-witnessed-head)')
    elif checkpoint is not None:
        checked = _check_checkpoint(checkpoint, hashes, log_raw, (), 0, current, None)
    witnessed_through = counts[checked['size'] - 1] if checked else 0

    # A key pin may name the keys of any key period: each rotation was authorised by the
    # period before it (and committed to, when a commitment was in force), and every
    # anchor hash-chains to its predecessors.
    trust = 'internal_only'
    if pin_key_id is not None:
        if pin_key_id not in stats['key_ids']:
            _fail(f'bundle key {key_id} does not match pinned key {pin_key_id}'
                  + (' (nor does any earlier key of this ledger)' if stats['rotations'] else ''))
        trust = 'key_pinned'
    if pin_pq_key_id is not None:
        if pq is None:
            _fail('post-quantum key pin supplied but the bundle has no ML-DSA key')
        if pin_pq_key_id not in stats['pq_key_ids']:
            _fail(f'bundle post-quantum key {pq[1]} does not match pinned key {pin_pq_key_id}'
                  + (' (nor does any earlier key of this ledger)' if stats['rotations'] else ''))
    if pin_slh_key_id is not None:
        if slh is None:
            _fail('SLH-DSA key pin supplied but the bundle has no SLH-DSA key')
        if pin_slh_key_id not in stats['slh_key_ids']:
            _fail(f'bundle SLH-DSA key {slh[1]} does not match pinned key {pin_slh_key_id}'
                  + (' (nor does any earlier key of this ledger)' if stats['rotations'] else ''))
    if require_pq and newest.get('schema') not in HYBRID_SCHEMAS:
        _fail('newest anchor carries no post-quantum signature (--require-pq)')
    if require_slh and newest.get('schema') != ANCHOR_SCHEMA_V6:
        _fail('newest anchor carries no SLH-DSA signature (--require-slh-dsa)')
    if len(hashes) < min_anchors:
        _fail(f'bundle has {len(hashes)} anchors, fewer than required {min_anchors}')
    for seq, expected in pin_anchors:
        if seq < 1 or seq > len(hashes):
            _fail(f'pinned anchor {seq} is missing from bundle ({len(hashes)} anchors)')
        if hashes[seq - 1] != expected:
            _fail(f'pinned anchor {seq} hash mismatch')
    pinned_through = max((counts[seq - 1] for seq, _ in pin_anchors), default=0)
    beyond_pin = total - pinned_through if pin_anchors else None
    if require_full_pin and beyond_pin:
        _fail(f'{beyond_pin} entries after pinned anchor coverage (entry {pinned_through})')
    if pin_anchors:
        trust = 'anchor_pinned'
    if keys:
        trust = 'witnessed'

    anchored = counts[-1] if counts else 0
    unanchored = total - anchored
    # A disclosure is asked about for that one entry: what the caller holds has to reach it.
    held = max(pinned_through, witnessed_through if keys else 0) if pin_anchors or keys else anchored
    for entry_id in sorted(disclosed):
        if entry_id > total:
            _fail(f'{disclosed[entry_id][0]["what"]}: the bundle has no entry {entry_id}')
        if entry_id > held:
            _fail(f'{disclosed[entry_id][0]["what"]}: entry {entry_id} is not covered by '
                  + ('what you pinned' if pin_anchors or keys else 'any anchor') + f' (entries 1..{held})')
    warnings: list[str] = []
    if trust == 'witnessed':
        if total - witnessed_through:
            warnings.append(f'{total - witnessed_through} entries after entry {witnessed_through} are '
                            'not covered by the witnessed checkpoint. Have the newest anchor witnessed.')
    elif trust != 'anchor_pinned':
        warnings.append('No externally held anchor pin supplied: an attacker with the operator data '
                        'directory can regenerate a consistent bundle. Pin an anchor hash.')
    elif beyond_pin:
        warnings.append(f'{beyond_pin} entries after entry {pinned_through} are covered only by the '
                        'operator key, not by an external pin. Pin the newest anchor.')
    if not hashes:
        warnings.append('Bundle has no anchors: the ledger prefix carries no signature.')
    if unanchored:
        warnings.append(f'{unanchored} trailing entries are not covered by any anchor.')
    if stats['legacy']:
        warnings.append(f'{stats["legacy"]} legacy anchors use the pre-v2 hash encoding.')
    warnings.extend(_rotation_warnings(stats['epoch'], pin_key_id, pin_pq_key_id, pin_slh_key_id))
    warnings.extend(_replacement_warnings(stats['epoch']))
    if checked and not keys:
        warnings.append('The bundle carries a witnessed checkpoint, but no --witness key was given, so '
                        'its cosignatures were not checked. Name the witnesses you trust with '
                        '--witness VKEY.')
    if hashes and not stats['pq_anchors']:
        warnings.append('No post-quantum anchor signatures: anchors rely on Ed25519 alone.')
    elif stats['pq_anchors'] and stats['pq_through'] < total:
        warnings.append(f'{total - stats["pq_through"]} entries are not yet covered by a '
                        'post-quantum anchor signature.')
    if stats['slh_anchors'] and stats['slh_through'] < total:
        warnings.append(f'{total - stats["slh_through"]} entries are not yet covered by an '
                        'SLH-DSA anchor signature.')
    report = {'status': 'VERIFIED', 'trust_level': trust, 'ledger_entries': total,
              'ledger_head': head, 'anchors': len(hashes), 'unanchored_entries': unanchored,
              'key_id': key_id, 'post_quantum': 'hybrid' if stats['pq_anchors'] else 'none',
              'pq_anchors': stats['pq_anchors'], 'pq_protected_through_entry': stats['pq_through'],
              'slh_anchors': stats['slh_anchors'],
              'slh_protected_through_entry': stats['slh_through'],
              'signature_suites': stats['suites'],
              'merkle_anchors': stats['merkle_anchors'],
              'merkle_committed_through_entry': stats['merkle_through'],
              'key_rotations': stats['rotations'], 'next_key_committed': stats['next_key_committed'],
              'warnings': warnings}
    if pq is not None:
        report['pq_key_id'] = pq[1]
    if slh is not None:
        report['slh_key_id'] = slh[1]
    if stats['rotations']:
        report['key_ids'] = stats['key_ids']
        report['pq_key_ids'] = stats['pq_key_ids']
        if stats['slh_key_ids']:
            report['slh_key_ids'] = stats['slh_key_ids']
        report['key_rotation_anchors'] = stats['epoch']['rotated_at']
    if stats['epoch']['replacements']:
        report['kit_replacements'] = [dict(entry) for entry in stats['epoch']['replacements']]
    if pin_anchors:
        report['pinned_through_entry'] = pinned_through
        report['entries_beyond_pin'] = beyond_pin
    if checked:
        report['checkpoint_origin'] = checked['origin']
        report['checkpoint_size'] = checked['size']
        if 'log_vkey' in checked:
            report['checkpoint_log_key'] = checked['log_vkey']
        if checked['untrusted_cosigners']:
            report['checkpoint_unchecked_cosigners'] = checked['untrusted_cosigners']
    if disclosed:
        report['disclosed_entries'] = sorted(disclosed)
    if keys and checked:
        report['witness_quorum'] = quorum
        report['witness_cosigners'] = [{'name': item['name'], 'cosigned_at': _utc(item['timestamp']),
                                        'algorithms': item['algorithms'],
                                        'post_quantum': item['post_quantum']}
                                       for item in checked['cosigners']]
        report['witness_pq_only'] = witness_pq_only
        report['witnessed_through_anchor'] = checked['size']
        report['witnessed_through_entry'] = witnessed_through
    return report


def _receipt_key(pem: Any, loader: Callable[[bytes], tuple[Any, str]], what: str) -> tuple[Any, str]:
    if not isinstance(pem, str) or len(pem) > 65536:
        _fail(f'receipt {what} is malformed')
    try:
        data = pem.encode('ascii')
    except UnicodeEncodeError:
        _fail(f'receipt {what} is not ASCII PEM')
    return loader(data)


def _document_keys(document: dict[str, Any], anchor: dict[str, Any],
                   what: str) -> tuple[tuple[Any, str], tuple[Any, str], tuple[Any, str] | None]:
    """The Ed25519, ML-DSA and SLH-DSA (rf.anchor.v6 only) keys a receipt or consistency
    proof carries for `anchor`: ML-DSA-87 + SLH-DSA for a v6 anchor, ML-DSA-65 before."""
    v6 = anchor.get('schema') == ANCHOR_SCHEMA_V6
    level = 'mldsa87' if v6 else 'mldsa65'
    ed = _receipt_key(document['signing_key_pem'], _load_public_key, 'Ed25519 key')
    pq = _receipt_key(document['pq_signing_key_pem'], lambda pem: _load_pq_public_key(pem, level),
                      f'{MLDSA_LEVELS[level][0]} key')
    if v6 != (SLH_KEY_FIELD in document):
        _fail(f'{what} anchor is rf.anchor.v6 but the {what} has no SLH-DSA key' if v6 else
              f'{what} carries an SLH-DSA key but its anchor is not rf.anchor.v6')
    slh = _receipt_key(document[SLH_KEY_FIELD], _load_slh_public_key, 'SLH-DSA key') if v6 else None
    return ed, pq, slh


def _read_document(path: str, what: str, limit: int = MAX_RECEIPT_BYTES) -> Any:
    """Read one size-limited, strictly parsed JSON document (a receipt, a consistency proof or
    a disclosure)."""
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(limit + 1)
    except OSError as exc:
        _fail(f'cannot read {what}: {exc}')
    if len(raw) > limit:
        _fail(f'{what} exceeds size limit')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        _fail(f'{what} is not UTF-8')
    return _loads(text)


def verify_receipt(path: str, pin_key_id: str | None = None,
                   pin_anchors: Sequence[tuple[int, str]] = (),
                   pin_pq_key_id: str | None = None,
                   pin_slh_key_id: str | None = None,
                   require_slh: bool = False,
                   disclosures: Sequence[str] = ()) -> dict[str, Any]:
    """Verify an rf.receipt.v1 single-entry inclusion receipt offline.

    Proves that one entry, exactly as shown, is entry `id` of the ledger whose first
    `tree_size` entries are committed to by a hybrid-signed rf.anchor.v4, v5 or v6 Merkle
    root, without disclosing any other entry. Trust levels match bundle verification; the
    receipt is anchor_pinned only when a --pin-anchor names its anchor's seq and hash. A
    receipt carries the keys that signed its anchor (for a v6 anchor, its SLH-DSA key in
    slh_signing_key_pem too); to connect them to a pin of an earlier key period, verify
    the bundle or a consistency proof across the rotation. `disclosures` names rf.disclosure.v1
    files, all for the entry of the receipt.
    """
    disclosed = _read_disclosures(disclosures)
    receipt = _read_document(path, 'receipt')
    if not isinstance(receipt, dict) or not RECEIPT_KEYS <= set(receipt) <= RECEIPT_KEYS | {SLH_KEY_FIELD}:
        _fail('receipt has unexpected fields')
    if receipt['schema'] != RECEIPT_SCHEMA:
        _fail(f'unsupported receipt schema {receipt["schema"]!r}')
    anchor = receipt['anchor']
    if not isinstance(anchor, dict):
        _fail('receipt anchor is not an object')
    if anchor.get('schema') not in MERKLE_SCHEMAS:
        _fail('receipt anchor is not a hybrid Merkle anchor (rf.anchor.v4, v5 or v6)')
    (public_key, key_id), pq, slh = _document_keys(receipt, anchor, 'receipt')

    entry = receipt['entry']
    if not isinstance(entry, dict):
        _fail('receipt entry is not an object')
    entry_id = entry.get('id')
    if not _is_int(entry_id) or entry_id < 1:
        _fail('receipt entry has an invalid id')
    if set(entry) != LEDGER_KEYS:
        _fail('receipt entry has unexpected fields')
    payload = _check_entry(entry, entry_id)
    for other in sorted(set(disclosed) - {entry_id}):
        _fail(f'{disclosed[other][0]["what"]} is for entry {other}, the receipt for entry {entry_id}')
    _check_disclosures(disclosed.get(entry_id, ()), entry, payload)

    seq = anchor.get('seq')
    _check_anchor(anchor, seq if _is_int(seq) else 0, public_key, key_id, pq, where='receipt', slh=slh)

    size, leaf_index, path_items = receipt['tree_size'], receipt['leaf_index'], receipt['inclusion_path']
    if not _is_int(size) or size != anchor['ledger_count']:
        _fail('receipt tree_size does not match the anchored ledger_count')
    if not _is_int(leaf_index) or leaf_index != entry_id - 1:
        _fail('receipt leaf_index does not match the entry id')
    if entry_id > size:
        _fail('receipt entry lies beyond the anchored tree')
    if not isinstance(path_items, list):
        _fail('receipt inclusion_path is not a list')
    root = _root_from_path(entry['entry_hash'], leaf_index, size, path_items)
    if not hmac.compare_digest(root, anchor['merkle_root']):
        _fail('receipt inclusion proof does not reach the signed merkle_root')
    if entry_id == size and not hmac.compare_digest(entry['entry_hash'], anchor['ledger_head']):
        _fail('receipt entry is the anchored head but differs from ledger_head')

    trust = 'internal_only'
    if pin_key_id is not None:
        if pin_key_id != key_id:
            _fail(f'receipt key {key_id} does not match pinned key {pin_key_id}')
        trust = 'key_pinned'
    if pin_pq_key_id is not None and pin_pq_key_id != pq[1]:
        _fail(f'receipt post-quantum key {pq[1]} does not match pinned key {pin_pq_key_id}')
    if pin_slh_key_id is not None and (slh is None or pin_slh_key_id != slh[1]):
        _fail(f'receipt SLH-DSA key {slh[1] if slh else None} does not match pinned key {pin_slh_key_id}')
    if require_slh and slh is None:
        _fail('receipt anchor carries no SLH-DSA signature (--require-slh-dsa)')
    warnings: list[str] = []
    if pin_anchors:
        matching = [digest for pin_seq, digest in pin_anchors if pin_seq == anchor['seq']]
        if not matching:
            _fail(f'no --pin-anchor for receipt anchor {anchor["seq"]}; export the receipt '
                  'against an anchor you hold a pin for (--anchor-seq)')
        if any(digest != anchor['anchor_hash'] for digest in matching):
            _fail(f'pinned anchor {anchor["seq"]} hash mismatch')
        trust = 'anchor_pinned'
        ignored = sorted({pin_seq for pin_seq, _ in pin_anchors if pin_seq != anchor['seq']})
        if ignored:
            warnings.append(f'pins for anchors {ignored} do not apply to this receipt and were not checked.')
    else:
        warnings.append('No externally held anchor pin supplied: anyone holding the operator keys '
                        'can produce a consistent receipt. Pin the anchor hash.')
    replacement = _kit_replacement(anchor, anchor['seq'])
    if replacement is not None:
        warnings.append(f'anchor {anchor["seq"]} was signed while a replacement of the committed next '
                        f'keys, made at anchor {replacement["replaced_at"]}, was pending until '
                        f'{replacement["effective_at"]}: verify the bundle, or the consistency proofs '
                        'of the record, to see how it ended.')
    report = {'status': 'VERIFIED', 'type': RECEIPT_SCHEMA, 'trust_level': trust,
              'entry_id': entry_id, 'entry_hash': entry['entry_hash'], 'entry_type': entry['entry_type'],
              'anchor_seq': anchor['seq'], 'anchor_hash': anchor['anchor_hash'], 'tree_size': size,
              'merkle_root': anchor['merkle_root'], 'key_id': key_id, 'pq_key_id': pq[1],
              'post_quantum': 'hybrid', 'signature_suite': _suite_label(anchor), 'warnings': warnings}
    if slh is not None:
        report['slh_key_id'] = slh[1]
    if disclosed:
        report['disclosed_entries'] = sorted(disclosed)
    if replacement is not None:
        report['kit_replacement'] = {key: replacement[key] for key in ('replaced_at', 'replaces',
                                                                         'effective_at')}
    return report


def verify_consistency(path: str, pin_key_id: str | None = None,
                       pin_anchors: Sequence[tuple[int, str]] = (),
                       pin_pq_key_id: str | None = None,
                       pin_slh_key_id: str | None = None,
                       require_slh: bool = False,
                       now: int | None = None) -> dict[str, Any]:
    """Verify an rf.consistency.v1 append-only proof between two anchors offline.

    Proves that the ledger of `second_anchor` is the ledger of `first_anchor` with
    entries appended: every entry the first anchor covered is still there, unchanged
    and in the same position. Both anchors must be hybrid-signed Merkle anchors
    (rf.anchor.v4, v5 or v6), and the RFC 9162 consistency path must reproduce BOTH
    signed Merkle roots. No ledger entry is needed or disclosed. The proof's keys signed the
    first anchor; if the keys were rotated in between, `rotations` holds every rotation
    anchor after the first anchor and before the second, and each must follow from the
    key period before it (as in a bundle), ending in the keys that signed the second.
    Likewise `kit_replacements` holds every anchor in between that makes a kit
    replacement (and so changes the commitment pending); the anchors around them show
    whether one is pending. `now` (seconds since 1970, default: this computer's clock) is
    the time replacements' waiting periods are held to.

    The proof is anchor_pinned only when a --pin-anchor names one of its two anchors
    (normally the first, held since the last review); every pin naming either anchor
    must match. The report's next_pin is the second anchor, to hold from now on.
    """
    proof = _read_document(path, 'consistency proof')
    if not isinstance(proof, dict) or not CONSISTENCY_KEYS <= set(proof) <= \
            CONSISTENCY_KEYS | CONSISTENCY_OPTIONAL:
        _fail('consistency proof has unexpected fields')
    if proof['schema'] != CONSISTENCY_SCHEMA:
        _fail(f'unsupported consistency proof schema {proof["schema"]!r}')
    rotations = proof.get('rotations', None)
    if 'rotations' in proof and (not isinstance(rotations, list) or not rotations
                                 or len(rotations) > MAX_ROTATIONS):
        _fail('consistency proof rotations must be a non-empty list of rotation anchors')
    replacements = proof.get('kit_replacements', None)
    if 'kit_replacements' in proof and (not isinstance(replacements, list) or not replacements
                                        or len(replacements) > MAX_KIT_REPLACEMENTS):
        _fail('consistency proof kit_replacements must be a non-empty list of anchors that make a '
              'kit replacement')

    first, second = proof['first_anchor'], proof['second_anchor']
    for name, anchor in (('first', first), ('second', second)):
        if not isinstance(anchor, dict):
            _fail(f'consistency proof {name}_anchor is not an object')
        if anchor.get('schema') not in MERKLE_SCHEMAS:
            _fail(f'consistency proof {name}_anchor is not a hybrid Merkle anchor '
                  '(rf.anchor.v4, v5 or v6)')
    (public_key, key_id), pq, slh = _document_keys(proof, first, 'consistency proof')
    seq = first.get('seq')
    _check_anchor(first, seq if _is_int(seq) else 0, public_key, key_id, pq,
                  where='consistency proof', slh=slh)

    # Walk the key periods from the first anchor's keys to the second anchor's. A v4
    # first anchor leaves the commitment in force unknown until a v5 anchor shows it.
    # The anchors are not consecutive, but every downgrade rule is transitive, and
    # the keys (and so the suite) change only at the rotations listed in between.
    epoch = _epoch((public_key, key_id), pq, known=False, slh=slh)
    if now is not None:
        epoch['now'] = _dt.datetime.fromtimestamp(now, _dt.timezone.utc)
    if _is_rotation(first):
        start = _rotation(first, first['seq'])
        epoch['used'].update(start[k][1] for k in ('prev_ed', 'prev_pq', 'prev_slh') if start[k])
    _advance_epoch(first, first['seq'], epoch, True)
    # The rotations and the replacements in between, each list in order, walked by seq.
    items: list[tuple[str, dict[str, Any]]] = []
    for what, listed in (('rotation', rotations or []), ('kit replacement', replacements or [])):
        last = 0
        for item in listed:
            if what == 'rotation' and not _is_rotation(item):
                _fail('consistency proof rotations hold an anchor that is not a key rotation')
            if what == 'kit replacement' and (not isinstance(item, dict) or _is_rotation(item)
                                              or not isinstance(item.get(KIT_REPLACEMENT), dict)
                                              or item[KIT_REPLACEMENT].get('replaced_at') != item.get('seq')):
                _fail('consistency proof kit_replacements hold an anchor that does not make a kit '
                      'replacement')
            seq = item.get('seq')
            if not _is_int(seq) or seq <= last:
                _fail(f'consistency proof {what}s are not in order between the two anchors')
            last = seq
            items.append((what, item))
    items.sort(key=lambda pair: pair[1]['seq'])
    after, after_what = first, None
    for what, item in items:
        seq = item['seq']
        if not after['seq'] < seq < (second.get('seq') if _is_int(second.get('seq')) else 0):
            _fail(f'consistency proof {what}s are not in order between the two anchors')
        _settle(epoch, item, seq)
        _check_transition(item, seq, after)
        if what == 'rotation':
            epoch = _link_rotation(_rotation(item, seq), seq, epoch)
        _check_anchor(item, seq, epoch['ed'][0], epoch['ed'][1], epoch['pq'], where='consistency proof',
                      slh=epoch['slh'])
        if item['ledger_count'] < after['ledger_count'] or item['created_at'] < after['created_at']:
            _fail(f'{what} anchor {seq} goes back in ledger size or time')
        if seq == after['seq'] + 1 and not hmac.compare_digest(item['prev_anchor_hash'], after['anchor_hash']):
            _fail(f'{what} anchor {seq} does not chain to anchor {after["seq"]}')
        _advance_epoch(item, seq, epoch, True)
        after, after_what = item, what
    seq = second.get('seq')
    _settle(epoch, second, seq)
    _check_transition(second, seq, after)
    if _is_rotation(second):
        epoch = _link_rotation(_rotation(second, seq if _is_int(seq) else 0), seq, epoch)
    _check_anchor(second, seq if _is_int(seq) else 0, epoch['ed'][0], epoch['ed'][1], epoch['pq'],
                  where='consistency proof', slh=epoch['slh'])
    _advance_epoch(second, second['seq'], epoch, True)
    if after is not first and (second['ledger_count'] < after['ledger_count']
                               or second['created_at'] < after['created_at']):
        _fail(f'second_anchor goes back in ledger size or time from {after_what} anchor {after["seq"]}')
    if after is not first and second['seq'] == after['seq'] + 1 and \
            not hmac.compare_digest(second['prev_anchor_hash'], after['anchor_hash']):
        _fail(f'second_anchor does not chain to the {after_what} anchor before it')

    if first['seq'] >= second['seq']:
        _fail('consistency proof second_anchor is not later than first_anchor')
    first_size, second_size = first['ledger_count'], second['ledger_count']
    if second_size < first_size:
        _fail('ledger count regressed between the two anchors')
    if second['created_at'] < first['created_at']:
        _fail('anchor time regressed between the two anchors')
    if second['seq'] == first['seq'] + 1 and \
            not hmac.compare_digest(second['prev_anchor_hash'], first['anchor_hash']):
        _fail('second_anchor does not chain to first_anchor')

    path_items = proof['consistency_path']
    if not isinstance(path_items, list):
        _fail('consistency_path is not a list')
    first_root, second_root = first['merkle_root'], second['merkle_root']
    if first_size == 0:
        # The empty ledger is a prefix of every ledger; nothing to prove beyond its form.
        if path_items:
            _fail('consistency path must be empty when the first anchor covers no entries')
        if first_root != EMPTY_MERKLE_ROOT or first['ledger_head'] != ZERO_HASH:
            _fail('first_anchor covers no entries but does not sign the empty ledger')
    elif first_size == second_size:
        if path_items:
            _fail('consistency path must be empty when both anchors cover the same entries')
        if not hmac.compare_digest(first_root, second_root) or \
                not hmac.compare_digest(first['ledger_head'], second['ledger_head']):
            _fail('anchors cover the same number of entries but sign different ledgers')
    else:
        computed_first, computed_second = _roots_from_consistency_path(
            first_size, second_size, path_items, first_root)
        if not hmac.compare_digest(computed_first, first_root):
            _fail('consistency proof does not reach the merkle_root signed by first_anchor')
        if not hmac.compare_digest(computed_second, second_root):
            _fail('consistency proof does not reach the merkle_root signed by second_anchor')

    trust = 'internal_only'
    if pin_key_id is not None:
        if pin_key_id not in epoch['key_ids']:
            _fail(f'consistency proof key {key_id} does not match pinned key {pin_key_id}')
        trust = 'key_pinned'
    if pin_pq_key_id is not None and pin_pq_key_id not in epoch['pq_key_ids']:
        _fail(f'consistency proof post-quantum key {pq[1]} does not match pinned key '
              f'{pin_pq_key_id}')
    if pin_slh_key_id is not None and pin_slh_key_id not in epoch['slh_key_ids']:
        _fail(f'consistency proof SLH-DSA key {epoch["slh"][1] if epoch["slh"] else None} does not '
              f'match pinned key {pin_slh_key_id}')
    if require_slh and second['schema'] != ANCHOR_SCHEMA_V6:
        _fail('second_anchor carries no SLH-DSA signature (--require-slh-dsa)')
    warnings: list[str] = []
    pinned: list[int] = []
    if pin_anchors:
        for anchor in (first, second):
            matching = [digest for pin_seq, digest in pin_anchors if pin_seq == anchor['seq']]
            if any(digest != anchor['anchor_hash'] for digest in matching):
                _fail(f'pinned anchor {anchor["seq"]} hash mismatch')
            if matching:
                pinned.append(anchor['seq'])
        if not pinned:
            _fail(f'no --pin-anchor for anchor {first["seq"]} or {second["seq"]}; export the '
                  'proof from an anchor you hold a pin for (--from-seq)')
        trust = 'anchor_pinned'
        ignored = sorted({pin_seq for pin_seq, _ in pin_anchors
                          if pin_seq not in (first['seq'], second['seq'])})
        if ignored:
            warnings.append(f'pins for anchors {ignored} do not apply to this proof and were not checked.')
    else:
        warnings.append('No externally held anchor pin supplied: anyone holding the operator keys '
                        'can produce two consistent anchors. Pin the first anchor hash.')
    warnings.extend(_rotation_warnings(epoch, pin_key_id, pin_pq_key_id, pin_slh_key_id))
    warnings.extend(_replacement_warnings(epoch))
    if epoch['rotated_at'] and not _committed(first):
        why = ('the first anchor predates next-key commitments' if first['schema'] not in COMMITTING_SCHEMAS
               else 'the first anchor was made before its ledger committed to next keys')
        warnings.append(f'{why}, so this proof cannot show which keys the first key period committed '
                        'to; verify the bundle to check every rotation against its commitment.')
    report = {'status': 'VERIFIED', 'type': CONSISTENCY_SCHEMA, 'trust_level': trust,
            'first_anchor_seq': first['seq'], 'first_anchor_hash': first['anchor_hash'],
            'first_tree_size': first_size, 'first_merkle_root': first_root,
            'second_anchor_seq': second['seq'], 'second_anchor_hash': second['anchor_hash'],
            'second_tree_size': second_size, 'second_merkle_root': second_root,
            'appended_entries': second_size - first_size, 'pinned_anchors': pinned,
            'next_pin': f'{second["seq"]}:{second["anchor_hash"]}',
            'key_id': key_id, 'pq_key_id': pq[1], 'post_quantum': 'hybrid', 'warnings': warnings,
            'key_rotations': len(epoch['rotated_at']),
            'second_key_id': epoch['ed'][1], 'second_pq_key_id': epoch['pq'][1],
            'first_signature_suite': _suite_label(first), 'second_signature_suite': _suite_label(second)}
    if slh is not None:
        report['slh_key_id'] = slh[1]
    if epoch['slh'] is not None:
        report['second_slh_key_id'] = epoch['slh'][1]
    if epoch['rotated_at']:
        report['key_rotation_anchors'] = epoch['rotated_at']
    if epoch['replacements']:
        report['kit_replacements'] = [dict(entry) for entry in epoch['replacements']]
    return report


def _parse_pin(text: str) -> tuple[int, str]:
    seq_text, _, digest = text.partition(':')
    if not seq_text.isdigit() or not _HEX64.match(digest):
        raise argparse.ArgumentTypeError('expected SEQ:SHA256HEX (lowercase, 64 hex chars)')
    return int(seq_text), digest


def _gib(text: str) -> int:
    if not re.fullmatch(r'[1-9][0-9]{0,5}', text):
        raise argparse.ArgumentTypeError('must be a whole number of GiB from 1 to 999999')
    return int(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Verify a RightsFrames evidence bundle, or with --receipt a single-entry '
                    'inclusion receipt, or with --consistency an append-only proof between '
                    'two anchors, offline.')
    parser.add_argument('bundle', help='evidence bundle (.zip), receipt (.json) with --receipt, '
                                       'or consistency proof (.json) with --consistency')
    parser.add_argument('--receipt', action='store_true',
                        help='verify an rf.receipt.v1 single-entry inclusion receipt')
    parser.add_argument('--consistency', action='store_true',
                        help='verify an rf.consistency.v1 append-only proof between two anchors')
    parser.add_argument('--disclosure', action='append', default=[], metavar='FILE',
                        help='an rf.disclosure.v1 document: fail unless it is the private part that its '
                             'entry, in the bundle or receipt, committed to; repeatable')
    parser.add_argument('--pin-key-id')
    parser.add_argument('--pin-anchor', action='append', default=[], type=_parse_pin,
                        metavar='SEQ:HASH')
    parser.add_argument('--min-anchors', type=int, default=0)
    parser.add_argument('--max-member-gib', type=_gib, metavar='GIB',
                        help='the largest ledger or anchor log to read from a bundle, unpacked '
                             f'(default: {MAX_MEMBER_BYTES // 1024 ** 3})')
    parser.add_argument('--pin-pq-key-id', metavar='mldsa65:HEX',
                        help='expected ML-DSA key id, mldsa65:HEX or mldsa87:HEX (post-quantum key pin)')
    parser.add_argument('--pin-slh-key-id', metavar='slhdsa-sha2-256s:HEX',
                        help='expected SLH-DSA key id (hash-based key pin, rf.anchor.v6)')
    parser.add_argument('--require-pq', action='store_true',
                        help='fail unless the newest anchor carries a post-quantum signature')
    parser.add_argument('--require-slh-dsa', action='store_true',
                        help='fail unless the newest anchor (a receipt: its anchor; a consistency '
                             'proof: the second anchor) carries an SLH-DSA signature')
    parser.add_argument('--require-full-pin', action='store_true',
                        help='fail if any entry lies beyond the newest pinned anchor')
    parser.add_argument('--witness', action='append', default=[], metavar='VKEY',
                        help='a witness key you trust (name+keyhash+key; ML-DSA-44 or Ed25519); '
                             'repeatable, once per key')
    parser.add_argument('--witness-quorum', type=int, metavar='N',
                        help='how many of the named witnesses must have cosigned (default: all)')
    parser.add_argument('--witness-pq-only', action='store_true',
                        help='count only post-quantum (ML-DSA-44) witness cosignatures')
    parser.add_argument('--witness-max-age', type=float, metavar='HOURS',
                        help='count only cosignatures made at most this many hours ago')
    parser.add_argument('--checkpoint', metavar='FILE',
                        help='a witnessed checkpoint to check instead of the one in the bundle')
    parser.add_argument('--require-witnessed-head', action='store_true',
                        help='fail unless the witnessed checkpoint covers every anchor')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.receipt and args.consistency:
            raise VerificationError('--receipt and --consistency cannot be combined')
        if (args.receipt or args.consistency) and (args.min_anchors or args.require_full_pin or args.max_member_gib):
            raise VerificationError('--min-anchors, --require-full-pin and --max-member-gib apply to bundles only')
        witness_options = (args.witness or args.checkpoint or args.require_witnessed_head or args.witness_pq_only
                           or args.witness_quorum is not None or args.witness_max_age is not None)
        if (args.receipt or args.consistency) and witness_options:
            raise VerificationError('the witness options apply to bundles only')
        if args.consistency and args.disclosure:
            raise VerificationError('--disclosure applies to bundles and receipts only')
        checkpoint = None
        if args.checkpoint:
            with open(args.checkpoint, 'rb') as handle:
                checkpoint = handle.read(MAX_CHECKPOINT_BYTES + 1)
            if len(checkpoint) > MAX_CHECKPOINT_BYTES:
                raise VerificationError('--checkpoint file is too large')
        if args.consistency:
            # Both anchors are always hybrid, so --require-pq holds by construction.
            report = verify_consistency(args.bundle, args.pin_key_id, args.pin_anchor,
                                        pin_pq_key_id=args.pin_pq_key_id,
                                        pin_slh_key_id=args.pin_slh_key_id,
                                        require_slh=args.require_slh_dsa)
        elif args.receipt:
            # A receipt is always hybrid, so --require-pq holds by construction.
            report = verify_receipt(args.bundle, args.pin_key_id, args.pin_anchor,
                                    pin_pq_key_id=args.pin_pq_key_id,
                                    pin_slh_key_id=args.pin_slh_key_id,
                                    require_slh=args.require_slh_dsa,
                                    disclosures=args.disclosure)
        else:
            report = verify_bundle(args.bundle, args.pin_key_id, args.pin_anchor, args.min_anchors,
                                   pin_pq_key_id=args.pin_pq_key_id, require_pq=args.require_pq,
                                   require_full_pin=args.require_full_pin, witnesses=args.witness,
                                   witness_quorum=args.witness_quorum, checkpoint=checkpoint,
                                   require_witnessed_head=args.require_witnessed_head,
                                   witness_max_age_hours=args.witness_max_age,
                                   pin_slh_key_id=args.pin_slh_key_id,
                                   require_slh=args.require_slh_dsa,
                                   witness_pq_only=args.witness_pq_only,
                                   max_member_bytes=args.max_member_gib and args.max_member_gib * 1024 ** 3,
                                   disclosures=args.disclosure)
        code = 0 if report['trust_level'] in ('anchor_pinned', 'witnessed') else 10
    except VerificationError as exc:
        report, code = {'status': 'FAILED', 'error': str(exc)}, 1
    except Exception as exc:  # fail closed on anything unexpected
        report, code = {'status': 'FAILED', 'error': f'internal verifier error: {type(exc).__name__}: {exc}'}, 1
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        for key, value in report.items():
            if key == 'warnings':
                for warning in value:
                    print(f'WARNING: {warning}')
            else:
                print(f'{key}: {value}')
    return code


if __name__ == '__main__':
    sys.exit(main())