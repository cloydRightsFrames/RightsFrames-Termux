#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""Verify RightsFrames COSE Receipts (RFC 9942) independently of the node.

A COSE Receipt proves, in the IETF's standard form, what an rf.receipt.v1 or
rf.consistency.v1 proves in RightsFrames' JSON form:

  inclusion receipt    one ledger entry is in the ledger an anchor committed to
  consistency receipt  the ledger of a later anchor extends the ledger of an earlier one

The receipt is a COSE_Sign1 (CBOR tag 18) whose detached payload is the RFC 9162 Merkle
root of the ledger at an anchor. The protected header holds:

  1   alg   -19 Ed25519, -49 ML-DSA-65, -50 ML-DSA-87 (-48 ML-DSA-44, -8 EdDSA accepted)
  4   kid   the RightsFrames key id, e.g. "mldsa87:<hex>" (UTF-8 bytes)
  15  CWT claims  1 iss: the node's name "rightsframes/anchor-log/<anchor 1 hash>",
                  6 iat: the anchor's time, 7 cti: the anchor hash (32 bytes)
  395 vds   1 = RFC9162_SHA256
  -65537    the tree size (private use). RFC 9942 does not sign the size inside the
            proof, and some paths verify under two sizes; when present, the proof's
            size must equal it (RightsFrames receipts always carry it)

The unprotected header holds the proof (396 vdp): -1 inclusion proofs [tree size,
leaf index, path] or -2 consistency proofs [size 1, size 2, path], each a bstr holding
CBOR. Verification recomputes the root from the proof and checks the signature over
it; ML-DSA uses the empty context. The leaf of an inclusion proof is the entry's
32-byte entry_hash (leaf hash = SHA-256(0x00 || entry_hash)).

    python verifier/rf_cose.py RECEIPT --key PUBLIC.pem --entry-hash HEX
    python verifier/rf_cose.py RECEIPT --key PUBLIC.pem --old-root HEX

The key must be one you trust for this node: its key id is checked against the
receipt's kid, and --pin-key-id pins it. Exit 0 verified, 1 failed. Standard library and
the `cryptography` package only; shares no code with the node.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

COSE_SIGN1_TAG = 18
LABEL_ALG, LABEL_CRIT, LABEL_KID, LABEL_CWT, LABEL_VDS, LABEL_VDP = 1, 2, 4, 15, 395, 396
# The tree size, bound by the signature (private-use label). RFC 9942 signs only the root,
# and an inclusion path for some leaves yields the same root under two tree sizes.
LABEL_TREE_SIZE = -65537
VDS_RFC9162_SHA256 = 1
INCLUSION, CONSISTENCY = -1, -2
CWT_ISS, CWT_IAT, CWT_CTI = 1, 6, 7
ALGORITHMS = {-19: 'Ed25519', -8: 'Ed25519', -48: 'ML-DSA-44', -49: 'ML-DSA-65', -50: 'ML-DSA-87'}
KEY_ID_PREFIX = {'Ed25519': 'ed25519:', 'ML-DSA-44': 'mldsa44:', 'ML-DSA-65': 'mldsa65:',
                 'ML-DSA-87': 'mldsa87:'}
MAX_RECEIPT_BYTES = 65536
MAX_DEPTH = 16
MAX_PATH = 64
ORIGIN_PREFIX = 'rightsframes/anchor-log/'


class ReceiptError(ValueError):
    """The receipt is malformed or does not verify."""


def _fail(message: str) -> NoReturn:
    raise ReceiptError(message)


# ------------------------------------------------------------------- CBOR ---

class Tag:
    """A CBOR tag (major type 6). A plain class, so the module also works loaded by path."""

    __slots__ = ('number', 'value')

    def __init__(self, number: int, value: Any):
        self.number, self.value = number, value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Tag) and (self.number, self.value) == (other.number, other.value)

    def __hash__(self) -> int:
        return hash(self.number)

    def __repr__(self) -> str:
        return f'Tag({self.number}, {self.value!r})'


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major << 5 | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | info]) + value.to_bytes(size, 'big')
    raise ValueError('integer too large for CBOR')


def cbor_encode(value: Any) -> bytes:
    """Core deterministic CBOR (RFC 8949 section 4.2.1): shortest heads, definite lengths,
    map keys sorted by their encoded bytes. Supports int, bytes, str, list, dict, Tag,
    None, True and False."""
    if value is None:
        return b'\xf6'
    if value is True:
        return b'\xf5'
    if value is False:
        return b'\xf4'
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode('utf-8')
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b''.join(cbor_encode(item) for item in value)
    if isinstance(value, dict):
        items = sorted((cbor_encode(k), cbor_encode(v)) for k, v in value.items())
        if len({k for k, _ in items}) != len(items):
            raise ValueError('duplicate map key')
        return _head(5, len(items)) + b''.join(k + v for k, v in items)
    if isinstance(value, Tag):
        return _head(6, value.number) + cbor_encode(value.value)
    raise TypeError(f'cannot encode {type(value).__name__} as CBOR')


class _Decoder:
    """A strict decoder: only what cbor_encode writes, in its one deterministic encoding."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def _take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            _fail('CBOR ends early')
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def _argument(self, info: int) -> int:
        if info < 24:
            return info
        sizes = {24: 1, 25: 2, 26: 4, 27: 8}
        if info not in sizes:
            _fail('CBOR indefinite lengths and reserved values are not accepted')
        value = int.from_bytes(self._take(sizes[info]), 'big')
        if value < (24 if info == 24 else 1 << (8 * sizes[info] // 2)):
            _fail('CBOR integer or length is not in its shortest form')
        return value

    def item(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            _fail('CBOR nests too deeply')
        first = self._take(1)[0]
        major, info = first >> 5, first & 0x1F
        if major == 7:
            simple = {20: False, 21: True, 22: None}
            if info not in simple:
                _fail('CBOR floats and other simple values are not accepted')
            return simple[info]
        value = self._argument(info)
        if major == 0:
            return value
        if major == 1:
            return -1 - value
        if major in (2, 3):
            raw = self._take(value)
            if major == 2:
                return raw
            try:
                return raw.decode('utf-8')
            except UnicodeDecodeError:
                _fail('CBOR text is not UTF-8')
        if major == 4:
            if value > MAX_RECEIPT_BYTES:
                _fail('CBOR array is too long')
            return [self.item(depth + 1) for _ in range(value)]
        if major == 5:
            if value > MAX_RECEIPT_BYTES:
                _fail('CBOR map is too long')
            result: dict[Any, Any] = {}
            last = b''
            for _ in range(value):
                start = self.pos
                key = self.item(depth + 1)
                encoded = self.data[start:self.pos]
                if encoded <= last:
                    _fail('CBOR map keys are duplicated or not in deterministic order')
                last = encoded
                # Allow-list the key types and raise here, not through _fail(), so
                # that static analysis can see no list, map or tag becomes a key.
                # true, false and null (major 7) stay allowed, as before.
                if key is not None and not isinstance(key, (int, str, bytes)):
                    raise ReceiptError('CBOR map keys must be integers or strings')
                result[key] = self.item(depth + 1)
            return result
        return Tag(value, self.item(depth + 1))  # major 6


def cbor_decode(data: bytes) -> Any:
    """Decode exactly one deterministic CBOR item; anything else raises ReceiptError."""
    if not isinstance(data, bytes) or not data or len(data) > MAX_RECEIPT_BYTES:
        _fail('CBOR input is empty or too large')
    decoder = _Decoder(data)
    value = decoder.item()
    if decoder.pos != len(data):
        _fail('CBOR has trailing bytes')
    return value


# ------------------------------------------------------------- RFC 9162 ---

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return _sha256(b'\x01' + left + right)


def inclusion_root(leaf_data: bytes, index: int, size: int, path: list[bytes]) -> bytes:
    """RFC 9162 section 2.1.3.2: the root an inclusion path yields for leaf `index`."""
    if not 0 <= index < size:
        _fail('the leaf index is not below the tree size')
    fn, sn, r = index, size - 1, _sha256(b'\x00' + leaf_data)
    for p in path:
        if sn == 0:
            _fail('the inclusion path is too long')
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        _fail('the inclusion path is too short')
    return r


def consistency_roots(size1: int, size2: int, path: list[bytes], root1: bytes) -> bytes:
    """RFC 9162 section 2.1.4.2: verify a consistency path from a tree of size1 with root1;
    return the root of the tree of size2 it proves."""
    if not 0 < size1 < size2:
        _fail('a consistency proof needs 0 < size 1 < size 2')
    nodes = list(path)
    if size1 & (size1 - 1) == 0:
        nodes.insert(0, root1)
    if not nodes:
        _fail('the consistency path is empty')
    fn, sn = size1 - 1, size2 - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = nodes[0]
    for sibling in nodes[1:]:
        if sn == 0:
            _fail('the consistency path is too long')
        if fn & 1 or fn == sn:
            fr, sr = _node(sibling, fr), _node(sibling, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0 or fr != root1:
        _fail('the consistency path does not start from the earlier root')
    return sr


# ------------------------------------------------------------- receipts ---

def sig_structure(protected: bytes, payload: bytes) -> bytes:
    """RFC 9052 Sig_structure for COSE_Sign1 with no external AAD."""
    return cbor_encode(['Signature1', protected, b'', payload])


def key_id(algorithm: str, public: Any) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return KEY_ID_PREFIX[algorithm] + hashlib.sha256(raw).hexdigest()


def _key_algorithm(public: Any) -> str:
    if isinstance(public, Ed25519PublicKey):
        return 'Ed25519'
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        pass
    else:
        for size in ('44', '65', '87'):
            cls = getattr(mldsa, f'MLDSA{size}PublicKey', None)
            if cls is not None and isinstance(public, cls):
                return f'ML-DSA-{size}'
    _fail(f'unsupported public key type {type(public).__name__}')


def _proof(raw: Any, what: str) -> tuple[int, int, list[bytes]]:
    if not isinstance(raw, bytes):
        _fail(f'the {what} proof is not a byte string holding CBOR')
    items = cbor_decode(raw)
    if not (isinstance(items, list) and len(items) == 3 and all(isinstance(v, int) and not isinstance(v, bool)
                                                                 and v >= 0 for v in items[:2])
            and isinstance(items[2], list) and len(items[2]) <= MAX_PATH
            and all(isinstance(p, bytes) and len(p) == 32 for p in items[2])):
        _fail(f'the {what} proof is not [uint, uint, [32-byte hashes]]')
    return items[0], items[1], items[2]


def verify_receipt(data: bytes, public: Any, *, entry_hash: bytes | None = None,
                   old_root: bytes | None = None, pin_key_id: str | None = None,
                   origin: str | None = None) -> dict[str, Any]:
    """Verify an inclusion receipt (pass entry_hash) or a consistency receipt (pass the
    earlier tree's old_root). Returns what it proves; raises ReceiptError otherwise."""
    if (entry_hash is None) == (old_root is None):
        _fail('pass the entry hash (inclusion) or the earlier root (consistency), not both')
    receipt = cbor_decode(data)
    if not isinstance(receipt, Tag) or receipt.number != COSE_SIGN1_TAG:
        _fail('a receipt must be a COSE_Sign1 tagged 18')
    body = receipt.value
    if not (isinstance(body, list) and len(body) == 4 and isinstance(body[0], bytes)
            and isinstance(body[1], dict) and isinstance(body[3], bytes)):
        _fail('a COSE_Sign1 is [protected bstr, unprotected map, payload, signature bstr]')
    protected_raw, unprotected, payload, signature = body
    protected = cbor_decode(protected_raw)
    if not isinstance(protected, dict):
        _fail('the protected header is not a map')
    if LABEL_CRIT in protected:
        _fail('the receipt marks header parameters critical; none are understood here')
    alg = protected.get(LABEL_ALG)
    if alg not in ALGORITHMS:
        _fail(f'unsupported COSE algorithm {alg!r}')
    if protected.get(LABEL_VDS) != VDS_RFC9162_SHA256:
        _fail('the verifiable data structure is not RFC9162_SHA256 (vds 1)')
    algorithm = ALGORITHMS[alg]
    if _key_algorithm(public) != algorithm:
        _fail(f'the receipt is signed with {algorithm}, the key given is {_key_algorithm(public)}')
    kid = protected.get(LABEL_KID)
    expected_kid = key_id(algorithm, public)
    if kid is not None and kid != expected_kid.encode('ascii'):
        _fail('the receipt names another key (kid) than the one given')
    if pin_key_id is not None and pin_key_id != expected_kid:
        _fail(f'the key given is {expected_kid}, not the pinned {pin_key_id}')
    claims = protected.get(LABEL_CWT, {})
    if not isinstance(claims, dict):
        _fail('the CWT claims are not a map')
    if origin is not None and claims.get(CWT_ISS) != origin:
        _fail(f'the receipt is for another node ({claims.get(CWT_ISS)!r}), not {origin}')
    proofs = unprotected.get(LABEL_VDP)
    if not isinstance(proofs, dict) or set(proofs) - {INCLUSION, CONSISTENCY}:
        _fail('the unprotected header has no verifiable data proofs (vdp) map')
    result: dict[str, Any] = {'algorithm': algorithm, 'key_id': expected_kid,
                              'issuer': claims.get(CWT_ISS), 'issued_at': claims.get(CWT_IAT),
                              'anchor_hash': claims[CWT_CTI].hex() if isinstance(claims.get(CWT_CTI), bytes)
                              else None}
    roots = set()
    if entry_hash is not None:
        if len(entry_hash) != 32:
            _fail('the entry hash must be 32 bytes')
        found = proofs.get(INCLUSION)
        if not isinstance(found, list) or not found:
            _fail('the receipt holds no inclusion proof')
        for raw in found:
            size, index, path = _proof(raw, 'inclusion')
            roots.add(inclusion_root(entry_hash, index, size, path))
            result.update({'tree_size': size, 'leaf_index': index, 'entry_id': index + 1})
    else:
        if old_root is None or len(old_root) != 32:
            _fail('the earlier root must be 32 bytes')
        found = proofs.get(CONSISTENCY)
        if not isinstance(found, list) or not found:
            _fail('the receipt holds no consistency proof')
        for raw in found:
            size1, size2, path = _proof(raw, 'consistency')
            roots.add(consistency_roots(size1, size2, path, old_root))
            result.update({'tree_size_1': size1, 'tree_size': size2})
    if len(roots) != 1:
        _fail('the proofs in the receipt lead to different roots')
    signed_size = protected.get(LABEL_TREE_SIZE)
    if signed_size is not None and (not isinstance(signed_size, int) or signed_size != result['tree_size']):
        _fail(f'the proof is for a tree of {result["tree_size"]} entries; the signature is for {signed_size}')
    result['tree_size_signed'] = signed_size is not None
    root = roots.pop()
    if payload is not None and payload != root:
        _fail('the receipt payload is not the root its proof yields')
    message = sig_structure(protected_raw, root)
    try:
        if algorithm == 'Ed25519':
            public.verify(signature, message)
        else:
            public.verify(signature, message, b'')
    except InvalidSignature:
        _fail(f'the {algorithm} signature over the root does not verify')
    result['root'] = root.hex()
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Verify a RightsFrames COSE Receipt (RFC 9942).')
    parser.add_argument('receipt', help='the receipt file (CBOR)')
    parser.add_argument('--key', required=True, help='the public key it must be signed with (PEM)')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--entry-hash', help='inclusion: the entry_hash of the entry (64 hex digits)')
    group.add_argument('--old-root', help='consistency: the Merkle root of the earlier anchor (64 hex)')
    parser.add_argument('--pin-key-id', help='the key id the key must have')
    parser.add_argument('--origin', help="the node's name the receipt must carry (iss): "
                                         'rightsframes/anchor-log/<anchor 1 hash>')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        with open(args.receipt, 'rb') as handle:
            data = handle.read(MAX_RECEIPT_BYTES + 1)
        with open(args.key, 'rb') as handle:
            public = serialization.load_pem_public_key(handle.read())
        given = args.entry_hash or args.old_root
        try:
            value = bytes.fromhex(given)
        except ValueError:
            raise ReceiptError('the hash must be 64 hex digits') from None
        report = verify_receipt(data, public, entry_hash=value if args.entry_hash else None,
                                old_root=value if args.old_root else None,
                                pin_key_id=args.pin_key_id, origin=args.origin)
        report['status'] = 'VERIFIED'
        code = 0
    except (OSError, ValueError, TypeError) as exc:
        report, code = {'status': 'FAILED', 'error': str(exc)}, 1
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(report['status'])
        for key, value in sorted(report.items()):
            if key != 'status':
                print(f'  {key}: {value}')
    return code


if __name__ == '__main__':
    sys.exit(main())
