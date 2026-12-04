"""Signed key rotation for RightsFrames anchors (rf.anchor.v5): shared rules and helpers.

A v5 anchor commits to the key pair the NEXT rotation must install:

    next_key_digest = SHA-256(canonical JSON {"key_id": ..., "pq_key_id": ...})

The first v5 anchor of a key period fixes that commitment, and every later anchor of
the period repeats it. A rotation anchor is a v5 anchor whose core also holds a
`rotation` object with the previous and the new public keys (raw, base64). It is
signed by the NEW keys. A `planned` rotation is also signed by the PREVIOUS keys over
the rotation anchor's hash. A `recovery` rotation is not, because those keys are lost
or stolen, and is valid only to the keys committed in advance. So whoever steals the
current keys cannot move the ledger to keys of their own: the owner, holding the
committed next keys offline, can still rotate past them.

The independent verifier (verifier/rf_verify.py) implements the same rules on its
own; this module serves the node and its exporters. Reads public keys only.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ANCHOR_SCHEMA_V5 = 'rf.anchor.v5'
ROTATION_KEYS = frozenset({'mode', 'prev_key_id', 'prev_pq_key_id', 'prev_public_key',
                           'prev_pq_public_key', 'prev_next_key_digest', 'public_key',
                           'pq_public_key'})
ROTATION_MODES = ('planned', 'recovery')
ROTATION_SIGNATURES = ('rotation_signature', 'rotation_pq_signature')
ROTATION_CONTEXT = b'rf.key-rotation.v1'
ROTATION_ED25519_PREFIX = b'rf.key-rotation.v1:'
ED25519_KEY_BYTES = 32
MLDSA65_KEY_BYTES = 1952
_HEX = frozenset('0123456789abcdef')


class RotationError(ValueError):
    """A rotation anchor or a key-period walk breaks the rotation rules."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX


def next_key_digest(key_id: str, pq_key_id: str) -> str:
    """The commitment a v5 anchor makes to the key pair the next rotation installs."""
    material = json.dumps({'key_id': key_id, 'pq_key_id': pq_key_id}, sort_keys=True,
                          separators=(',', ':'), ensure_ascii=False)
    return _sha256(material.encode('utf-8'))


def key_ids(ed_raw: bytes, pq_raw: bytes) -> tuple[str, str]:
    return 'ed25519:' + _sha256(ed_raw), 'mldsa65:' + _sha256(pq_raw)


def _b64_canonical(text: Any) -> bytes:
    if not isinstance(text, str):
        raise ValueError('base64 text must be a string')
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode('ascii') != text:
        raise ValueError('base64 is not in canonical form')
    return raw


def _b64_raw(text: Any, size: int, what: str, seq: Any) -> bytes:
    if not isinstance(text, str):
        raise RotationError(f'anchor {seq} rotation {what} is malformed')
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise RotationError(f'anchor {seq} rotation {what} is not base64') from exc
    if base64.b64encode(raw).decode('ascii') != text or len(raw) != size:
        raise RotationError(f'anchor {seq} rotation {what} is malformed')
    return raw


def is_rotation(anchor: Any) -> bool:
    return isinstance(anchor, dict) and anchor.get('schema') == ANCHOR_SCHEMA_V5 \
        and 'rotation' in anchor


def parse_rotation(anchor: dict[str, Any]) -> dict[str, Any]:
    """Return the rotation's keys as raw bytes and ids; every key must match its id.

    {'mode', 'declared', 'ed_raw', 'pq_raw', 'key_id', 'pq_key_id', 'prev_ed_raw',
    'prev_pq_raw', 'prev_key_id', 'prev_pq_key_id'}.
    """
    seq = anchor.get('seq')
    rotation = anchor.get('rotation')
    if not isinstance(rotation, dict) or set(rotation) != ROTATION_KEYS:
        raise RotationError(f'anchor {seq} has a malformed rotation')
    if rotation['mode'] not in ROTATION_MODES:
        raise RotationError(f'anchor {seq} has an unknown rotation mode')
    declared = rotation['prev_next_key_digest']
    if declared is not None and not _is_hex64(declared):
        raise RotationError(f'anchor {seq} rotation has a malformed prev_next_key_digest')
    parsed: dict[str, Any] = {'mode': rotation['mode'], 'declared': declared}
    ed = _b64_raw(rotation['public_key'], ED25519_KEY_BYTES, 'public_key', seq)
    pq = _b64_raw(rotation['pq_public_key'], MLDSA65_KEY_BYTES, 'pq_public_key', seq)
    prev_ed = _b64_raw(rotation['prev_public_key'], ED25519_KEY_BYTES, 'prev_public_key', seq)
    prev_pq = _b64_raw(rotation['prev_pq_public_key'], MLDSA65_KEY_BYTES, 'prev_pq_public_key', seq)
    parsed.update(ed_raw=ed, pq_raw=pq, prev_ed_raw=prev_ed, prev_pq_raw=prev_pq)
    parsed['key_id'], parsed['pq_key_id'] = key_ids(ed, pq)
    parsed['prev_key_id'], parsed['prev_pq_key_id'] = key_ids(prev_ed, prev_pq)
    if (parsed['key_id'], parsed['pq_key_id']) != (anchor.get('key_id'), anchor.get('pq_key_id')):
        raise RotationError(f'anchor {seq} rotation public keys do not match the anchor key ids')
    if (parsed['prev_key_id'], parsed['prev_pq_key_id']) != (rotation['prev_key_id'],
                                                             rotation['prev_pq_key_id']):
        raise RotationError(f'anchor {seq} rotation previous keys do not match their key ids')
    if parsed['key_id'] == parsed['prev_key_id'] or parsed['pq_key_id'] == parsed['prev_pq_key_id']:
        raise RotationError(f'anchor {seq} rotation does not replace both keys')
    return parsed


def verify_rotation_signatures(anchor: dict[str, Any], parsed: dict[str, Any]) -> None:
    """A planned rotation must also be signed by the previous keys."""
    if parsed['mode'] != 'planned':
        if any(name in anchor for name in ROTATION_SIGNATURES):
            raise RotationError(f'anchor {anchor.get("seq")} is a recovery rotation with '
                                'rotation signatures')
        return
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    digest = str(anchor.get('anchor_hash', '')).encode('ascii')
    try:
        ed_signature = _b64_canonical(anchor['rotation_signature'])
        pq_signature = _b64_canonical(anchor['rotation_pq_signature'])
        Ed25519PublicKey.from_public_bytes(parsed['prev_ed_raw']).verify(
            ed_signature, ROTATION_ED25519_PREFIX + digest)
        MLDSA65PublicKey.from_public_bytes(parsed['prev_pq_raw']).verify(
            pq_signature, digest, ROTATION_CONTEXT)
    except (KeyError, TypeError, ValueError, InvalidSignature) as exc:
        raise RotationError(f'rotation signature of the previous keys invalid at anchor '
                            f'{anchor.get("seq")}') from exc


class KeyPeriods:
    """Walks the key periods of an anchor log, applying the rotation rules in order.

    Start with the first period's keys: the first rotation's previous keys or, with no
    rotation, the node's keys. Call `anchor()` for every anchor in order; it switches
    keys at rotations and returns the (key_id, pq_key_id) that must have signed it.
    """

    def __init__(self, key_id: str, pq_key_id: str | None):
        self.key_id, self.pq_key_id = key_id, pq_key_id
        self.commitment: str | None = None
        self.committed_at: int | None = None
        self.hybrid = False
        self.committing = False
        self.used = {key_id} | ({pq_key_id} if pq_key_id else set())
        self.rotations: list[dict[str, Any]] = []

    @classmethod
    def for_log(cls, anchors: list[dict[str, Any]], key_id: str,
                pq_key_id: str | None) -> KeyPeriods:
        first = next((a for a in anchors if is_rotation(a)), None)
        if first is None:
            return cls(key_id, pq_key_id)
        parsed = parse_rotation(first)
        return cls(parsed['prev_key_id'], parsed['prev_pq_key_id'])

    def anchor(self, anchor: dict[str, Any], index: int) -> dict[str, Any] | None:
        """Apply one anchor. Returns the parsed rotation, or None for any other anchor."""
        schema = anchor.get('schema')
        if self.committing and schema != ANCHOR_SCHEMA_V5:
            raise RotationError(f'next-key commitment downgrade at anchor {index}')
        parsed = None
        if is_rotation(anchor):
            if index == 1:
                raise RotationError('anchor 1 cannot rotate keys: there are no previous keys')
            parsed = parse_rotation(anchor)
            if (parsed['prev_key_id'], parsed['prev_pq_key_id']) != (self.key_id, self.pq_key_id):
                raise RotationError(f'anchor {index} rotates from keys that are not the keys in force')
            if not self.hybrid:
                raise RotationError(f'anchor {index} rotates keys after an anchor without a '
                                    'post-quantum signature')
            if parsed['key_id'] in self.used or parsed['pq_key_id'] in self.used:
                raise RotationError(f'anchor {index} rotates back to a key used before')
            if parsed['declared'] != self.commitment:
                raise RotationError(f'anchor {index} misstates the next-key commitment that was '
                                    'in force')
            if self.commitment is not None:
                if next_key_digest(parsed['key_id'], parsed['pq_key_id']) != self.commitment:
                    raise RotationError(f'anchor {index} rotates to keys the previous key period '
                                        'did not commit to')
            elif parsed['mode'] == 'recovery':
                raise RotationError(f'anchor {index} is a recovery rotation, but no next-key '
                                    'commitment was in force')
            verify_rotation_signatures(anchor, parsed)
            self.key_id, self.pq_key_id = parsed['key_id'], parsed['pq_key_id']
            self.used |= {self.key_id, self.pq_key_id}
            self.commitment = self.committed_at = None
            self.rotations.append({'seq': index, 'mode': parsed['mode'],
                                   'key_id': self.key_id, 'pq_key_id': self.pq_key_id,
                                   'committed': parsed['declared'] is not None})
        if schema == ANCHOR_SCHEMA_V5:
            digest = anchor.get('next_key_digest')
            if not _is_hex64(digest):
                raise RotationError(f'anchor {index} has malformed next_key_digest')
            ids = (anchor.get('key_id'), anchor.get('pq_key_id'))
            if all(isinstance(i, str) and i.isascii() for i in ids) and digest == next_key_digest(*ids):
                raise RotationError(f'anchor {index} commits to its own keys as the next keys')
            if self.commitment is None:
                self.commitment, self.committed_at = digest, index
            elif digest != self.commitment:
                raise RotationError(f'next-key commitment changed within a key period at anchor {index}')
            self.committing = True
        return parsed

    def signed(self, hybrid: bool) -> None:
        """Record whether the anchor just applied carried a post-quantum signature."""
        self.hybrid = hybrid


def public_pems(ed_raw: bytes, pq_raw: bytes) -> tuple[bytes, bytes]:
    """SubjectPublicKeyInfo PEMs for raw Ed25519 and ML-DSA-65 public keys."""
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    spki = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    return (Ed25519PublicKey.from_public_bytes(ed_raw).public_bytes(*spki),
            MLDSA65PublicKey.from_public_bytes(pq_raw).public_bytes(*spki))


def keys_for(anchors: list[dict[str, Any]], key_id: str, pq_key_id: str,
             node_pems: tuple[bytes, bytes], node_ids: tuple[str, str],
             seq: Any = None) -> tuple[bytes, bytes]:
    """The public key PEMs of the key period (key_id, pq_key_id), from the node's own keys
    or from the rotation anchor that installed or retired them."""
    if (key_id, pq_key_id) == node_ids:
        return node_pems
    for anchor in anchors:
        if not is_rotation(anchor):
            continue
        parsed = parse_rotation(anchor)
        if (parsed['key_id'], parsed['pq_key_id']) == (key_id, pq_key_id):
            return public_pems(parsed['ed_raw'], parsed['pq_raw'])
        if (parsed['prev_key_id'], parsed['prev_pq_key_id']) == (key_id, pq_key_id):
            return public_pems(parsed['prev_ed_raw'], parsed['prev_pq_raw'])
    raise RotationError(f'the public keys in the data directory did not sign anchor {seq}, and '
                        'no key rotation anchor carries the keys that did')
