"""Signed key rotation for RightsFrames anchors (rf.anchor.v5, v6): shared rules and helpers.

A v5 or v6 anchor commits to the keys the NEXT rotation must install:

    next_key_digest = SHA-256(canonical JSON {"key_id", "pq_key_id"})                suite v5
    next_key_digest = SHA-256(canonical JSON {"key_id", "pq_key_id", "slh_key_id"})  suite v6

The first committing anchor of a key period fixes that commitment, and every later
anchor of the period repeats it. A v6 anchor may carry null instead, but only before
its ledger has made any commitment. A rotation anchor's core also holds a `rotation`
object with the previous and the new public keys (raw, base64). It is signed by the NEW
keys. A `planned` rotation is also signed by the PREVIOUS keys over the rotation
anchor's hash, every one of them. A `recovery` rotation is not, because those keys are
lost or stolen, and is valid only to the keys committed in advance. So whoever steals
the current keys cannot move the ledger to keys of their own: the owner, holding the
committed next keys offline, can still rotate past them.

Key suites (core/rf_keys.py): a v5 rotation installs Ed25519 + ML-DSA-65 keys; a v6
rotation installs Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s keys, from keys of either
suite. A ledger never returns from v6 to an earlier schema, and a ledger with
post-quantum anchors enters v6 only through a rotation, which its keys in force sign.

Kit replacement, for when the committed kit is lost: a plain v5 or v6 anchor of the key
period, signed by the keys in force, carries

    "kit_replacement": {"replaced_at": SEQ, "replaces": OLD_DIGEST, "effective_at": TIME}

and commits (next_key_digest) to new keys. The anchor that makes it has replaced_at =
its own seq and effective_at at least 14 days (at most 366) after its created_at. Every
later anchor of the period dated before effective_at restates the same object, so any
two consecutive anchors show that a replacement is pending; anchors from effective_at
on drop it. Until effective_at the replaced commitment stays in force: the lost kit, if
found, still rotates the keys (which voids the replacement), and a rotation to the new
keys is refused. From then on the new commitment is in force. One replacement can be
pending at a time. A verifier also refuses an anchor dated past effective_at while its
own clock has not reached it, so a thief holding the keys in force cannot skip the
waiting period by dating anchors ahead: the replacement is public for the whole period,
and the owner, holding the original kit, can rotate past it.

The independent verifier (verifier/rf_verify.py) implements the same rules on its
own; this module serves the node and its exporters. Reads public keys only.
"""
from __future__ import annotations

import base64
import datetime as dt
import re
from typing import Any, Iterable, Sequence

try:  # imported as core.rf_rotation (package) or as rf_rotation (core/ on sys.path)
    from . import rf_keys as _keys
except ImportError:
    import rf_keys as _keys

ANCHOR_SCHEMA_V5 = 'rf.anchor.v5'
ANCHOR_SCHEMA_V6 = 'rf.anchor.v6'
ROTATION_SCHEMAS = (ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
ROTATION_KEYS = frozenset({'mode', 'prev_key_id', 'prev_pq_key_id', 'prev_public_key',
                           'prev_pq_public_key', 'prev_next_key_digest', 'public_key',
                           'pq_public_key'})
# v6: the SLH-DSA keys too. The previous ones are null when the previous keys were
# suite v5 keys (Ed25519 + ML-DSA-65), which had none.
ROTATION_KEYS_V6 = ROTATION_KEYS | {'prev_slh_key_id', 'prev_slh_public_key', 'slh_public_key'}
ROTATION_MODES = ('planned', 'recovery')
ROTATION_SIGNATURES = ('rotation_signature', 'rotation_pq_signature')
ROTATION_SLH_SIGNATURE = 'rotation_slh_signature'
ALL_ROTATION_SIGNATURES = ROTATION_SIGNATURES + (ROTATION_SLH_SIGNATURE,)
ROTATION_CONTEXT = b'rf.key-rotation.v1'
ROTATION_ED25519_PREFIX = b'rf.key-rotation.v1:'
ED25519_KEY_BYTES = _keys.ED25519.public_bytes
MLDSA65_KEY_BYTES = _keys.MLDSA65.public_bytes
KIT_REPLACEMENT = 'kit_replacement'
KIT_REPLACEMENT_KEYS = frozenset({'replaced_at', 'replaces', 'effective_at'})
KIT_REPLACEMENT_MIN_DAYS = 14
KIT_REPLACEMENT_MAX_DAYS = 366
# How far a verifier's clock may lag the node's when a replacement takes effect.
KIT_REPLACEMENT_CLOCK_SKEW = dt.timedelta(hours=1)
_TIME = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z\Z')


class RotationError(ValueError):
    """A rotation anchor or a key-period walk breaks the rotation rules."""


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= set('0123456789abcdef')


def parse_time(text: Any) -> dt.datetime | None:
    """An anchor time (2026-12-05T08:52:01.123456Z) as an aware datetime, or None."""
    if not isinstance(text, str) or not _TIME.match(text):
        return None
    try:
        return dt.datetime.strptime(text, '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def utc_now() -> dt.datetime:
    """This machine's clock, which a kit replacement's waiting period is checked against."""
    return dt.datetime.now(dt.timezone.utc)


def format_time(when: dt.datetime) -> str:
    """The anchor time format, microseconds included."""
    return when.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def kit_replacement_of(anchor: dict[str, Any], seq: Any = None) -> dict[str, Any] | None:
    """The anchor's kit replacement, checked on its own, or None if it has none.

    {'replaced_at', 'replaces', 'effective_at', 'effective' (datetime), 'original'}:
    `original` for the anchor that makes it (replaced_at is its own seq), whose waiting
    period must be 14 to 366 days; a later anchor restating it must be dated before
    effective_at. Only a plain (not rotating) v5 or v6 anchor that commits to next keys
    other than the replaced ones can carry one.
    """
    if not isinstance(anchor, dict) or KIT_REPLACEMENT not in anchor:
        return None
    seq = anchor.get('seq') if seq is None else seq
    if anchor.get('schema') not in ROTATION_SCHEMAS or is_rotation(anchor):
        raise RotationError(f'anchor {seq} carries a kit replacement, which only a plain '
                            'rf.anchor.v5 or v6 anchor can')
    value = anchor[KIT_REPLACEMENT]
    if not isinstance(value, dict) or set(value) != KIT_REPLACEMENT_KEYS:
        raise RotationError(f'anchor {seq} has a malformed kit replacement')
    replaced_at, replaces = value['replaced_at'], value['replaces']
    effective, created = parse_time(value['effective_at']), parse_time(anchor.get('created_at'))
    if not isinstance(replaced_at, int) or isinstance(replaced_at, bool) or not isinstance(seq, int) \
            or not 1 <= replaced_at <= seq or not _is_hex64(replaces) or effective is None \
            or created is None:
        raise RotationError(f'anchor {seq} has a malformed kit replacement')
    digest = anchor.get('next_key_digest')
    if not _is_hex64(digest):
        raise RotationError(f'anchor {seq} replaces the next-key commitment without committing '
                            'to other next keys')
    if digest == replaces:
        raise RotationError(f'anchor {seq} replaces the next-key commitment with itself')
    original = replaced_at == seq
    if original and not (dt.timedelta(days=KIT_REPLACEMENT_MIN_DAYS) <= effective - created
                         <= dt.timedelta(days=KIT_REPLACEMENT_MAX_DAYS)):
        raise RotationError(f'anchor {seq} replaces the next-key commitment with a waiting period '
                            f'outside {KIT_REPLACEMENT_MIN_DAYS} to {KIT_REPLACEMENT_MAX_DAYS} days')
    if not original and created >= effective:
        raise RotationError(f'anchor {seq} restates the kit replacement of anchor {replaced_at} '
                            'after it took effect')
    return {'replaced_at': replaced_at, 'replaces': replaces, 'effective_at': value['effective_at'],
            'effective': effective, 'original': original}


def next_key_digest(key_id: str, pq_key_id: str, slh_key_id: str | None = None) -> str:
    """The commitment to the keys the next rotation installs (two ids for v5, three for v6)."""
    return _keys.next_key_digest(key_id, pq_key_id, slh_key_id)


def key_ids(ed_raw: bytes, pq_raw: bytes, slh_raw: bytes | None = None) -> tuple[str, ...]:
    """The key ids of raw public keys: ML-DSA-65 or ML-DSA-87 by length, SLH-DSA if given."""
    pq_alg = _keys.MLDSA87 if len(pq_raw) == _keys.MLDSA87.public_bytes else _keys.MLDSA65
    ids = (_keys.key_id(_keys.ED25519, ed_raw), _keys.key_id(pq_alg, pq_raw))
    return ids + ((_keys.key_id(_keys.SLHDSA, slh_raw),) if slh_raw is not None else ())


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
    return isinstance(anchor, dict) and anchor.get('schema') in ROTATION_SCHEMAS \
        and 'rotation' in anchor


def rotation_signature_fields(anchor: dict[str, Any]) -> tuple[str, ...]:
    """The signatures by the previous keys a rotation anchor must carry.

    None for a recovery rotation. A planned rotation: Ed25519 and ML-DSA, and SLH-DSA
    when the previous keys had an SLH-DSA key (a v6 rotation from suite v6 keys).
    """
    rotation = anchor.get('rotation')
    if not isinstance(rotation, dict) or rotation.get('mode') != 'planned':
        return ()
    if anchor.get('schema') == ANCHOR_SCHEMA_V6 and rotation.get('prev_slh_key_id') is not None:
        return ALL_ROTATION_SIGNATURES
    return ROTATION_SIGNATURES


def parse_rotation(anchor: dict[str, Any]) -> dict[str, Any]:
    """Return the rotation's keys as raw bytes and ids; every key must match its id.

    {'mode', 'declared', 'suite', 'prev_suite', 'ed_raw', 'pq_raw', 'slh_raw', 'key_id',
    'pq_key_id', 'slh_key_id', 'prev_ed_raw', 'prev_pq_raw', 'prev_slh_raw', 'prev_key_id',
    'prev_pq_key_id', 'prev_slh_key_id'}; the SLH-DSA entries are None for keys of suite v5.
    """
    seq = anchor.get('seq')
    rotation = anchor.get('rotation')
    v6 = anchor.get('schema') == ANCHOR_SCHEMA_V6
    if not isinstance(rotation, dict) or set(rotation) != (ROTATION_KEYS_V6 if v6 else ROTATION_KEYS):
        raise RotationError(f'anchor {seq} has a malformed rotation')
    if rotation['mode'] not in ROTATION_MODES:
        raise RotationError(f'anchor {seq} has an unknown rotation mode')
    declared = rotation['prev_next_key_digest']
    if declared is not None and not _is_hex64(declared):
        raise RotationError(f'anchor {seq} rotation has a malformed prev_next_key_digest')
    suite = _keys.SUITE_V6 if v6 else _keys.SUITE_V5
    # The previous keys' suite: v5 rotations only replace suite v5 keys; v6 ones either.
    prev_suite = _keys.suite_of_pq_key_id(rotation['prev_pq_key_id']) if v6 else _keys.SUITE_V5
    if prev_suite is None:
        raise RotationError(f'anchor {seq} rotation has a malformed prev_pq_key_id')
    if v6 and (rotation['prev_slh_key_id'] is None) != (prev_suite.slh is None) \
            or v6 and (rotation['prev_slh_public_key'] is None) != (prev_suite.slh is None):
        raise RotationError(f'anchor {seq} rotation previous SLH-DSA key does not fit its '
                            'previous key suite')
    parsed: dict[str, Any] = {'mode': rotation['mode'], 'declared': declared, 'suite': suite,
                              'prev_suite': prev_suite}
    parsed['ed_raw'] = _b64_raw(rotation['public_key'], ED25519_KEY_BYTES, 'public_key', seq)
    parsed['pq_raw'] = _b64_raw(rotation['pq_public_key'], suite.pq.public_bytes, 'pq_public_key', seq)
    parsed['slh_raw'] = _b64_raw(rotation['slh_public_key'], _keys.SLHDSA.public_bytes,
                                 'slh_public_key', seq) if v6 else None
    parsed['prev_ed_raw'] = _b64_raw(rotation['prev_public_key'], ED25519_KEY_BYTES,
                                     'prev_public_key', seq)
    parsed['prev_pq_raw'] = _b64_raw(rotation['prev_pq_public_key'], prev_suite.pq.public_bytes,
                                     'prev_pq_public_key', seq)
    parsed['prev_slh_raw'] = _b64_raw(rotation['prev_slh_public_key'], _keys.SLHDSA.public_bytes,
                                      'prev_slh_public_key', seq) if prev_suite.slh else None
    ids = key_ids(parsed['ed_raw'], parsed['pq_raw'], parsed['slh_raw'])
    prev_ids = key_ids(parsed['prev_ed_raw'], parsed['prev_pq_raw'], parsed['prev_slh_raw'])
    parsed['key_id'], parsed['pq_key_id'] = ids[0], ids[1]
    parsed['slh_key_id'] = ids[2] if v6 else None
    parsed['prev_key_id'], parsed['prev_pq_key_id'] = prev_ids[0], prev_ids[1]
    parsed['prev_slh_key_id'] = prev_ids[2] if prev_suite.slh else None
    claimed = (anchor.get('key_id'), anchor.get('pq_key_id')) + ((anchor.get('slh_key_id'),) if v6 else ())
    if ids != claimed:
        raise RotationError(f'anchor {seq} rotation public keys do not match the anchor key ids')
    claimed_prev = (rotation['prev_key_id'], rotation['prev_pq_key_id']) + \
        ((rotation['prev_slh_key_id'],) if prev_suite.slh else ())
    if prev_ids != claimed_prev:
        raise RotationError(f'anchor {seq} rotation previous keys do not match their key ids')
    if parsed['key_id'] == parsed['prev_key_id'] or parsed['pq_key_id'] == parsed['prev_pq_key_id'] \
            or (prev_suite.slh and parsed['slh_key_id'] == parsed['prev_slh_key_id']):
        raise RotationError(f'anchor {seq} rotation does not replace every key')
    return parsed


def period_ids(parsed: dict[str, Any], previous: bool = False) -> tuple[Any, Any, Any]:
    """(key_id, pq_key_id, slh_key_id) of a parsed rotation's new or previous keys."""
    prefix = 'prev_' if previous else ''
    return parsed[f'{prefix}key_id'], parsed[f'{prefix}pq_key_id'], parsed[f'{prefix}slh_key_id']


def verify_rotation_signatures(anchor: dict[str, Any], parsed: dict[str, Any]) -> None:
    """A planned rotation must also be signed by every previous key; a recovery one by none."""
    if parsed['mode'] != 'planned':
        if any(name in anchor for name in ALL_ROTATION_SIGNATURES):
            raise RotationError(f'anchor {anchor.get("seq")} is a recovery rotation with '
                                'rotation signatures')
        return
    from cryptography.exceptions import InvalidSignature
    expected = rotation_signature_fields(anchor)
    if any(name in anchor for name in ALL_ROTATION_SIGNATURES if name not in expected):
        raise RotationError(f'anchor {anchor.get("seq")} carries a rotation signature by a key '
                            'its previous keys did not have')
    prev = parsed['prev_suite']
    digest = str(anchor.get('anchor_hash', '')).encode('ascii')
    checks = [(_keys.ED25519, parsed['prev_ed_raw'], 'rotation_signature', ROTATION_ED25519_PREFIX + digest),
              (prev.pq, parsed['prev_pq_raw'], 'rotation_pq_signature', digest)]
    if prev.slh is not None:
        checks.append((prev.slh, parsed['prev_slh_raw'], ROTATION_SLH_SIGNATURE, digest))
    try:
        for alg, raw, field, message in checks:
            _keys.verify(alg, _keys.public_from_raw(alg, raw), _b64_canonical(anchor[field]),
                         message, ROTATION_CONTEXT)
    except (KeyError, TypeError, ValueError, InvalidSignature) as exc:
        raise RotationError(f'rotation signature of the previous keys invalid at anchor '
                            f'{anchor.get("seq")}') from exc


class KeyPeriods:
    """Walks the key periods of an anchor log, applying the rotation rules in order.

    Start with the first period's keys: the first rotation's previous keys or, with no
    rotation, the node's keys. Call `anchor()` for every anchor in order; it switches
    keys at rotations, so (key_id, pq_key_id, slh_key_id) are then the keys that must
    have signed it.

    `commitment` is the next-key commitment in force, `committed_at` the anchor that made
    it (a kit replacement's anchor once that took effect), `pending` the kit replacement
    waiting for its effective_at, if any. `now` is the clock a replacement's waiting
    period is checked against (default: this machine's, read when needed).
    """

    def __init__(self, key_id: str, pq_key_id: str | None, slh_key_id: str | None = None,
                 now: dt.datetime | None = None):
        self.key_id, self.pq_key_id, self.slh_key_id = key_id, pq_key_id, slh_key_id
        self.commitment: str | None = None
        self.committed_at: int | None = None
        self.hybrid = False
        self.committing = False
        self.v6 = False
        self.used = {key_id} | {i for i in (pq_key_id, slh_key_id) if i}
        self.rotations: list[dict[str, Any]] = []
        self.now = now
        self.pending: dict[str, Any] | None = None
        self.replaced_at: int | None = None  # the replacement that made the commitment in force
        self.replacements: list[dict[str, Any]] = []

    @classmethod
    def for_log(cls, anchors: Sequence[dict[str, Any]], key_id: str, pq_key_id: str | None,
                slh_key_id: str | None = None, now: dt.datetime | None = None) -> KeyPeriods:
        first = next((a for a in anchors if is_rotation(a)), None)
        if first is None:
            return cls(key_id, pq_key_id, slh_key_id, now=now)
        return cls(*period_ids(parse_rotation(first), previous=True), now=now)

    @property
    def ids(self) -> tuple[Any, Any, Any]:
        return self.key_id, self.pq_key_id, self.slh_key_id

    def settle(self, at: Any, index: Any = None) -> None:
        """Let a pending kit replacement take effect at time `at` (an anchor time) if its
        waiting period has passed by then, and by this verifier's clock too."""
        pending = self.pending
        if pending is None:
            return
        when = parse_time(at)
        if when is None:
            raise RotationError(f'anchor {index} has a malformed created_at')
        if when < pending['effective']:
            return
        clock = self.now if self.now is not None else utc_now()
        if clock + KIT_REPLACEMENT_CLOCK_SKEW < pending['effective']:
            raise RotationError(f'anchor {index} is dated after the waiting period of the kit '
                                f'replacement at anchor {pending["replaced_at"]} (until '
                                f'{pending["effective_at"]}), which has not passed yet')
        self.commitment, self.committed_at = pending['digest'], pending['replaced_at']
        self.replaced_at = pending['replaced_at']
        pending['entry']['status'] = 'effective'
        self.pending = None

    def anchor(self, anchor: dict[str, Any], index: int) -> dict[str, Any] | None:
        """Apply one anchor. Returns the parsed rotation, or None for any other anchor."""
        schema = anchor.get('schema')
        v6 = schema == ANCHOR_SCHEMA_V6
        if self.v6 and not v6:
            raise RotationError(f'signature suite downgrade at anchor {index}')
        if self.committing and (schema not in ROTATION_SCHEMAS or anchor.get('next_key_digest') is None):
            raise RotationError(f'next-key commitment downgrade at anchor {index}')
        rotating = is_rotation(anchor)
        if v6 and not rotating and not self.v6 and self.hybrid:
            raise RotationError(f'anchor {index} changes to rf.anchor.v6 without a key rotation')
        replacement = kit_replacement_of(anchor, index)
        self.settle(anchor.get('created_at'), index)
        parsed = None
        if rotating:
            if index == 1:
                raise RotationError('anchor 1 cannot rotate keys: there are no previous keys')
            parsed = parse_rotation(anchor)
            if period_ids(parsed, previous=True) != self.ids:
                raise RotationError(f'anchor {index} rotates from keys that are not the keys in force')
            if not self.hybrid:
                raise RotationError(f'anchor {index} rotates keys after an anchor without a '
                                    'post-quantum signature')
            new_ids = [i for i in period_ids(parsed) if i is not None]
            if any(i in self.used for i in new_ids):
                raise RotationError(f'anchor {index} rotates back to a key used before')
            if self.pending is not None and parsed['declared'] == self.pending['digest']:
                raise RotationError(f'anchor {index} rotates to the keys of the kit replacement at '
                                    f'anchor {self.pending["replaced_at"]} before it takes effect '
                                    f'({self.pending["effective_at"]})')
            if parsed['declared'] != self.commitment:
                raise RotationError(f'anchor {index} misstates the next-key commitment that was '
                                    'in force')
            if self.commitment is not None:
                if next_key_digest(*period_ids(parsed)) != self.commitment:
                    raise RotationError(f'anchor {index} rotates to keys the previous key period '
                                        'did not commit to')
            elif parsed['mode'] == 'recovery':
                raise RotationError(f'anchor {index} is a recovery rotation, but no next-key '
                                    'commitment was in force')
            if anchor.get('next_key_digest') is None:
                raise RotationError(f'anchor {index} rotates keys without committing to the keys '
                                    'after them')
            verify_rotation_signatures(anchor, parsed)
            self.key_id, self.pq_key_id, self.slh_key_id = period_ids(parsed)
            self.used |= set(new_ids)
            self.rotations.append({'seq': index, 'mode': parsed['mode'], 'schema': schema,
                                   'key_id': self.key_id, 'pq_key_id': self.pq_key_id,
                                   'slh_key_id': self.slh_key_id,
                                   'committed': parsed['declared'] is not None,
                                   'kit_replacement': self.replaced_at})
            for entry in self.replacements:
                if entry['seq'] == self.replaced_at:
                    entry['used_at'] = index  # this rotation installed the replacement kit's keys
            if self.pending is not None:  # the lost kit was found and used: the replacement is void
                self.pending['entry']['status'] = 'void'
                self.pending['entry']['voided_at'] = index
            self.commitment = self.committed_at = self.replaced_at = self.pending = None
        digest = anchor.get('next_key_digest')
        if replacement is not None and replacement['original']:
            if self.pending is not None:
                raise RotationError(f'anchor {index} replaces the next-key commitment while the kit '
                                    f'replacement at anchor {self.pending["replaced_at"]} is pending')
            if self.commitment is None:
                raise RotationError(f'anchor {index} replaces the next-key commitment, but none was '
                                    'in force')
            if replacement['replaces'] != self.commitment:
                raise RotationError(f'anchor {index} replaces a next-key commitment that is not the '
                                    'one in force')
            entry = {'seq': index, 'replaces': replacement['replaces'], 'next_key_digest': digest,
                     'effective_at': replacement['effective_at'], 'status': 'pending'}
            self.replacements.append(entry)
            self.pending = {'replaced_at': index, 'replaces': replacement['replaces'], 'digest': digest,
                            'effective_at': replacement['effective_at'],
                            'effective': replacement['effective'], 'entry': entry}
        elif replacement is not None:
            pending = self.pending
            if pending is None or (replacement['replaced_at'], replacement['replaces'],
                                   replacement['effective_at'], digest) != \
                    (pending['replaced_at'], pending['replaces'], pending['effective_at'],
                     pending['digest']):
                raise RotationError(f'anchor {index} restates a kit replacement that is not the one '
                                    'pending')
        elif self.pending is not None:
            raise RotationError(f'anchor {index} drops the kit replacement pending since anchor '
                                f'{self.pending["replaced_at"]} before it takes effect '
                                f'({self.pending["effective_at"]})')
        if schema in ROTATION_SCHEMAS and not (v6 and digest is None):
            if not _is_hex64(digest):
                raise RotationError(f'anchor {index} has malformed next_key_digest')
            ids = (anchor.get('key_id'), anchor.get('pq_key_id')) + ((anchor.get('slh_key_id'),) if v6 else ())
            names = [i for i in ids if isinstance(i, str) and i.isascii()]
            if len(names) == len(ids) and digest == next_key_digest(*names):
                raise RotationError(f'anchor {index} commits to its own keys as the next keys')
            if self.pending is not None:
                if digest != self.pending['digest']:
                    raise RotationError(f'next-key commitment changed within a key period at anchor {index}')
            elif self.commitment is None:
                self.commitment, self.committed_at = digest, index
            elif digest != self.commitment:
                raise RotationError(f'next-key commitment changed within a key period at anchor {index}')
            self.committing = True
        self.v6 = self.v6 or v6
        return parsed

    def signed(self, hybrid: bool) -> None:
        """Record whether the anchor just applied carried post-quantum signatures."""
        self.hybrid = hybrid


def commitment_state(anchors: Iterable[dict[str, Any]], at: str | None = None) -> dict[str, Any]:
    """The next-key commitment in force after `anchors` and, if given, at anchor time `at`.

    For the node, over a log it has verified (this checks nothing): {'commitment',
    'since' (the anchor that made it: a kit replacement's, once that took effect),
    'replaced_at' (that replacement, or None), 'pending' (the kit replacement waiting for
    its effective_at: replaced_at, replaces, next_key_digest, effective_at; or None),
    'replacements' (each one's seq, replaces, next_key_digest, effective_at and status:
    pending, effective or void, with voided_at or used_at, the rotation that voided it
    or installed its keys)}. A replacement takes effect at the first anchor dated from
    its effective_at on, or at `at`.
    """
    state: dict[str, Any] = {'commitment': None, 'since': None, 'replaced_at': None,
                             'pending': None, 'replacements': []}
    entries: dict[int, dict[str, Any]] = {}

    def settle(when: Any) -> None:
        entry = state['pending']
        if entry is not None and isinstance(when, str) and isinstance(entry['effective_at'], str) \
                and when >= entry['effective_at']:
            entry['status'] = 'effective'
            state.update(commitment=entry['next_key_digest'], since=entry['seq'],
                         replaced_at=entry['seq'], pending=None)

    for index, anchor in enumerate(anchors, 1):
        if not isinstance(anchor, dict):
            continue
        settle(anchor.get('created_at'))
        if is_rotation(anchor):
            if state['pending'] is not None:
                state['pending'].update(status='void', voided_at=index)
            if state['replaced_at'] in entries:
                entries[state['replaced_at']]['used_at'] = index
            state.update(commitment=None, since=None, replaced_at=None, pending=None)
        value = anchor.get(KIT_REPLACEMENT)
        if isinstance(value, dict) and value.get('replaced_at') == index and not is_rotation(anchor):
            entry = {'seq': index, 'replaces': value.get('replaces'),
                     'next_key_digest': anchor.get('next_key_digest'),
                     'effective_at': value.get('effective_at'), 'status': 'pending'}
            entries[index] = entry
            state['replacements'].append(entry)
            state['pending'] = entry
        elif anchor.get('schema') in ROTATION_SCHEMAS and state['commitment'] is None \
                and state['pending'] is None and anchor.get('next_key_digest') is not None:
            state.update(commitment=anchor['next_key_digest'], since=index)
    if at is not None:
        settle(at)
    entry = state['pending']
    if entry is not None:
        state['pending'] = {'replaced_at': entry['seq'], 'replaces': entry['replaces'],
                            'next_key_digest': entry['next_key_digest'],
                            'effective_at': entry['effective_at']}
    return state


def public_pems(ed_raw: bytes, pq_raw: bytes, slh_raw: bytes | None = None) -> tuple[bytes, ...]:
    """SubjectPublicKeyInfo PEMs for raw public keys: (Ed25519, ML-DSA[, SLH-DSA])."""
    pq_alg = _keys.MLDSA87 if len(pq_raw) == _keys.MLDSA87.public_bytes else _keys.MLDSA65
    pems = [_keys.public_pem(_keys.public_from_raw(_keys.ED25519, ed_raw)),
            _keys.public_pem(_keys.public_from_raw(pq_alg, pq_raw))]
    if slh_raw is not None:
        pems.append(_keys.public_pem(_keys.public_from_raw(_keys.SLHDSA, slh_raw)))
    return tuple(pems)


def keys_for(anchors: Iterable[dict[str, Any]], ids: tuple[Any, ...], node_pems: tuple[Any, ...],
             node_ids: tuple[Any, ...], seq: Any = None) -> tuple[Any, Any, Any]:
    """The public key PEMs (Ed25519, ML-DSA, SLH-DSA or None) of the key period whose key ids
    are `ids` = (key_id, pq_key_id, slh_key_id or None): the node's own keys, or those
    carried by the rotation anchor that installed or retired them."""
    ids = tuple(ids) + (None,) * (3 - len(ids))
    node_ids = tuple(node_ids) + (None,) * (3 - len(node_ids))
    node_pems = tuple(node_pems) + (None,) * (3 - len(node_pems))
    if ids == node_ids:
        return node_pems[0], node_pems[1], node_pems[2]
    for anchor in anchors:
        if not is_rotation(anchor):
            continue
        parsed = parse_rotation(anchor)
        for previous in (False, True):
            if period_ids(parsed, previous) == ids:
                prefix = 'prev_' if previous else ''
                pems = public_pems(parsed[f'{prefix}ed_raw'], parsed[f'{prefix}pq_raw'],
                                   parsed[f'{prefix}slh_raw'])
                return pems[0], pems[1], pems[2] if len(pems) > 2 else None
    raise RotationError(f'the public keys in the data directory did not sign anchor {seq}, and '
                        'no key rotation anchor carries the keys that did')
