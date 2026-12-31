"""RightsFrames production ledger core with transactional integrity controls."""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import itertools
import json
import logging
import os
import secrets
import sqlite3
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:  # imported as core.rf_core (package) or as rf_core (core/ on sys.path)
    from . import rf_anchorlog as _anchorlog
    from . import rf_durable as _durable
    from . import rf_keys as _keys
    from . import rf_keyseal as _keyseal
    from . import rf_merkle as _merkle
    from . import rf_rotation as _rotation
    from . import rf_signer as _signer
    from .rf_filelock import exclusive_file_lock
except ImportError:
    import rf_anchorlog as _anchorlog
    import rf_durable as _durable
    import rf_keys as _keys
    import rf_keyseal as _keyseal
    import rf_merkle as _merkle
    import rf_rotation as _rotation
    import rf_signer as _signer
    from rf_filelock import exclusive_file_lock

LOG = logging.getLogger('rightsframes.core')

DATA_DIR = Path(os.environ.get('RF_DATA_DIR', '/data')).absolute()
DB_PATH = DATA_DIR / 'ledger.db'  # on a server a link into LEDGER_FOLDER (core/operate.py prepare)
LEDGER_FOLDER = 'ledger'
PRIVATE_KEY_PATH = DATA_DIR / 'signing_key.pem'
PUBLIC_KEY_PATH = DATA_DIR / 'signing_key.pub.pem'
KEY_ID_PATH = DATA_DIR / 'signing_key.id'
ANCHOR_PATH = DATA_DIR / 'anchors.jsonl'
LOCK_PATH = DATA_DIR / 'anchors.lock'

MAX_ENTRY_TYPE = 128
# The entries that the node's own programs write. The API takes none of these types from a client,
# so that an entry which says who did something is always the node's own.
OWN_TYPES = frozenset({
    'agent.authorization.accepted', 'agent.authorization.revoked', 'agent.execution.observed',
    'audit.api', 'audit.cli',
    'auth.principal.created', 'auth.principal.revoked', 'auth.principal.rotated', 'auth.store.migrated',
    'honeypot.canary', 'honeypot.commitment', 'honeypot.interaction',
    'maintenance.anchor_log.repaired', 'node.backup', 'node.backup.drill',
    'oversight.closed', 'oversight.run', 'oversight.start',
    'private.erased', 'system.bootstrap'})
MAX_PAYLOAD_BYTES = 262144
# An anchor log has at most a million anchors and 16 GiB, as the verifier reads: about 350,000
# anchors of suite v6 (~48 KB per line, most of it the SLH-DSA signature), 40 years of hourly ones.
MAX_ANCHOR_BYTES = _anchorlog.MAX_BYTES
MAX_ANCHORS = _anchorlog.MAX_ANCHORS
# The hashed core of an anchor stays small; a whole line holds its signatures too.
MAX_ANCHOR_CORE_BYTES = 65536
MAX_ANCHOR_LINE_BYTES = _anchorlog.MAX_LINE_BYTES

ANCHOR_SCHEMA_V2 = 'rf.anchor.v2'
ANCHOR_SCHEMA_V3 = 'rf.anchor.v3'
ANCHOR_SCHEMA_V4 = 'rf.anchor.v4'
ANCHOR_SCHEMA_V5 = _rotation.ANCHOR_SCHEMA_V5
ANCHOR_SCHEMA_V6 = _rotation.ANCHOR_SCHEMA_V6
HYBRID_SCHEMAS = (ANCHOR_SCHEMA_V3, ANCHOR_SCHEMA_V4, ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
MERKLE_SCHEMAS = (ANCHOR_SCHEMA_V4, ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
COMMITTING_SCHEMAS = (ANCHOR_SCHEMA_V5, ANCHOR_SCHEMA_V6)
ANCHOR_CORE_LEGACY = ('schema', 'seq', 'created_at', 'ledger_count', 'ledger_head',
                      'prev_anchor_hash')
ANCHOR_CORE_V2 = ANCHOR_CORE_LEGACY + ('key_id',)
ANCHOR_CORE_V3 = ANCHOR_CORE_V2 + ('pq_key_id',)
# v4 = v3 + an RFC 9162 Merkle root over entry hashes 1..ledger_count, so a single
# entry can be proven with an O(log n) inclusion receipt (rf.receipt.v1).
ANCHOR_CORE_V4 = ANCHOR_CORE_V3 + ('merkle_root',)
# v5 = v4 + a commitment to the NEXT key pair (pre-rotation); a key rotation anchor's
# core also holds a `rotation` object. Rules: core/rf_rotation.py.
ANCHOR_CORE_V5 = ANCHOR_CORE_V4 + ('next_key_digest',)
# v6 = v5 with the keys of suite v6 (core/rf_keys.py): Ed25519, ML-DSA-87 (pq_key_id)
# and SLH-DSA-SHA2-256s (slh_key_id); all three sign. next_key_digest may be null until
# the ledger first commits to next keys.
ANCHOR_CORE_V6 = ANCHOR_CORE_V5 + ('slh_key_id',)

# Post-quantum co-signature: ML-DSA-65 (NIST FIPS 204), domain-separated by
# context string. v3 anchors are valid only if BOTH signatures verify, so an
# anchor stays unforgeable while either Ed25519 or ML-DSA-65 remains unbroken.
PQ_ALGORITHM = 'ML-DSA-65'
PQ_KEY_PREFIX = 'mldsa65:'
PQ_SIGNATURE_CONTEXT = b'rf.anchor.v3'
# Each hybrid schema signs under its own ML-DSA context string (its schema name).
PQ_CONTEXTS = {ANCHOR_SCHEMA_V3: b'rf.anchor.v3', ANCHOR_SCHEMA_V4: b'rf.anchor.v4',
               ANCHOR_SCHEMA_V5: b'rf.anchor.v5', ANCHOR_SCHEMA_V6: b'rf.anchor.v6'}
SLH_CONTEXT = b'rf.anchor.v6'
PQ_MODES = ('auto', 'on', 'off')
PQ_PRIVATE_KEY_NAME, PQ_PUBLIC_KEY_NAME = _keys.KEY_FILES['mldsa65']
PQ87_PRIVATE_KEY_NAME, PQ87_PUBLIC_KEY_NAME = _keys.KEY_FILES['mldsa87']
SLH_PRIVATE_KEY_NAME, SLH_PUBLIC_KEY_NAME = _keys.KEY_FILES['slhdsa']
# The suite of the keys a node creates when it has no post-quantum key yet. A node with
# keys keeps their suite until a rotation installs keys of another (upgrade_keys).
SUITE_VARIABLE = 'RF_SIGNATURE_SUITE'
DEFAULT_SUITE = 'v6'

# Key rotation. A rotation kit is a directory holding a prepared next key pair (private
# keys sealed under RF_KEY_PASSPHRASE when set); keep it OFF the node, so stealing the
# node's keys does not also steal the keys that can rotate past them. next_key.json in
# the data directory names the prepared pair (public ids only) until anchors commit to it.
# Verification results reach the API and /health, so they never carry exception text (the
# log does); the independent verifier names the exact rotation rule broken.
ROTATION_FAILED = ('key rotation rules broken at anchor {index}; verify an exported bundle '
                   'with verifier/rf_verify.py for the reason')
LEDGER_UNREADABLE = 'ledger unreadable'
NO_ANCHORS = 'no anchors'
NEXT_KEY_NAME = 'next_key.json'
NEXT_KEY_SCHEMA = 'rf.next-key.v1'      # a kit of suite v5 keys (Ed25519 + ML-DSA-65)
NEXT_KEY_SCHEMA_V2 = 'rf.next-key.v2'   # a kit of suite v6 keys (+ ML-DSA-87, SLH-DSA)
NEXT_KEY_SCHEMAS = {'v5': NEXT_KEY_SCHEMA, 'v6': NEXT_KEY_SCHEMA_V2}
KIT_MANIFEST_NAME = 'rf-next-key.json'
KIT_FILES = ('signing_key.pem', 'signing_key.pub.pem', PQ_PRIVATE_KEY_NAME, PQ_PUBLIC_KEY_NAME)
KEY_ROLES = _keys.SUITE_V5.roles
KIT_ROLE_FILES = _keys.KEY_FILES
KIT_CUSTODY = ('file', 'device')
# upgrade_keys: the keys it installs between a v5 kit and suite v6, made on the node.
BRIDGE_KIT_NAME = 'rotation-bridge'


def _secure_directory() -> None:
    # Restrict the leaf directory from creation; ancestors must be trusted.
    _durable.make_folder(DATA_DIR, stat.S_IRWXU)
    if os.name != "posix":
        # Windows ACL enforcement is a separate platform requirement.
        return
    fd = os.open(DATA_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError(
                f"Unsafe data directory ownership: {DATA_DIR} belongs to user {info.st_uid}, and this process is user "
                f"{os.geteuid()}. Give it to that user, or name a new folder inside it in RF_DATA_DIR")
        if stat.S_IMODE(info.st_mode) != stat.S_IRWXU:  # it may be read-only here, and is right then
            os.fchmod(fd, stat.S_IRWXU)
        verified = os.fstat(fd)
        current = DATA_DIR.lstat()
        if stat.S_IMODE(verified.st_mode) != stat.S_IRWXU:
            raise PermissionError("Unsafe data directory permissions")
        if not stat.S_ISDIR(current.st_mode) or (
            current.st_dev, current.st_ino
        ) != (verified.st_dev, verified.st_ino):
            raise PermissionError("Data directory identity changed")
    finally:
        os.close(fd)


def _utc_now() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec='microseconds')
        .replace('+00:00', 'Z')
    )


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    )


def _payload_bytes(payload: dict[str, Any]) -> bytes:
    if not isinstance(payload, dict):
        raise ValueError('payload must be an object')
    encoded = _canonical_json(payload).encode('utf-8')
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise ValueError('payload exceeds maximum size')
    return encoded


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


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _key_id(public_key: bytes) -> str:
    return 'ed25519:' + _sha256(public_key)


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    _secure_directory()
    if path.parent != DATA_DIR:
        raise ValueError("Atomic write destination must be inside DATA_DIR")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=DATA_DIR)
    tmp_path = Path(tmp_name)
    try:
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), mode)
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                    raise PermissionError("Unsafe temporary file identity")
                if stat.S_IMODE(info.st_mode) != mode:
                    raise PermissionError("Unsafe temporary file permissions")
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        if os.name == "posix":
            dir_fd = os.open(DATA_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        else:
            # Preserve Windows compatibility; POSIX modes do not enforce ACLs.
            try:
                os.chmod(path, mode)
            except OSError:
                # Best-effort on non-POSIX platforms: chmod may be unsupported
                # or ineffective under Windows ACL semantics. Keep write atomic
                # and non-fatal here by design.
                pass
    finally:
        try:
            if fd != -1:
                os.close(fd)
        finally:
            tmp_path.unlink(missing_ok=True)


def _write_text_atomic(path: Path, value: str, mode: int) -> None:
    _atomic_write(path, value.encode('utf-8'), mode)


# Opened sealed keys, keyed by file identity and content digest, so a long-running
# service pays the memory-hard KDF once per key rather than once per anchor or per
# /health probe (which would also be a cheap denial-of-service lever).
_SEALED_KEY_CACHE: dict[tuple[Any, ...], Any] = {}
_SEALED_KEY_CACHE_LIMIT = 8
# PKCS#8 parsers for every anchor algorithm (cryptography's, and rf_slhdsa's for SLH-DSA).
_KEY_LOADERS = (_keys.load_private_der, _keys.load_private_pem)


def _load_private_key_file(path: Path, role: str) -> Any:
    data = path.read_bytes()
    if not _keyseal.is_sealed(data):
        return _keyseal.load_private_key(data, role, None, *_KEY_LOADERS)
    passphrase = _keyseal.passphrase_from_env()
    if passphrase is None:
        return _keyseal.load_private_key(data, role, None, *_KEY_LOADERS)
    info = path.stat()
    # Keyed by file identity and the sealed (ciphertext) content only; the passphrase
    # is never hashed. A hit must present the same passphrase the key was opened
    # with, compared in constant time, so a changed or wrong passphrase always goes
    # through full unsealing (and fails there if it is wrong).
    cache_key = (str(path), info.st_ino, info.st_mtime_ns, role, hashlib.sha256(data).digest())
    cached = _SEALED_KEY_CACHE.get(cache_key)
    if cached is not None and secrets.compare_digest(cached[0], passphrase):
        return cached[1]
    private = _keyseal.load_private_key(data, role, passphrase, *_KEY_LOADERS)
    if len(_SEALED_KEY_CACHE) >= _SEALED_KEY_CACHE_LIMIT:
        _SEALED_KEY_CACHE.clear()
    _SEALED_KEY_CACHE[cache_key] = (passphrase, private)
    return private


def _store_private_key(path: Path, private: Any, role: str) -> None:
    blob = _keyseal.serialize_private_key(private, role, _keyseal.passphrase_from_env())
    _atomic_write(path, blob, 0o600)


def key_custody() -> dict[str, Any]:
    """Non-secret at-rest status of the node's private signing keys (sealed, plaintext or absent)."""
    report: dict[str, Any] = {'sealing_required': _keyseal.sealing_required()}
    for role in node_suite().roles:
        path = role_key_paths(role)[0]
        external = _signer.describe(role)
        report[role] = external or (_keyseal.describe(path.read_bytes()) if path.exists()
                                    else {'absent': True})
    return report


def _external_signer(role: str, private_path: Path, public_path: Path) -> Any:
    """The configured external signer for `role`, with the public key exported from it."""
    if private_path.exists():
        raise ValueError(f'{private_path.name} exists, but {_signer.COMMAND_VARIABLES[role]} says the '
                         'key lives in an external signer; remove one of them')
    if not public_path.exists():
        raise ValueError(f'{_signer.COMMAND_VARIABLES[role]} is set: put the public key exported '
                         f'from the signer in {public_path}')
    if role == 'ed25519':
        return _signer.ed25519_signer(public_path.read_bytes())
    return _signer.pq_signer(role, public_path.read_bytes())


def _check_key_id_file(key_id: str) -> None:
    if KEY_ID_PATH.exists():
        if KEY_ID_PATH.read_text(encoding='utf-8').strip() != key_id:
            raise ValueError('signing key identity mismatch')
    else:
        _write_text_atomic(KEY_ID_PATH, key_id + '\n', 0o600)


class SigningOff(ValueError):
    """This process was started with RF_SIGNING=off."""


def signing() -> bool:
    """Whether this process may use the node's private keys. A server that only takes and shows
    entries is started with RF_SIGNING=off and without the keys' passphrase, and leaves the
    signing to the operator (core/operate.py): whoever breaks into the server cannot sign."""
    return os.environ.get('RF_SIGNING', '').strip().lower() != 'off'


def need_signing() -> None:
    if not signing():
        raise SigningOff('this server does not sign (RF_SIGNING=off): its operator makes the anchors')


@contextlib.contextmanager
def _making_keys() -> Iterator[None]:
    """Two processes that start together on a new data directory make one set of keys, not two."""
    _secure_directory()
    with exclusive_file_lock(DATA_DIR / 'keys.lock'):
        yield


def load_or_create_keypair() -> tuple[Ed25519PrivateKey, bytes, str]:
    need_signing()
    if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists() and KEY_ID_PATH.exists():
        return _keypair()
    with _making_keys():
        return _keypair()


def _keypair() -> tuple[Ed25519PrivateKey, bytes, str]:
    _secure_directory()
    if _signer.configured('ed25519'):
        signer = _external_signer('ed25519', PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)
        _check_key_id_file(signer.key_id)
        return signer, signer.public_raw, signer.key_id

    if PRIVATE_KEY_PATH.exists():
        private = _load_private_key_file(PRIVATE_KEY_PATH, 'ed25519')
        if not isinstance(private, Ed25519PrivateKey):
            raise TypeError('signing key is not Ed25519')
    else:
        if PUBLIC_KEY_PATH.exists():
            # A public key without its private key is a key held in a device (or a lost
            # key). Never replace it silently with a new one.
            raise ValueError(f'{PUBLIC_KEY_PATH.name} has no private key in the data directory: '
                             'if the key is held in a device, set RF_ED25519_SIGNER_COMMAND '
                             '(docs/EXTERNAL-SIGNERS.md); refusing to create a new key')
        private = Ed25519PrivateKey.generate()
        _store_private_key(PRIVATE_KEY_PATH, private, 'ed25519')

    public = private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    if PUBLIC_KEY_PATH.exists():
        stored_public = serialization.load_pem_public_key(
            PUBLIC_KEY_PATH.read_bytes()
        )
        if not hasattr(stored_public, 'public_bytes'):
            raise TypeError('stored public key is invalid')
        stored_raw = stored_public.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        if not secrets.compare_digest(stored_raw, public):
            raise ValueError('public key does not match private key')
    else:
        public_pem = private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _atomic_write(PUBLIC_KEY_PATH, public_pem, 0o600)

    key_id = _key_id(public)

    if KEY_ID_PATH.exists():
        stored_id = KEY_ID_PATH.read_text(encoding='utf-8').strip()
        if stored_id != key_id:
            raise ValueError('signing key identity mismatch')
    else:
        _write_text_atomic(KEY_ID_PATH, key_id + '\n', 0o600)

    return private, public, key_id


_PQ_PROBE: dict[str, Any] = {}


def _pq_module() -> Any:
    """Return the ML-DSA module when this cryptography build supports it, else None."""
    if 'module' not in _PQ_PROBE:
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
            mldsa.MLDSA65PrivateKey.generate()
            _PQ_PROBE['module'] = mldsa
        except Exception:
            _PQ_PROBE['module'] = None
    return _PQ_PROBE['module']


def pq_available() -> bool:
    return _pq_module() is not None


def mldsa_available(alg: _keys.Algorithm) -> bool:
    """True when this cryptography build can make `alg` keys (ML-DSA-65 or ML-DSA-87)."""
    if _pq_module() is None:
        return False
    if alg.role not in _PQ_PROBE:
        try:
            _keys.generate(alg)
            _PQ_PROBE[alg.role] = True
        except Exception:
            _PQ_PROBE[alg.role] = False
    return _PQ_PROBE[alg.role]


def require_suite(suite: _keys.Suite) -> None:
    """Fail, before anything is written, when this cryptography build cannot make `suite` keys."""
    if not mldsa_available(suite.pq):
        import cryptography
        hint = ' or keep suite v5 (RF_SIGNATURE_SUITE=v5)' if suite is _keys.SUITE_V6 else ''
        raise RuntimeError(f'{suite.pq.name} is unavailable in this cryptography build (cryptography '
                           f'{cryptography.__version__}): install the hash-locked one (python -m pip '
                           f'install --require-hashes -r core/requirements.txt){hint}')


def pq_mode() -> str:
    mode = os.environ.get('RF_PQ_SIGNING', 'auto').strip().lower() or 'auto'
    if mode not in PQ_MODES:
        raise ValueError(f'RF_PQ_SIGNING must be one of {", ".join(PQ_MODES)}')
    return mode


def configured_suite() -> _keys.Suite:
    """RF_SIGNATURE_SUITE: the suite of the keys a node without post-quantum keys creates."""
    name = os.environ.get(SUITE_VARIABLE, '').strip().lower() or DEFAULT_SUITE
    if name not in _keys.SUITES:
        raise ValueError(f'{SUITE_VARIABLE} must be one of {", ".join(_keys.SUITES)}')
    return _keys.SUITES[name]


def role_key_paths(role: str) -> tuple[Path, Path]:
    """The private and public key files of a key role in the data directory."""
    private_name, public_name = _keys.KEY_FILES[role]
    return DATA_DIR / private_name, DATA_DIR / public_name


def node_suite() -> _keys.Suite:
    """The node's key suite: v6 once it holds an ML-DSA-87 key, v5 with an ML-DSA-65 key.

    A node with neither creates keys of the configured suite (RF_SIGNATURE_SUITE, v6 by
    default). ML-DSA-87 files win, so a node part-way through installing suite v6 keys
    (an interrupted rotation) is treated as v6 and refuses to sign until the rotation is
    finished.
    """
    for suite in (_keys.SUITE_V6, _keys.SUITE_V5):
        if any(path.exists() for path in role_key_paths(suite.pq.role)):
            return suite
    return configured_suite()


def pq_private_key_path() -> Path:
    return role_key_paths(node_suite().pq.role)[0]


def pq_public_key_path() -> Path:
    return role_key_paths(node_suite().pq.role)[1]


def slh_private_key_path() -> Path:
    return role_key_paths('slhdsa')[0]


def slh_public_key_path() -> Path:
    return role_key_paths('slhdsa')[1]


def _pq_key_id(public_raw: bytes) -> str:
    """The key id of a raw ML-DSA public key (ML-DSA-65 or ML-DSA-87, by its length)."""
    alg = _keys.MLDSA87 if len(public_raw) == _keys.MLDSA87.public_bytes else _keys.MLDSA65
    return _keys.key_id(alg, public_raw)


def _pq_raw(public_key: Any) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _load_role_public_key(alg: _keys.Algorithm) -> tuple[Any, str] | None:
    """(public key, key id) of the node's key of `alg`, or None when it has none."""
    path = role_key_paths(alg.role)[1]
    if not path.exists():
        return None
    if alg is not _keys.SLHDSA and _pq_module() is None:
        raise RuntimeError('post-quantum key present but this cryptography build lacks ML-DSA')
    try:
        key = _keys.load_public_pem(alg, path.read_bytes())
    except ValueError:
        raise TypeError(f'post-quantum public key is not {alg.name}') from None
    return key, _keys.key_id(alg, _keys.raw_public(key))


def load_pq_public_key() -> tuple[Any, str] | None:
    """Return (ML-DSA public key, pq_key_id) of the node's suite, or None when it has none."""
    return _load_role_public_key(node_suite().pq)


def load_slh_public_key() -> tuple[Any, str] | None:
    """Return (SLH-DSA public key, slh_key_id), or None when the node has no SLH-DSA key."""
    return _load_role_public_key(_keys.SLHDSA)


def _load_or_create_role_key(alg: _keys.Algorithm) -> tuple[Any, str]:
    """Load (or, for a node without one, create) the node's key of `alg`; returns (signer, key id)."""
    need_signing()
    if alg is not _keys.SLHDSA and _pq_module() is None:
        raise RuntimeError(f'{alg.name} is unavailable in this cryptography build')
    if all(path.exists() for path in role_key_paths(alg.role)):
        return _role_key(alg)
    with _making_keys():
        return _role_key(alg)


def _role_key(alg: _keys.Algorithm) -> tuple[Any, str]:
    _secure_directory()
    private_path, public_path = role_key_paths(alg.role)
    if alg is _keys.MLDSA87 and not private_path.exists() and not _signer.configured(alg.role):
        require_suite(_keys.SUITE_V6)
    if _signer.configured(alg.role):
        signer = _external_signer(alg.role, private_path, public_path)
        return signer, signer.key_id

    if private_path.exists():
        private = _load_private_key_file(private_path, alg.role)
        if not _keys.is_private_of(alg, private):
            raise TypeError(f'post-quantum signing key is not {alg.name}')
    else:
        if public_path.exists():
            raise ValueError(f'post-quantum public key {public_path.name} exists without its private '
                             'key; refusing to rotate silently (if the key is held in a device, '
                             f'set {_signer.COMMAND_VARIABLES[alg.role]})')
        private = _keys.generate(alg)
        _store_private_key(private_path, private, alg.role)

    public_raw = _keys.raw_public(private.public_key())
    if public_path.exists():
        try:
            stored = _keys.raw_public(_keys.load_public_pem(alg, public_path.read_bytes()))
        except ValueError:
            stored = b''
        if not secrets.compare_digest(stored, public_raw):
            raise ValueError('post-quantum public key does not match private key')
    else:
        _atomic_write(public_path, _keys.public_pem(private.public_key()), 0o600)

    return private, _keys.key_id(alg, public_raw)


def load_or_create_pq_keypair() -> tuple[Any, str]:
    """Load or create the node's ML-DSA co-signing key; returns (private key, pq_key_id).

    ML-DSA-87 for suite v6, ML-DSA-65 for suite v5 (node_suite()).
    """
    return _load_or_create_role_key(node_suite().pq)


def load_or_create_slh_keypair() -> tuple[Any, str]:
    """Load or create the node's SLH-DSA-SHA2-256s key (suite v6); returns (private key, slh_key_id)."""
    return _load_or_create_role_key(_keys.SLHDSA)


# The database files whose tables this process has made sure of, by path: what for, and which
# file it was then (a new one in the same place is prepared again).
_PREPARED: dict[tuple[str, str], tuple[int, int]] = {}


def _database_file() -> tuple[int, int] | None:
    """Which file is at DB_PATH now; None if there is none, or an empty one."""
    with contextlib.suppress(FileNotFoundError):
        status = os.stat(DB_PATH)
        if status.st_size:
            return status.st_dev, status.st_ino
    return None


def once_per_database(what: str, prepare: Callable[[], None]) -> None:
    """Call prepare() unless this process has done so for the database file that is there now."""
    key, now = (what, str(DB_PATH)), _database_file()
    if now is None or _PREPARED.get(key) != now:
        prepare()
        if (now := _database_file()) is not None:
            _PREPARED[key] = now


def _to_wal(conn: sqlite3.Connection, patience: float = 5.0) -> None:
    """Turn the write-ahead log on, which stays with the file. Of several that open a new ledger at
    the same moment one does it, and SQLite refuses the others at once: it waits for a lock, as
    `timeout` asks, everywhere but here."""
    deadline = time.monotonic() + patience
    while True:
        try:
            conn.execute('PRAGMA journal_mode=WAL')
            return
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode & 0xFF != sqlite3.SQLITE_BUSY or time.monotonic() > deadline:
                raise
            time.sleep(0.01)


def init_db() -> None:
    _secure_directory()
    if (DATA_DIR / _durable.UNFINISHED).exists():
        raise RuntimeError(f'a restore into {DATA_DIR} broke off: run it again. No node starts on a part of one')
    conn = sqlite3.connect(DB_PATH)
    try:
        _to_wal(conn)
        conn.execute('PRAGMA synchronous=FULL')
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=5000')
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS ledger_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                entry_type TEXT NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL UNIQUE
            )
            '''
        )
        # core/rf_private.py: what the ledger itself holds only a digest of.
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS private_parts (
                entry_id INTEGER PRIMARY KEY,
                salt TEXT NOT NULL,
                content TEXT NOT NULL,
                subject TEXT,
                erase_after TEXT
            )
            '''
        )
        conn.execute('CREATE INDEX IF NOT EXISTS idx_private_parts_subject ON private_parts (subject)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_private_parts_erase_after ON private_parts (erase_after) '
                     'WHERE erase_after IS NOT NULL')
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _connect() -> sqlite3.Connection:
    _secure_directory()
    once_per_database('ledger', init_db)
    conn = sqlite3.connect(
        DB_PATH,
        timeout=5,
        isolation_level=None,
    )
    try:
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=5000')
        # synchronous is a per-connection setting: the value init_db() sets on
        # its own connection does not carry over, and some SQLite builds
        # default WAL databases to NORMAL, where a power loss can drop the
        # most recent commits. Every connection that can write asks for FULL.
        conn.execute('PRAGMA synchronous=FULL')
        # What is deleted is overwritten with zeros (core/rf_private.py): off in some builds.
        conn.execute('PRAGMA secure_delete=ON')
        # Another process may write this file too: the server beside the operator that signs. Pages
        # that are not in order are refused, and nothing in the schema calls a function that does
        # more than compute (sqlite.org/security.html).
        conn.execute('PRAGMA cell_size_check=ON')
        conn.execute('PRAGMA trusted_schema=OFF')
    except Exception:
        conn.close()
        raise
    return conn


def empty_log(conn: sqlite3.Connection, wait_ms: int = 5000) -> bool:
    """Move all of SQLite's write-ahead log into ledger.db and cut the log's file to nothing, so
    that no old version of a page is left in it. False if somebody was still reading or writing
    after `wait_ms`: then the log stays, and this has to be tried again."""
    conn.execute(f'PRAGMA busy_timeout={int(wait_ms)}')
    try:
        if conn.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]:
            return False
    finally:
        conn.execute('PRAGMA busy_timeout=5000')
    # SQLite needs nobody to know that the file is empty now; after a power loss the old one,
    # with everything in it, would be back.
    with contextlib.suppress(FileNotFoundError):
        _durable.sync_file(os.path.realpath(DB_PATH) + '-wal')
    return True


class HeldConnection:
    """A connection to the ledger that one thread keeps, where opening one each time would take
    longer than the work. It is opened again if another file is at DB_PATH (a restored one)."""

    def __init__(self) -> None:
        self._conn: sqlite3.Connection | None = None
        self._of: Any = None

    def get(self) -> sqlite3.Connection:
        _secure_directory()
        if self._conn is None or self._of != (str(DB_PATH), _database_file()):
            self.close()
            self._conn = _connect()
            self._of = (str(DB_PATH), _database_file())
        return self._conn

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()

    def __del__(self) -> None:  # with the thread that holds it
        with contextlib.suppress(Exception):
            self.close()


_HELD = threading.local()


def reading_connection() -> sqlite3.Connection:
    """This thread's own connection for short reads. Whoever reads from it reads to the end:
    an open cursor would keep SQLite's log from being emptied."""
    held = getattr(_HELD, 'connection', None)
    if held is None:
        held = _HELD.connection = HeldConnection()
    return held.get()


def _entry_material(
    entry_id: int,
    prev_hash: str,
    timestamp: str,
    entry_type: str,
    payload: str,
) -> bytes:
    return (
        f'{entry_id}|{prev_hash}|{timestamp}|{entry_type}|{payload}'
    ).encode('utf-8')


def _validated_entry(entry_type: str, payload: dict[str, Any]) -> str:
    if not isinstance(entry_type, str) or not entry_type:
        raise ValueError('entry_type must be a non-empty string')
    if len(entry_type) > MAX_ENTRY_TYPE:
        raise ValueError('entry_type exceeds maximum length')
    return _payload_bytes(payload).decode('utf-8')


def _insert_entry(conn: sqlite3.Connection, entry_type: str, payload: dict[str, Any],
                  payload_text: str) -> dict[str, Any]:
    """Chain and insert one entry on a connection that already holds the write lock."""
    row = conn.execute(
        'SELECT id, entry_hash FROM ledger_entries '
        'ORDER BY id DESC LIMIT 1'
    ).fetchone()

    previous_id = int(row[0]) if row else 0
    previous_hash = str(row[1]) if row else '0' * 64
    entry_id = previous_id + 1
    timestamp = _utc_now()

    entry_hash = _sha256(
        _entry_material(
            entry_id,
            previous_hash,
            timestamp,
            entry_type,
            payload_text,
        )
    )

    conn.execute(
        '''
        INSERT INTO ledger_entries
            (id, ts, entry_type, payload, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?)
        ''',
        (
            entry_id,
            timestamp,
            entry_type,
            payload_text,
            previous_hash,
            entry_hash,
        ),
    )

    return {
        'id': entry_id,
        'ts': timestamp,
        'entry_type': entry_type,
        'payload': payload,
        'prev_hash': previous_hash,
        'entry_hash': entry_hash,
    }


def append_entry(entry_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    payload_text = _validated_entry(entry_type, payload)

    conn = _connect()
    try:
        conn.execute('BEGIN IMMEDIATE')
        entry = _insert_entry(conn, entry_type, payload, payload_text)
        conn.commit()
        return entry
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@contextlib.contextmanager
def write_transaction() -> Iterator[sqlite3.Connection]:
    """One IMMEDIATE transaction on ledger.db: everything inside commits together or not at all.

    Use append_entry_in() for ledger entries inside it; append_entry() opens its own
    connection and would wait on this transaction's write lock.
    """
    conn = _connect()
    try:
        conn.execute('BEGIN IMMEDIATE')
        yield conn
        conn.execute('COMMIT')
    except BaseException:
        if conn.in_transaction:
            conn.execute('ROLLBACK')
        raise
    finally:
        conn.close()


def append_entry_in(conn: sqlite3.Connection, entry_type: str,
                    payload: dict[str, Any]) -> dict[str, Any]:
    """Append an entry inside a write_transaction(), atomically with the caller's other writes."""
    return checked_entry(entry_type, payload)(conn)


def checked_entry(entry_type: str, payload: dict[str, Any]) -> Callable[[sqlite3.Connection], dict[str, Any]]:
    """Check an entry now, or raise ValueError; what this returns appends it inside a
    write_transaction(), so that nobody else waits for the check."""
    payload_text = _validated_entry(entry_type, payload)

    def append(conn: sqlite3.Connection) -> dict[str, Any]:
        if not conn.in_transaction:
            raise RuntimeError('an entry is appended inside an open write_transaction()')
        return _insert_entry(conn, entry_type, payload, payload_text)

    return append


def _validate_stored_payload(payload: str) -> None:
    raw = payload.encode('utf-8')
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise ValueError('stored payload exceeds maximum size')
    parsed = json.loads(payload)
    if not isinstance(parsed, dict):
        raise ValueError('stored payload is not an object')


def _ledger_rows(conn: sqlite3.Connection) -> sqlite3.Cursor:
    return conn.execute(
        'SELECT id, ts, entry_type, payload, prev_hash, entry_hash '
        'FROM ledger_entries ORDER BY id ASC'
    )


@contextlib.contextmanager
def _ledger_snapshot() -> Iterator[sqlite3.Cursor]:
    """Every ledger row in order, one at a time, from ONE read (a single SQLite snapshot, even
    under concurrent appends)."""
    # The rows are closed by themselves: a cursor that was not read to its end, and that somebody
    # still refers to, keeps the snapshot, and with it SQLite's log, even when conn is closed.
    with contextlib.closing(_connect()) as conn:
        _refuse_code(conn)
        with contextlib.closing(_ledger_rows(conn)) as rows:
            yield rows


class CodeInLedger(sqlite3.DatabaseError):
    """ledger.db holds something that runs by itself."""


def _refuse_code(conn: sqlite3.Connection) -> None:
    """RightsFrames puts no trigger into ledger.db, and its entries are in a table. Somebody else's
    trigger, or a view in the table's place, could change every entry on its way in, with hashes
    that fit, long after they have lost their access."""
    found = conn.execute("SELECT type, name FROM sqlite_master WHERE type = 'trigger' OR name = 'ledger_entries' "
                         "AND (type = 'view' OR sql LIKE 'CREATE VIRTUAL%') LIMIT 1").fetchone()
    if found is not None:
        raise CodeInLedger(f'ledger.db has the {found[0]} {found[1]!r}, which is not of RightsFrames and could change '
                           'what is written')


class _LedgerStates:
    """What anchors commit to at some ledger sizes: the hash of the last entry (`heads`) and the
    Merkle root over all of them (`roots`), by size. Fed every entry in order, it keeps no more
    than that. `whole` keeps the tree growing after the last of `sizes`, for root()."""

    def __init__(self, sizes: Iterable[Any] = (), whole: bool = False) -> None:
        self.heads: dict[int, str] = {0: '0' * 64}
        self.roots: dict[int, str] = {0: _merkle.EMPTY_ROOT}
        self.count, self.head = 0, '0' * 64  # of the last entry it was fed
        self._sizes = {size for size in sizes if type(size) is int and size > 0}
        self.last = max(self._sizes, default=0)
        self._whole = whole
        self._tree: _merkle.CompactRange | None = _merkle.CompactRange()

    def add(self, entry_id: int, entry_hash: str) -> None:
        self.count, self.head = entry_id, entry_hash
        if entry_id in self._sizes:
            self.heads[entry_id] = entry_hash
        tree = self._tree
        if tree is None or not self._whole and tree.size >= self.last:
            return
        try:
            tree.append(entry_hash)
        except ValueError:  # no hash at all: there is no root from here on
            self._tree = None
            return
        if tree.size in self._sizes:
            self.roots[tree.size] = tree.root()

    def root(self) -> str:
        """The Merkle root over every entry it was fed (`whole` only)."""
        if self._tree is None:
            raise ValueError('an entry has no entry hash')
        return self._tree.root()


def _states_at(conn: sqlite3.Connection, sizes: Iterable[Any]) -> _LedgerStates:
    """The states of a ledger at `sizes`, from its entry hashes as they are stored."""
    states = _LedgerStates(sizes)
    for entry_id, entry_hash in conn.execute(
            'SELECT id, entry_hash FROM ledger_entries WHERE id <= ? ORDER BY id ASC', (states.last,)):
        states.add(entry_id, str(entry_hash))
    return states


def verify_chain() -> tuple[bool, str]:
    return _check_chain()


def _check_chain(states: _LedgerStates | None = None) -> tuple[bool, str]:
    """Verify every entry in one read; `states`, if given, learns the entries that verified."""
    try:
        with _ledger_snapshot() as rows:
            return _check_chain_rows(rows, states)
    except CodeInLedger as exc:
        return False, str(exc)
    except sqlite3.DatabaseError as exc:
        LOG.warning('the ledger cannot be read: %s', exc)
        return False, LEDGER_UNREADABLE


def _check_chain_rows(rows: Iterable[tuple[Any, ...]],
                      states: _LedgerStates | None = None) -> tuple[bool, str]:
    expected_id = 1
    expected_previous = '0' * 64

    for row in rows:
        entry_id, timestamp, entry_type, payload, prev_hash, entry_hash = row

        if entry_id != expected_id:
            return False, f'id discontinuity at {entry_id}'

        if prev_hash != expected_previous:
            return False, f'previous hash mismatch at {entry_id}'

        try:
            _validate_stored_payload(payload)
        except Exception:
            return False, f'payload invalid at {entry_id}'

        expected_hash = _sha256(
            _entry_material(
                entry_id,
                prev_hash,
                timestamp,
                entry_type,
                payload,
            )
        )

        if expected_hash != entry_hash:
            return False, f'hash mismatch at {entry_id}'

        if states is not None:
            states.add(entry_id, entry_hash)
        expected_previous = entry_hash
        expected_id += 1

    return True, f'verified {expected_id - 1} entries'


@contextlib.contextmanager
def _anchor_lock() -> Iterator[None]:
    _secure_directory()
    with exclusive_file_lock(LOCK_PATH):
        _durable.finish_append(ANCHOR_PATH)  # of an anchor, by a program that a power loss or a kill ended
        yield


class AnchorLogTornError(ValueError):
    """The anchor log ends in an incomplete line: an append was interrupted (crash, power loss)."""


ANCHOR_TORN_MESSAGE = ('anchor log ends with an incomplete line from an interrupted write; '
                       'run tools/rf_repair_anchor_log.py')


def _anchor_log_is_torn() -> bool:
    if not ANCHOR_PATH.exists():
        return False
    with ANCHOR_PATH.open('rb') as handle:
        if handle.seek(0, os.SEEK_END) == 0:
            return False
        handle.seek(-1, os.SEEK_END)
        return handle.read(1) != b'\n'


def anchor_append_broke_off() -> bool:
    """Whether repair_anchor_log() has something to do. While another process adds an anchor this
    says so too: repair_anchor_log() waits for it, and changes nothing then."""
    return _durable.append_broke_off(ANCHOR_PATH) or _anchor_log_is_torn()


def _read_anchors() -> _anchorlog.AnchorLog:
    """The anchor log, once every line of it is known to be an object. Nothing of it is held in
    memory: each look at an anchor reads it again."""
    anchors = _anchorlog.AnchorLog(ANCHOR_PATH)
    # Every anchor is written as one line ending in a newline. A missing final newline
    # means an append was cut short; refuse to parse (or append after) a torn tail.
    if anchors.torn:
        raise AnchorLogTornError(ANCHOR_TORN_MESSAGE)
    try:
        for _ in anchors:
            pass
    except _anchorlog.AnchorLogError:
        if _durable.append_broke_off(ANCHOR_PATH):
            raise AnchorLogTornError(ANCHOR_TORN_MESSAGE) from None
        raise
    return anchors


def _legacy_anchor_hash(core: dict[str, Any]) -> str:
    return _sha256(
        json.dumps(
            core,
            sort_keys=True,
        ).encode('utf-8')
    )


def _canonical_anchor_hash(core: dict[str, Any]) -> str:
    encoded = _canonical_json(core).encode('utf-8')
    if len(encoded) > MAX_ANCHOR_CORE_BYTES:
        raise ValueError('anchor core exceeds maximum size')
    return _sha256(encoded)

def _append_anchor_line(anchor: dict[str, Any]) -> None:
    _secure_directory()
    line = (_canonical_json(anchor) + '\n').encode('utf-8')

    if len(line) > MAX_ANCHOR_LINE_BYTES:
        raise ValueError('anchor exceeds maximum size')
    # Past these limits neither the node nor the verifier would read the log any more.
    if ANCHOR_PATH.exists() and ANCHOR_PATH.stat().st_size + len(line) > MAX_ANCHOR_BYTES \
            or anchor.get('seq', 0) > MAX_ANCHORS:
        raise ValueError('the anchor log is full; nothing was written')

    _durable.append_lines(ANCHOR_PATH, line)


def _select_slh_signer(pq_signer: tuple[Any, str] | None) -> tuple[Any, str] | None:
    """The SLH-DSA signer of a hybrid anchor of suite v6, or None (suite v5, or not hybrid)."""
    if pq_signer is None or node_suite() is not _keys.SUITE_V6:
        return None
    try:
        return load_or_create_slh_keypair()
    except (RuntimeError, TypeError) as exc:
        raise ValueError(f'SLH-DSA anchor signing unavailable: {exc}') from exc


def _select_pq_signer(anchors: Sequence[dict[str, Any]]) -> tuple[Any, str] | None:
    """Decide whether the next anchor is hybrid; refuse any post-quantum downgrade."""
    mode = pq_mode()
    already_pq = any(item.get('schema') in HYBRID_SCHEMAS for item in anchors)
    if mode == 'off':
        if already_pq:
            raise ValueError('ledger already has post-quantum anchors; '
                             'RF_PQ_SIGNING=off would downgrade it')
        return None
    if mode == 'auto' and not already_pq and not pq_available():
        return None
    try:
        return load_or_create_pq_keypair()
    except (RuntimeError, TypeError) as exc:
        raise ValueError(f'post-quantum anchor signing unavailable: {exc}') from exc


def _verified_ledger(anchors: Sequence[dict[str, Any]]) -> _LedgerStates:
    """The state to anchor after `anchors`: a ledger that does not verify is a ValueError.

    One read verifies the entries, takes the head and builds the Merkle tree, so an entry
    written (or forged) after verification can never be signed unverified.
    """
    states = _LedgerStates([anchors[-1].get('ledger_count')] if anchors else (), whole=True)
    ok, reason = _check_chain(states)
    if not ok:
        raise ValueError(f'ledger verification failed: {reason}')
    return states


def _check_extends_newest_anchor(states: _LedgerStates, anchors: Sequence[dict[str, Any]],
                                 created_at: str) -> None:
    """Refuse to anchor state that contradicts what the newest anchor already signed.

    The newest anchor commits to the entry hash at its ledger_count and, through the
    hash chain, to every entry before it. A ledger that is shorter than that, or holds
    another hash at that position, was truncated or rewritten after it was signed (or
    restored from an older copy). A new anchor over it would put a valid signature on
    the divergent history, and no verifier accepts such an anchor after its
    predecessor, so the anchor log could never verify again. The same is true of an
    anchor dated before its predecessor, which the independent verifier rejects.

    `states` comes from _verified_ledger (ids 1..n, hashes chained). This is a
    consistency guard for the signer, not a defence against an attacker who can
    rewrite the data directory, anchor log included: only anchor pins held elsewhere
    detect that.
    """
    if not anchors:
        return
    seq = len(anchors)
    newest = anchors[-1]
    count = newest.get('ledger_count')
    head = newest.get('ledger_head')
    previous_created = newest.get('created_at')
    if (not isinstance(count, int) or isinstance(count, bool) or count < 0
            or not isinstance(head, str) or not isinstance(previous_created, str)
            or not isinstance(newest.get('anchor_hash'), str)):
        raise ValueError(f'anchor {seq} is malformed; refusing to anchor after it')
    if count > states.count:
        raise ValueError(f'ledger has {states.count} entries but anchor {seq} signed {count}; '
                         'refusing to anchor a truncated ledger')
    if states.heads[count] != head:
        raise ValueError(f'ledger entry {count} differs from the head signed by anchor {seq}; '
                         'refusing to anchor rewritten history')
    if created_at < previous_created:
        raise ValueError(f'system clock ({created_at}) is behind anchor {seq} '
                         f'({previous_created}); correct the clock before anchoring')


def next_key_path() -> Path:
    return DATA_DIR / NEXT_KEY_NAME


def _record_suite(record: dict[str, Any]) -> _keys.Suite:
    """The key suite of a next-key record or kit manifest: rf.next-key.v2 is suite v6."""
    return _keys.SUITE_V6 if record.get('schema') == NEXT_KEY_SCHEMA_V2 else _keys.SUITE_V5


def _record_digest(record: dict[str, Any]) -> str | None:
    """The commitment a next-key record's key ids imply, or None if they are malformed."""
    ids = [record.get('key_id'), record.get('pq_key_id')]
    if _record_suite(record).slh is not None:
        ids.append(record.get('slh_key_id'))
    elif 'slh_key_id' in record:
        return None
    names = [i for i in ids if isinstance(i, str)]
    return _rotation.next_key_digest(*names) if len(names) == len(ids) else None


def _read_next_key() -> dict[str, Any] | None:
    path = next_key_path()
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text(encoding='utf-8'))
    except ValueError as exc:
        raise ValueError(f'{NEXT_KEY_NAME} is not JSON') from exc
    if (not isinstance(record, dict) or record.get('schema') not in NEXT_KEY_SCHEMAS.values()
            or _record_digest(record) is None
            or record.get('next_key_digest') != _record_digest(record)
            or ('custody' in record and not _valid_custody(record['custody'], _record_suite(record)))):
        raise ValueError(f'{NEXT_KEY_NAME} is malformed')
    return record


def _check_node_keys_sign_newest(anchors: Sequence[dict[str, Any]], key_id: str,
                                 pq_signer: tuple[Any, str] | None,
                                 slh_signer: tuple[Any, str] | None = None) -> None:
    """The node's keys must be the keys of the newest anchor's key period."""
    if not anchors:
        return
    newest = anchors[-1]
    if ('key_id' in newest and newest.get('key_id') != key_id) or (
            pq_signer is not None and 'pq_key_id' in newest
            and newest.get('pq_key_id') != pq_signer[1]) or (
            'slh_key_id' in newest and newest.get('slh_key_id') != (slh_signer[1] if slh_signer else None)):
        raise ValueError(f'the node keys did not sign anchor {len(anchors)}; if a key rotation '
                         'was interrupted, finish it: tools/rf_rotate_keys.py rotate --kit KIT')


def _next_commitment(anchors: Sequence[dict[str, Any]], key_id: str,
                     pq_signer: tuple[Any, str] | None,
                     slh_signer: tuple[Any, str] | None = None,
                     at: str | None = None) -> tuple[str | None, dict[str, Any] | None]:
    """The next_key_digest a new anchor dated `at` must carry (None for an anchor without
    one) and the kit replacement it must restate (None if there is none pending).

    Within a key period the commitment is the one its first committing anchor made, or a
    kit replacement's once that took effect. While a replacement is pending, every anchor
    commits to its new keys and restates it. A period without a commitment starts
    committing as soon as next keys are prepared (next_key.json). A suite v6 ledger can
    commit only to suite v6 keys.
    """
    state = _rotation.commitment_state(anchors, at)
    pending = state['pending']
    restate: dict[str, Any] | None = None
    if pending is not None:
        commitment = pending['next_key_digest']
        restate = {'replaced_at': pending['replaced_at'], 'replaces': pending['replaces'],
                   'effective_at': pending['effective_at']}
    else:
        commitment, since = state['commitment'], state['since']
        staged = _read_next_key()
        if commitment is None and staged is not None:
            if slh_signer is not None and _record_suite(staged) is not _keys.SUITE_V6:
                raise ValueError(f'{NEXT_KEY_NAME} names suite v5 keys (Ed25519 + ML-DSA-65); a '
                                 'node that signs rf.anchor.v6 cannot rotate back to them: prepare '
                                 'new next keys with --replace')
            commitment = staged['next_key_digest']
        elif commitment is not None and staged is not None and staged['next_key_digest'] != commitment \
                and state['replaced_at'] is None:  # after a kit replacement, the old record is stale
            raise ValueError(f'{NEXT_KEY_NAME} names other keys than the next keys committed at '
                             f'anchor {since}; a key period cannot change its commitment')
    if commitment is None:
        return None, None
    if pq_signer is None:
        raise ValueError('next-key commitments (rf.anchor.v5 and v6) need post-quantum signing')
    if commitment == _rotation.next_key_digest(key_id, pq_signer[1],
                                               slh_signer[1] if slh_signer else None):
        raise ValueError('the prepared next keys are the current keys')
    return commitment, restate


def create_anchor() -> dict[str, Any]:
    private, _, key_id = load_or_create_keypair()
    init_db()
    with _anchor_lock():
        return _append_anchor(private, key_id, _read_anchors())


def _append_anchor(private: Any, key_id: str, anchors: Sequence[dict[str, Any]],
                   replacement: tuple[str, dt.timedelta] | None = None) -> dict[str, Any]:
    """Sign and append the next anchor after `anchors`; the caller holds the anchor lock.

    `replacement` = (next_key_digest, wait) makes it the anchor of a kit replacement: it
    commits to `next_key_digest`, which replaces the commitment in force once `wait` has
    passed (replace_lost_kit). An anchor that restates a pending replacement, or makes
    one, is checked against the key-period rules before it is written.
    """
    ledger = _verified_ledger(anchors)
    created_at = _utc_now()
    _check_extends_newest_anchor(ledger, anchors, created_at)
    pq_signer = _select_pq_signer(anchors)
    slh_signer = _select_slh_signer(pq_signer)
    _check_node_keys_sign_newest(anchors, key_id, pq_signer, slh_signer)
    commitment, kit_replacement = _next_commitment(anchors, key_id, pq_signer, slh_signer,
                                                   created_at)
    previous_anchor_hash = (
        anchors[-1]['anchor_hash'] if anchors else '0' * 64
    )

    sequence = len(anchors) + 1
    if replacement is not None:
        replaced = _rotation.commitment_state(anchors, created_at)['commitment']
        if kit_replacement is not None or replaced is None or commitment != replaced:
            raise ValueError('a kit replacement needs next keys committed by an anchor and no '
                             'other replacement pending')
        new_digest, wait = replacement
        effective = _rotation.parse_time(created_at)
        if effective is None:
            raise ValueError(f'the system clock gave a malformed time ({created_at})')
        kit_replacement = {'replaced_at': sequence, 'replaces': replaced,
                           'effective_at': _rotation.format_time(effective + wait)}
        commitment = new_digest

    core: dict[str, Any] = {
        'schema': ANCHOR_SCHEMA_V2,
        'seq': sequence,
        'created_at': created_at,
        'ledger_count': ledger.count,
        'ledger_head': ledger.head,
        'prev_anchor_hash': previous_anchor_hash,
        'key_id': key_id,
    }
    if pq_signer is not None:
        core['schema'] = ANCHOR_SCHEMA_V5 if commitment else ANCHOR_SCHEMA_V4
        core['pq_key_id'] = pq_signer[1]
        core['merkle_root'] = ledger.root()
        if commitment:
            core['next_key_digest'] = commitment
        if slh_signer is not None:
            # Suite v6: every v6 anchor carries next_key_digest, null until a commitment.
            core['schema'] = ANCHOR_SCHEMA_V6
            core['next_key_digest'] = commitment
            core['slh_key_id'] = slh_signer[1]
        if kit_replacement is not None:
            core[_rotation.KIT_REPLACEMENT] = kit_replacement

    anchor_hash = _canonical_anchor_hash(core)
    signed = anchor_hash.encode('ascii')
    signature = private.sign(signed)

    anchor = {
        **core,
        'anchor_hash': anchor_hash,
        'signature': base64.b64encode(signature).decode('ascii'),
    }
    if pq_signer is not None:
        pq_signature = pq_signer[0].sign(signed, PQ_CONTEXTS[core['schema']])
        anchor['pq_signature'] = base64.b64encode(pq_signature).decode('ascii')
    if slh_signer is not None:
        # Hedged SLH-DSA, verified before it is returned (or by the signer command's caller).
        slh_signature = slh_signer[0].sign(signed, SLH_CONTEXT)
        anchor['slh_signature'] = base64.b64encode(slh_signature).decode('ascii')
    if kit_replacement is not None:
        # Never write an anchor the key-period rules (and so every verifier) would refuse.
        periods = _rotation.KeyPeriods.for_log(anchors, key_id, core['pq_key_id'],
                                               core.get('slh_key_id'))
        for index, item in enumerate(itertools.chain(anchors, [anchor]), 1):
            periods.anchor(item, index)
            periods.signed(item.get('schema') in HYBRID_SCHEMAS)

    _append_anchor_line(anchor)

    return anchor


class _AnchorsUnverifiable(Exception):
    """The anchor log cannot even be read, or the node's key not opened: why, in words for /health."""


def _anchors_and_key_id(node_key_id: Callable[[], str]) -> tuple[_anchorlog.AnchorLog, str]:
    try:
        key_id = node_key_id()
        return _read_anchors(), key_id
    except (AnchorLogTornError, _AnchorsUnverifiable) as exc:
        raise _AnchorsUnverifiable(str(exc)) from exc
    except Exception as exc:
        LOG.warning('the anchors cannot be verified: %s', exc)
        raise _AnchorsUnverifiable('anchor verification initialization failed') from exc


def _signing_key_id() -> str:
    """The node's key id. A node that signs opens its key for it, so that a key which no longer
    opens is noticed before the next anchor."""
    return load_or_create_keypair()[2] if signing() else _public_key_id()


def _public_key_id() -> str:
    if not PUBLIC_KEY_PATH.exists() and not (ANCHOR_PATH.exists() and ANCHOR_PATH.stat().st_size):
        return ''  # a new node: nothing is signed yet
    key_id = _node_public_ids()[1]
    if KEY_ID_PATH.exists() and KEY_ID_PATH.read_text(encoding='utf-8').strip() != key_id:
        raise _AnchorsUnverifiable('signing key identity mismatch')
    return key_id


def verify_anchors() -> tuple[bool, str]:
    """Verify the anchor log; also fails when a node that signs cannot open its key (health)."""
    try:
        anchors, key_id = _anchors_and_key_id(_signing_key_id)
    except _AnchorsUnverifiable as exc:
        return False, str(exc)
    return _verify_anchor_records(anchors, key_id)


def verify_anchor_log() -> tuple[bool, str]:
    """Verify the anchor log with the node's public keys only, wherever its private keys are.

    For tools that run while keys move into a device: the signer variable is then set
    for the device's new key while the current key is still a file, which signing (and
    so verify_anchors) refuses as ambiguous.
    """
    try:
        anchors, key_id = _anchors_and_key_id(_public_key_id)
    except _AnchorsUnverifiable as exc:
        return False, str(exc)
    return _verify_anchor_records(anchors, key_id)


def verify_node() -> tuple[tuple[bool, str], tuple[bool, str]]:
    """What verify_chain() and verify_anchors() say, from one read of the ledger."""
    # Anchors first, so that concurrently appended anchors never outrun the ledger's snapshot.
    try:
        anchors, key_id = _anchors_and_key_id(_signing_key_id)
    except _AnchorsUnverifiable as exc:
        return verify_chain(), (False, str(exc))
    survey = _survey_anchors(anchors)
    states = _LedgerStates(survey.sizes)
    chain = _check_chain(states)
    # After an entry that does not verify, the anchors are compared with the hashes as stored.
    return chain, _verify_anchor_records(anchors, key_id, survey, states if chain[0] else None)


def verify_existing_ledger() -> tuple[tuple[bool, str], tuple[bool, str]]:
    """Check an existing ledger and its anchors using public keys and one read transaction."""
    # Read anchors first so concurrently appended anchors never outrun the DB snapshot.
    anchors = _read_anchors()
    survey = _survey_anchors(anchors)
    states = _LedgerStates(survey.sizes)
    uri = DB_PATH.as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as conn:
        try:
            _refuse_code(conn)
        except CodeInLedger as exc:
            return (False, str(exc)), (False, 'anchor checks skipped after chain failure')
        chain = _check_chain_rows(_ledger_rows(conn), states)
    if not chain[0]:
        return chain, (False, 'anchor checks skipped after chain failure')
    if not len(anchors):
        return chain, (True, NO_ANCHORS)
    public_key = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
    if not isinstance(public_key, Ed25519PublicKey):
        return chain, (False, 'expected an Ed25519 public key')
    key_id = _key_id(public_key.public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw))
    if KEY_ID_PATH.exists() and KEY_ID_PATH.read_text(encoding='utf-8').strip() != key_id:
        return chain, (False, 'signing key identity mismatch')
    return chain, _verify_anchor_records(anchors, key_id, survey, states, public_key)


class _AnchorSurvey(NamedTuple):
    """What verifying an anchor log needs to know before its first anchor."""
    sizes: set[int]                         # the ledger sizes its anchors name
    first_hybrid: int | None                # the first anchor with a post-quantum signature
    first_v6: int | None                    # the first one of signature suite v6
    rotations: list[tuple[int, dict[str, Any]]]  # they carry the keys of the other key periods


def _survey_anchors(anchors: Iterable[dict[str, Any]]) -> _AnchorSurvey:
    sizes: set[int] = set()
    first_hybrid = first_v6 = None
    rotations = []
    for index, anchor in enumerate(anchors, 1):
        if type(anchor.get('ledger_count')) is int:
            sizes.add(anchor['ledger_count'])
        schema: Any = anchor.get('schema')
        if first_hybrid is None and schema in HYBRID_SCHEMAS:
            first_hybrid = index
        if first_v6 is None and schema == ANCHOR_SCHEMA_V6:
            first_v6 = index
        if _rotation.is_rotation(anchor):
            rotations.append((index, anchor))
    return _AnchorSurvey(sizes, first_hybrid, first_v6, rotations)


def _anchor_fields(anchor: dict[str, Any]) -> tuple[tuple[str, ...], set[str]]:
    """The hashed core fields and the signature fields an anchor of its schema must have."""
    schema = anchor.get('schema')
    if 'key_id' not in anchor:
        return ANCHOR_CORE_LEGACY, {'anchor_hash', 'signature'}
    if schema in COMMITTING_SCHEMAS:
        v6 = schema == ANCHOR_SCHEMA_V6
        rotating = 'rotation' in anchor
        # A kit replacement is checked by the key-period rules (rf_rotation.kit_replacement_of).
        replacing = _rotation.KIT_REPLACEMENT in anchor
        return ((ANCHOR_CORE_V6 if v6 else ANCHOR_CORE_V5) + (('rotation',) if rotating else ())
                + ((_rotation.KIT_REPLACEMENT,) if replacing else ()),
                {'anchor_hash', 'signature', 'pq_signature'} | ({'slh_signature'} if v6 else set())
                | set(_rotation.rotation_signature_fields(anchor)))
    if schema == ANCHOR_SCHEMA_V4:
        return ANCHOR_CORE_V4, {'anchor_hash', 'signature', 'pq_signature'}
    if schema == ANCHOR_SCHEMA_V3:
        return ANCHOR_CORE_V3, {'anchor_hash', 'signature', 'pq_signature'}
    return ANCHOR_CORE_V2, {'anchor_hash', 'signature'}


def _period_public_keys(rotations: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Public key objects of every earlier key period, from the rotation anchors."""
    keys: dict[str, Any] = {}
    for anchor in rotations:
        parsed = _rotation.parse_rotation(anchor)
        for prefix, suite in (('', parsed['suite']), ('prev_', parsed['prev_suite'])):
            keys[parsed[f'{prefix}key_id']] = Ed25519PublicKey.from_public_bytes(parsed[f'{prefix}ed_raw'])
            keys[parsed[f'{prefix}pq_key_id']] = _keys.public_from_raw(suite.pq, parsed[f'{prefix}pq_raw'])
            if suite.slh is not None:
                keys[parsed[f'{prefix}slh_key_id']] = _keys.public_from_raw(
                    suite.slh, parsed[f'{prefix}slh_raw'])
    return keys


# SLH-DSA verification is pure Python (about 2 ms a signature), and a long-running node
# verifies its whole anchor log on every /health probe. A signature that verified once
# verifies again, so successes are remembered by the digest of exactly what was verified.
_SLH_VERIFIED: set[bytes] = set()
_SLH_VERIFIED_LIMIT = 200000


def _verify_slh(public: Any, signature: bytes, message: bytes, context: bytes) -> None:
    """Raise InvalidSignature unless `signature` is a valid SLH-DSA signature."""
    digest = hashlib.sha256(_keys.raw_public(public) + hashlib.sha256(signature).digest()
                            + bytes([len(context)]) + context + message).digest()
    if digest in _SLH_VERIFIED:
        return
    public.verify(signature, message, context)
    if len(_SLH_VERIFIED) >= _SLH_VERIFIED_LIMIT:
        _SLH_VERIFIED.clear()
    _SLH_VERIFIED.add(digest)


def _verify_anchor_records(anchors: Sequence[dict[str, Any]], current_key_id: str,
                           survey: _AnchorSurvey | None = None,
                           states: _LedgerStates | None = None,
                           public_key: Ed25519PublicKey | None = None) -> tuple[bool, str]:
    """Verify every anchor and compare it with the ledger: with `states`, its states at the
    survey's sizes, or with the entry hashes as they are stored."""
    if not len(anchors):
        return True, NO_ANCHORS
    previous_anchor_hash = '0' * 64
    previous_ledger_count = 0
    previous_created = ''
    seen_pq = False
    seen_merkle = False
    seen_v6 = False
    claims: list[tuple[int, str, str | None]] = []  # each anchor's ledger count, head and root

    # The node's keys are the keys of the newest key period; earlier periods' public keys
    # come from the rotation anchors, which carry them.
    node_pq: tuple[Any, str] | None = None
    node_slh: tuple[Any, str] | None = None
    survey = survey or _survey_anchors(anchors)
    first_hybrid, first_v6 = survey.first_hybrid, survey.first_v6
    rotations = [anchor for _, anchor in survey.rotations]
    if first_hybrid is not None:
        try:
            node_pq = load_pq_public_key()
            node_slh = load_slh_public_key()
        except Exception:
            return False, 'post-quantum verification unavailable'
        if node_pq is None:
            return False, f'post-quantum public key missing for anchor {first_hybrid}'
        if first_v6 is not None and node_slh is None:
            return False, f'SLH-DSA public key missing for anchor {first_v6}'
    try:
        period_keys = _period_public_keys(rotations)
        periods = _rotation.KeyPeriods.for_log(rotations, current_key_id,
                                               node_pq[1] if node_pq else None,
                                               node_slh[1] if node_slh else None)
    except _rotation.RotationError:
        return False, ROTATION_FAILED.format(index=survey.rotations[0][0])
    except Exception:
        return False, 'anchor verification initialization failed'
    if public_key is not None:
        period_keys[current_key_id] = public_key
    if node_pq is not None:
        period_keys[node_pq[1]] = node_pq[0]
    if node_slh is not None:
        period_keys[node_slh[1]] = node_slh[0]

    for index, anchor in enumerate(anchors, 1):
        try:
            sequence = int(anchor['seq'])
            ledger_count = int(anchor['ledger_count'])
            ledger_head = str(anchor['ledger_head'])
            previous_hash = str(anchor['prev_anchor_hash'])
            anchor_hash = str(anchor['anchor_hash'])
            signature = _b64_canonical(anchor['signature'])
        except Exception:
            return False, f'anchor {index} malformed'

        if sequence != index:
            return False, f'anchor sequence mismatch at {index}'

        if previous_hash != previous_anchor_hash:
            return False, f'anchor chain broken at {index}'

        if ledger_count < previous_ledger_count:
            return False, f'ledger count regressed at anchor {index}'

        # Same rule and same wording as the independent verifier, so a ledger the
        # verifier would reject is not reported healthy here.
        created = anchor.get('created_at')
        if not isinstance(created, str):
            return False, f'anchor {index} malformed'
        if created < previous_created:
            return False, f'anchor time regressed at {index}'

        legacy = 'key_id' not in anchor
        schema: Any = anchor.get('schema')
        hybrid = schema in HYBRID_SCHEMAS
        merkle = schema in MERKLE_SCHEMAS
        v6 = schema == ANCHOR_SCHEMA_V6
        root = None

        if legacy and hybrid:
            return False, f'anchor {index} claims {schema} without a key identity'
        if seen_pq and not hybrid:
            return False, f'post-quantum downgrade at anchor {index}'
        if seen_merkle and not merkle:
            return False, f'merkle commitment downgrade at anchor {index}'
        if seen_v6 and not v6:
            return False, f'signature suite downgrade at anchor {index}'

        fields, signatures = _anchor_fields(anchor)
        if not legacy and set(anchor) - set(fields) - signatures:
            return False, f'anchor {index} has unexpected fields'
        try:
            periods.anchor(anchor, index)
        except _rotation.RotationError:
            return False, ROTATION_FAILED.format(index=index)
        key_id, pq_key_id, slh_key_id = periods.ids

        try:
            if legacy:
                core = {key: anchor[key] for key in ANCHOR_CORE_LEGACY}
                expected_hash = _legacy_anchor_hash(core)
            else:
                if anchor.get('key_id') != key_id:
                    return False, f'key identity mismatch at anchor {index}'
                core = {key: anchor[key] for key in fields}
                expected_hash = _canonical_anchor_hash(core)
                if merkle:
                    root = anchor['merkle_root']
                    if not isinstance(root, str) or len(root) != 64 or \
                            root.strip('0123456789abcdef'):
                        return False, f'anchor {index} malformed'
        except (KeyError, ValueError):
            return False, f'anchor {index} malformed'

        if expected_hash != anchor_hash:
            return False, f'anchor hash mismatch at {index}'

        try:
            if key_id not in period_keys:
                # The node's own Ed25519 key, loaded on first use.
                if key_id != current_key_id:
                    raise LookupError(key_id)
                period_keys[key_id] = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
            period_keys[key_id].verify(signature, anchor_hash.encode('ascii'))
        except Exception:
            return False, f'anchor signature invalid at {index}'

        if hybrid:
            if anchor.get('pq_key_id') != pq_key_id or pq_key_id is None or pq_key_id not in period_keys:
                return False, f'post-quantum key identity mismatch at anchor {index}'
            try:
                pq_signature = _b64_canonical(anchor['pq_signature'])
                period_keys[pq_key_id].verify(pq_signature, anchor_hash.encode('ascii'),
                                              PQ_CONTEXTS[schema])
            except Exception:
                return False, f'post-quantum signature invalid at anchor {index}'
            seen_pq = True
            seen_merkle = seen_merkle or merkle
        if v6:
            if anchor.get('slh_key_id') != slh_key_id or slh_key_id is None or slh_key_id not in period_keys:
                return False, f'SLH-DSA key identity mismatch at anchor {index}'
            try:
                _verify_slh(period_keys[slh_key_id], _b64_canonical(anchor['slh_signature']),
                            anchor_hash.encode('ascii'), SLH_CONTEXT)
            except Exception:
                return False, f'SLH-DSA signature invalid at anchor {index}'
            seen_v6 = True
        periods.signed(hybrid)

        # Compared with the ledger once the signature chain is verified (below).
        claims.append((ledger_count, ledger_head, root))
        previous_anchor_hash = anchor_hash
        previous_ledger_count = ledger_count
        previous_created = created

    if periods.rotations and periods.ids != (current_key_id, node_pq[1] if node_pq else None,
                                             node_slh[1] if node_slh else None):
        return False, ('the node keys are not the keys of the newest key period; if a key '
                       'rotation was interrupted, finish it: tools/rf_rotate_keys.py rotate --kit KIT')

    if states is None:
        try:
            with contextlib.closing(_connect()) as conn:
                states = _states_at(conn, survey.sizes)
        except sqlite3.DatabaseError as exc:
            LOG.warning('the ledger cannot be read: %s', exc)
            return False, LEDGER_UNREADABLE
    for index, (count, head, _) in enumerate(claims, 1):
        if count not in states.heads:
            return False, f'anchor {index} references missing ledger entry {count}'
        if states.heads[count] != head:
            return False, f'anchor {index} ledger head differs from ledger entry {count}'
    for index, (count, _, root) in enumerate(claims, 1):
        if root is not None and count not in states.roots:
            return False, 'merkle commitment references missing ledger entries'
        if root is not None and states.roots[count] != root:
            return False, f'merkle root mismatch at anchor {index}'
    return True, f'verified {len(claims)} anchors'


def _write_kit_file(directory: Path, name: str, data: bytes) -> None:
    """Create one file of a rotation kit: mode 0600, never overwriting, fsynced."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(directory / name, flags, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _kit_directory(kit_dir: str | Path) -> Path:
    path = Path(kit_dir).absolute()
    if path.resolve() == DATA_DIR.resolve():
        raise ValueError('a rotation kit must not be the data directory itself; keep it off the node')
    return path


def _custody(device_roles: Any, suite: _keys.Suite = _keys.SUITE_V5) -> dict[str, str]:
    """Where each key of a kit lives: 'device' for the roles named, 'file' for the others."""
    roles = tuple(device_roles or ())
    unknown = sorted(set(roles) - set(suite.roles))
    if unknown:
        raise ValueError(f'unknown key role {unknown[0]!r}; the roles of suite {suite.name} keys are '
                         f'{", ".join(suite.roles)}')
    return {role: 'device' if role in roles else 'file' for role in suite.roles}


def _valid_custody(custody: Any, suite: _keys.Suite = _keys.SUITE_V5) -> bool:
    return (isinstance(custody, dict) and set(custody) == set(suite.roles)
            and all(custody[role] in KIT_CUSTODY for role in suite.roles))


def _raw_public(public: Any) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _load_public_key(path: Path, role: str) -> Any:
    """A role's public key from a SubjectPublicKeyInfo PEM file, of the right type."""
    alg = _keys.ALGORITHMS[role]
    data = path.read_bytes()  # FileNotFoundError reaches the caller
    if alg in (_keys.MLDSA65, _keys.MLDSA87) and _pq_module() is None:
        raise ValueError(f'{path} holds an {alg.name} key, which this cryptography build lacks')
    try:
        return _keys.load_public_pem(alg, data)
    except ValueError:
        raise ValueError(f'{path} does not hold an {alg.name} public key') from None


def _device_signer(role: str, public: Any) -> Any:
    """Sign with a key held in a device, through the role's signer command (it is told the key id)."""
    if not _signer.configured(role):
        raise ValueError(f'the {role} key is held in a device: set {_signer.COMMAND_VARIABLES[role]} '
                         'to the command that signs with it (docs/EXTERNAL-SIGNERS.md)')
    return _signer.ExternalSigner(role, public)


def _used_key_ids(anchors: Iterable[dict[str, Any]]) -> set[str]:
    """Every key id the ledger has used, and the node's own; a kit may reuse none of them."""
    used: set[str] = set()
    for anchor in anchors:
        rotation = anchor.get('rotation')
        if not isinstance(rotation, dict):
            rotation = {}
        for value in (anchor.get('key_id'), anchor.get('pq_key_id'), anchor.get('slh_key_id'),
                      rotation.get('prev_key_id'), rotation.get('prev_pq_key_id'),
                      rotation.get('prev_slh_key_id')):
            if isinstance(value, str):
                used.add(value)
    if PUBLIC_KEY_PATH.exists():
        _, key_id, node_pq, node_slh = _node_public_ids()
        used.add(key_id)
        used.update(item[1] for item in (node_pq, node_slh) if item is not None)
    return used


_SHORT = ('ed', 'pq', 'slh')  # a kit's keys, in the order of their suite's roles


def _generate_kit(kit_dir: str | Path, device_roles: Any = (),
                  forbidden: set[str] | frozenset[str] = frozenset(),
                  suite: _keys.Suite = _keys.SUITE_V5) -> dict[str, Any]:
    """Make a rotation kit of `suite` keys in a new directory; return its manifest record.

    Each key is generated here as a file, sealed under RF_KEY_PASSPHRASE when set, unless
    its role is in `device_roles`. A device key's private key never leaves its device:
    the kit directory must already hold the public key exported from it, and the device
    must prove it holds that key by signing a random challenge before anything is
    written. Keys whose ids are in `forbidden` (keys the ledger has used) are refused.
    """
    if _pq_module() is None:
        raise ValueError('key rotation needs ML-DSA, which this cryptography build lacks')
    require_suite(suite)
    custody = _custody(device_roles, suite)
    path = _kit_directory(kit_dir)
    _durable.make_folder(path, stat.S_IRWXU)
    if (path / KIT_MANIFEST_NAME).exists():
        raise ValueError(f'{path} already holds a rotation kit; use an empty directory')
    keys: dict[str, tuple[Any, Any]] = {}
    for role in suite.roles:
        private_name, public_name = KIT_ROLE_FILES[role]
        if custody[role] == 'device':
            if (path / private_name).exists():
                raise ValueError(f'{path / private_name} exists, but the {role} key is held in a '
                                 'device: a device key\'s kit holds only its public key')
            try:
                keys[role] = (None, _load_public_key(path / public_name, role))
            except FileNotFoundError:
                raise ValueError(f'the {role} key is held in a device: first export its public '
                                 f'key to {path / public_name}') from None
        else:
            if (path / private_name).exists() or (path / public_name).exists():
                raise ValueError(f'{path} already holds a rotation kit; use an empty directory')
            private = _keys.generate(_keys.ALGORITHMS[role])
            keys[role] = (private, private.public_key())
    ids = tuple(_keys.key_id(_keys.ALGORITHMS[role], _raw_public(keys[role][1])) for role in suite.roles)
    if any(key_id in forbidden for key_id in ids):
        raise ValueError(f'{path} holds a key this ledger has used before; a kit needs new keys')
    for role in suite.roles:
        if custody[role] == 'device':
            _signer.prove_possession(_device_signer(role, keys[role][1]))
    passphrase = _keyseal.passphrase_from_env()
    record: dict[str, Any] = {'schema': NEXT_KEY_SCHEMAS[suite.name], 'key_id': ids[0], 'pq_key_id': ids[1]}
    if suite.slh is not None:
        record['slh_key_id'] = ids[2]
    record.update(next_key_digest=_rotation.next_key_digest(*ids), custody=custody,
                  created_at=_utc_now())
    for role in suite.roles:
        private, public = keys[role]
        if private is not None:
            private_name, public_name = KIT_ROLE_FILES[role]
            _write_kit_file(path, private_name, _keyseal.serialize_private_key(private, role, passphrase))
            _write_kit_file(path, public_name, _keys.public_pem(public))
    _write_kit_file(path, KIT_MANIFEST_NAME, (_canonical_json(record) + '\n').encode('utf-8'))
    # The next anchor commits to these keys, and the disk has them before that.
    for folder in (path, path.parent):
        _durable.sync_folder(folder)
    return record


def _discard_kit(kit_dir: str | Path, record: dict[str, Any]) -> None:
    """Remove what _generate_kit wrote for a kit (never a device's public key)."""
    path = _kit_directory(kit_dir)
    (path / KIT_MANIFEST_NAME).unlink(missing_ok=True)
    for role, where in record['custody'].items():
        if where == 'file':
            for name in KIT_ROLE_FILES[role]:
                (path / name).unlink(missing_ok=True)


def _read_kit(kit_dir: str | Path) -> dict[str, Any]:
    """Load a rotation kit: its keys must match its manifest.

    A file key is loaded (and unsealed). A device key is its public key; it signs through
    the device when the kit is used. The manifest's schema names the kit's key suite.
    """
    if _pq_module() is None:
        raise ValueError('key rotation needs ML-DSA, which this cryptography build lacks')
    path = _kit_directory(kit_dir)
    try:
        record = json.loads((path / KIT_MANIFEST_NAME).read_text(encoding='utf-8'))
    except FileNotFoundError as exc:
        raise ValueError(f'{path} is not a complete rotation kit: {exc.filename} is missing') from exc
    except ValueError as exc:
        raise ValueError(f'{path}: {KIT_MANIFEST_NAME} is not JSON') from exc
    if not isinstance(record, dict):
        raise ValueError(f'{path}: {KIT_MANIFEST_NAME} is malformed')
    suite = _record_suite(record)
    # Kits written before keys could be held in a device hold every key as a file.
    custody = record.get('custody', {role: 'file' for role in suite.roles})
    if not _valid_custody(custody, suite):
        raise ValueError(f'{path}: {KIT_MANIFEST_NAME} has a malformed custody field')
    kit: dict[str, Any] = {'path': path, 'custody': dict(custody), 'suite': suite, 'slh': None,
                           'slh_public': None, 'slh_raw': None}
    for role, short in zip(suite.roles, _SHORT):
        alg = _keys.ALGORITHMS[role]
        private_name, public_name = KIT_ROLE_FILES[role]
        try:
            if custody[role] == 'file':
                private = _load_private_key_file(path / private_name, role)
                if not _keys.is_private_of(alg, private):
                    raise ValueError(f'{path} holds keys of the wrong type')
                public = private.public_key()
            else:
                if (path / private_name).exists():
                    raise ValueError(f'{path / private_name} exists, but the kit says the {role} '
                                     'key is held in a device')
                private, public = None, _load_public_key(path / public_name, role)
        except FileNotFoundError as exc:
            raise ValueError(f'{path} is not a complete rotation kit: {exc.filename} is missing') from exc
        kit[short], kit[f'{short}_public'], kit[f'{short}_raw'] = private, public, _raw_public(public)
    ids = tuple(_keys.key_id(_keys.ALGORITHMS[role], kit[f'{short}_raw'])
                for role, short in zip(suite.roles, _SHORT))
    claimed = (record.get('key_id'), record.get('pq_key_id')) + \
        ((record.get('slh_key_id'),) if suite.slh else ())
    if claimed != ids:
        raise ValueError(f'{path}: the keys do not match {KIT_MANIFEST_NAME}')
    kit.update(key_id=ids[0], pq_key_id=ids[1], slh_key_id=ids[2] if suite.slh else None,
               next_key_digest=_rotation.next_key_digest(*ids))
    return kit


def _kit_ids(kit: dict[str, Any]) -> tuple[Any, Any, Any]:
    return kit['key_id'], kit['pq_key_id'], kit['slh_key_id']


def _kit_signers(kit: dict[str, Any]) -> tuple[Any, Any, Any]:
    """The kit's signers (SLH-DSA None for suite v5): file keys, or device keys through commands."""
    suite = kit['suite']
    ed = kit['ed'] or _device_signer('ed25519', kit['ed_public'])
    pq = kit['pq'] or _device_signer(suite.pq.role, kit['pq_public'])
    slh = None if suite.slh is None else kit['slh'] or _device_signer('slhdsa', kit['slh_public'])
    return ed, pq, slh


def _current_signer(role: str, private_path: Path, public_path: Path) -> Any:
    """The node's current key for `role`: its key file if present, else its device.

    The file decides, not the signer variable: while keys move from files into a device,
    the variable is set (to reach the device's new key) and the current key is a file.
    """
    if private_path.exists():
        return _load_private_key_file(private_path, role)
    if _signer.configured(role):
        return _signer.ExternalSigner(role, _load_public_key(public_path, role))
    raise ValueError(f'the current {role} private key is not in the data directory: if a device '
                     f'holds it, set {_signer.COMMAND_VARIABLES[role]}; if it is lost or stolen, '
                     'rotate with --recovery')


def _custody_notes(kit: dict[str, Any], previous: _keys.Suite | None = None) -> list[str]:
    """What the operator must change in the node's environment after installing `kit`."""
    notes = []
    for role in kit['suite'].roles:
        variable = _signer.COMMAND_VARIABLES[role]
        if kit['custody'][role] == 'device':
            notes.append(f'the {role} key is held in a device: keep {variable} set for the node')
        elif _signer.configured(role):
            notes.append(f'the {role} key is now a file in the data directory: unset {variable} '
                         'for the node')
    for role in previous.roles if previous is not None else ():
        if role not in kit['suite'].roles and _signer.configured(role):
            notes.append(f'the node has no {role} key any more: unset '
                         f'{_signer.COMMAND_VARIABLES[role]} for the node')
    return notes


def _node_public_ids() -> tuple[bytes, str, tuple[Any, str] | None, tuple[Any, str] | None]:
    """The node's Ed25519 public key and id, and its ML-DSA and SLH-DSA keys (or None)."""
    public = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise TypeError('the node public key is not Ed25519')
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    node_slh = load_slh_public_key() if node_suite() is _keys.SUITE_V6 else None
    return raw, _key_id(raw), load_pq_public_key(), node_slh


def _node_ids(node_key_id: str, node_pq: tuple[Any, str] | None,
              node_slh: tuple[Any, str] | None) -> tuple[Any, Any, Any]:
    return node_key_id, node_pq[1] if node_pq else None, node_slh[1] if node_slh else None


def _install_kit(kit: dict[str, Any]) -> None:
    """Make a kit's keys the node's keys. Idempotent, so an interrupted install can rerun.

    Private keys first (a file key is stored; for a device key the retired key file is
    removed), then public keys, then the files of any key role the kit's suite does not
    have (the ML-DSA-65 key, after a rotation to suite v6) and next_key.json (the log holds
    the commitment from now on), then the key id file, so a matching key id file means the
    whole install finished. The key id write fsyncs the directory, which also makes the
    removals durable.
    """
    roles = kit['suite'].roles
    for role, short in zip(roles, _SHORT):
        private_path = role_key_paths(role)[0]
        if kit[short] is not None:
            _store_private_key(private_path, kit[short], role)
        else:
            private_path.unlink(missing_ok=True)
    for role, short in zip(roles, _SHORT):
        _atomic_write(role_key_paths(role)[1], _keys.public_pem(kit[f'{short}_public']), 0o600)
    for role in _keys.KEY_FILES:
        if role not in roles:
            for path in role_key_paths(role):
                path.unlink(missing_ok=True)
    next_key_path().unlink(missing_ok=True)
    _durable.sync_folder(DATA_DIR)  # nothing that was removed comes back once the key id says that all is done
    _write_text_atomic(KEY_ID_PATH, kit['key_id'] + '\n', 0o600)
    _SEALED_KEY_CACHE.clear()


def _suite_named(name: str | None, default: _keys.Suite) -> _keys.Suite:
    if name is None:
        return default
    if name not in _keys.SUITES:
        raise ValueError(f'unknown key suite {name!r}; the suites are {", ".join(_keys.SUITES)}')
    return _keys.SUITES[name]


def prepare_next_keys(kit_dir: str | Path, replace: bool = False,
                      device_roles: Any = (), suite: str | None = None) -> dict[str, Any]:
    """Make the next keys' kit in `kit_dir` and commit to it from the next anchor on.

    For a key period without a commitment yet (every ledger before rf.anchor.v5). After
    the first rotation each rotation prepares its own successor, so this is not needed
    again. Keys of the roles in `device_roles` stay in a device (see _generate_kit). Move
    the kit off the node once it is written. `suite` ('v5' or 'v6', the node's own by
    default): a suite v5 node may prepare suite v6 keys, and the rotation to them then
    moves its ledger to rf.anchor.v6.
    """
    _secure_directory()
    current = node_suite()
    target = _suite_named(suite, current)
    if current is _keys.SUITE_V6 and target is _keys.SUITE_V5:
        raise ValueError('the node signs rf.anchor.v6, which never rotates back to suite v5 keys '
                         '(Ed25519 + ML-DSA-65)')
    with _anchor_lock():
        anchors = _read_anchors()
        state = _rotation.commitment_state(anchors, _utc_now())
        if state['pending'] is not None:
            raise ValueError(f'the kit replacement made at anchor {state["pending"]["replaced_at"]} '
                             f'is pending until {state["pending"]["effective_at"]}; its kit is the '
                             'next one, so there is nothing to prepare')
        if state['commitment'] is not None:
            raise ValueError(f'the next keys were committed at anchor {state["since"]}; rotate to '
                             'them (tools/rf_rotate_keys.py rotate) instead of preparing others. If '
                             'their kit is lost, replace it: tools/rf_rotate_keys.py replace-lost-kit')
        staged = _read_next_key()
        if staged is not None and not replace:
            raise ValueError(f'next keys {staged["key_id"]} are already prepared; no anchor has '
                             'committed to them yet, so they can still be replaced (--replace)')
        record = _generate_kit(kit_dir, device_roles, forbidden=_used_key_ids(anchors), suite=target)
        _write_text_atomic(next_key_path(), _canonical_json(record) + '\n', 0o600)
    return {'status': 'prepared', 'kit': str(_kit_directory(kit_dir)), 'suite': target.name, **record}


def replace_lost_kit(new_kit_dir: str | Path, device_roles: Any = (), suite: str | None = None,
                     wait_days: int = _rotation.KIT_REPLACEMENT_MIN_DAYS) -> dict[str, Any]:
    """Replace a lost next-key kit with a new kit in `new_kit_dir`, after a public wait.

    For when the kit the key period committed to is lost, so no rotation can follow. The
    keys in force sign an anchor that carries a kit replacement: the commitment it
    replaces and when it takes effect, `wait_days` (14 to 366) from now. That anchor
    commits to the new kit, and every anchor until then restates the replacement, so
    the record shows it all the time. Until then the lost kit, if found, can still rotate
    the keys, which voids the replacement, and a rotation to the new kit is refused; from
    then on the new kit is the committed one. Whoever steals the node's keys could make
    a replacement too, so the daily record check alarms on any it was not told about
    (RF_KIT_REPLACEMENTS), and the owner then rotates with the original kit in time.

    `suite`: the new kit's suite, the node's own by default (a suite v5 node may choose
    v6; the rotation to the new kit then moves its ledger to rf.anchor.v6). Keys of the
    roles in `device_roles` stay in a device (see _generate_kit). Move the new kit off
    the node once it is written.
    """
    _secure_directory()
    low, high = _rotation.KIT_REPLACEMENT_MIN_DAYS, _rotation.KIT_REPLACEMENT_MAX_DAYS
    if isinstance(wait_days, bool) or not isinstance(wait_days, int) or not low <= wait_days <= high:
        raise ValueError(f'the waiting period must be {low} to {high} days')
    current = node_suite()
    target = _suite_named(suite, current)
    if current is _keys.SUITE_V6 and target is _keys.SUITE_V5:
        raise ValueError('the node signs rf.anchor.v6, which never rotates back to suite v5 keys '
                         '(Ed25519 + ML-DSA-65)')
    private, _, key_id = load_or_create_keypair()
    init_db()
    with _anchor_lock():
        anchors = _read_anchors()
        if not anchors:
            raise ValueError('the ledger has no anchors yet, so no next keys are committed')
        ok, reason = _verify_anchor_records(anchors, key_id)
        if not ok:
            raise ValueError(f'refusing to replace the next keys of a ledger that does not verify: '
                             f'{reason}')
        state = _rotation.commitment_state(anchors, _utc_now())
        pending = state['pending']
        if pending is not None:
            raise ValueError(f'the kit replacement made at anchor {pending["replaced_at"]} is pending '
                             f'until {pending["effective_at"]}; one replacement can be pending at a time')
        if state['commitment'] is None:
            raise ValueError('no anchor has committed to next keys yet, so there is no kit to replace: '
                             'prepare next keys instead (tools/rf_rotate_keys.py prepare, with '
                             '--replace if some are prepared)')
        record = _generate_kit(new_kit_dir, device_roles, forbidden=_used_key_ids(anchors), suite=target)
        try:
            anchor = _append_anchor(private, key_id, anchors,
                                    (record['next_key_digest'], dt.timedelta(days=wait_days)))
        except BaseException:
            _discard_kit(new_kit_dir, record)
            raise
        next_key_path().unlink(missing_ok=True)  # names the lost kit; the log holds both commitments
    made = anchor[_rotation.KIT_REPLACEMENT]
    return {'status': 'replacement pending', 'seq': anchor['seq'], 'anchor_hash': anchor['anchor_hash'],
            'replaces': made['replaces'], 'next_key_digest': record['next_key_digest'],
            'effective_at': made['effective_at'], 'new_kit': str(_kit_directory(new_kit_dir)),
            'new_kit_suite': target.name, 'new_key_id': record['key_id'],
            'new_pq_key_id': record['pq_key_id'], 'new_slh_key_id': record.get('slh_key_id'),
            'new_kit_custody': record['custody']}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode('ascii')


def rotate_keys(kit_dir: str | Path, new_kit_dir: str | Path | None = None,
                recovery: bool = False, new_device_roles: Any = (),
                new_suite: str | None = None) -> dict[str, Any]:
    """Rotate the node to the keys in `kit_dir`, committing to a new kit in `new_kit_dir`.

    planned (default): the rotation anchor is signed by the new keys AND the current
    keys. recovery: the current keys are lost or stolen, so only the new keys sign, and
    the kit must hold exactly the keys the current period committed to.

    The kit's suite decides the rotation anchor's schema: rf.anchor.v5 for suite v5 keys,
    rf.anchor.v6 for suite v6 keys (from a node of either suite; a v6 node never rotates
    back to v5). The new kit's keys are of `new_suite`, the kit's own by default; suite v5
    keys may commit to suite v6 keys, so the rotation after them moves to rf.anchor.v6.

    Keys held in a device sign through its signer command, current and new keys alike
    (the command is told which key id to use). The new kit's keys for the roles in
    `new_device_roles` stay in a device too.

    The rotation anchor is appended first (the commit point), then the kit's keys are
    installed. If installation is interrupted, rerun with the same kit: it finishes it.
    If signing fails before that, nothing is written and the new kit is removed again.
    """
    mode = 'recovery' if recovery else 'planned'
    kit = _read_kit(kit_dir)
    suite = kit['suite']
    following_suite = _suite_named(new_suite, suite)
    if suite is _keys.SUITE_V6 and following_suite is _keys.SUITE_V5:
        raise ValueError('suite v6 keys cannot commit to suite v5 keys: rf.anchor.v6 never '
                         'rotates back')
    init_db()
    with _anchor_lock():
        anchors = _read_anchors()
        if not anchors:
            raise ValueError('the ledger has no anchors yet; create one before rotating keys')
        node_ed_raw, node_key_id, node_pq, node_slh = _node_public_ids()
        newest = anchors[-1]
        kit_ids = _kit_ids(kit)
        newest_ids = (newest.get('key_id'), newest.get('pq_key_id'), newest.get('slh_key_id'))
        done = next(filter(_rotation.is_rotation, reversed(anchors)), None) if newest_ids == kit_ids else None
        if done is not None:
            installed = _node_ids(node_key_id, node_pq, node_slh) == kit_ids and \
                KEY_ID_PATH.exists() and KEY_ID_PATH.read_text(encoding='utf-8').strip() == kit['key_id']
            if not installed:
                _install_kit(kit)
            return {'status': 'already installed' if installed else 'resumed',
                    'seq': done['seq'], 'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'],
                    'slh_key_id': kit['slh_key_id'], 'suite': suite.name, 'custody': kit['custody'],
                    'notes': _custody_notes(kit, _rotation.parse_rotation(done)['prev_suite'])}
        if node_pq is None:
            raise ValueError('key rotation needs a post-quantum (hybrid) ledger')
        current_suite = node_suite()
        if current_suite is _keys.SUITE_V6 and suite is _keys.SUITE_V5:
            raise ValueError('the node signs rf.anchor.v6, which never rotates back to suite v5 '
                             'keys (Ed25519 + ML-DSA-65)')
        ok, reason = _verify_anchor_records(anchors, node_key_id)
        if not ok:
            raise ValueError(f'refusing to rotate the keys of a ledger that does not verify: {reason}')
        periods = _rotation.KeyPeriods.for_log(anchors, *_node_ids(node_key_id, node_pq, node_slh))
        for index, anchor in enumerate(anchors, 1):
            periods.anchor(anchor, index)
            periods.signed(anchor.get('schema') in HYBRID_SCHEMAS)
        created_at = _utc_now()
        periods.settle(created_at, len(anchors) + 1)  # a kit replacement whose wait has passed
        if newest.get('schema') not in HYBRID_SCHEMAS:
            raise ValueError('the newest anchor has no post-quantum signature; create a hybrid anchor first')
        if any(key_id in periods.used for key_id in kit_ids if key_id):
            raise ValueError('the kit holds a key this ledger has used before')
        if periods.pending is not None and kit['next_key_digest'] == periods.pending['digest']:
            raise ValueError(f'the kit is the replacement made at anchor {periods.pending["replaced_at"]}; '
                             f'it can be used from {periods.pending["effective_at"]}')
        if periods.commitment is not None and kit['next_key_digest'] != periods.commitment:
            raise ValueError(f'the kit is not the key pair committed at anchor {periods.committed_at}; '
                             'rotate to the committed kit')
        if periods.commitment is None and recovery:
            raise ValueError('a recovery rotation needs next keys committed in advance, and this '
                             'key period has none')
        if new_kit_dir is None:
            raise ValueError('a rotation commits to the keys after it: give a new kit directory')
        if _kit_directory(new_kit_dir).resolve() == kit['path'].resolve():
            raise ValueError('the new kit directory must differ from the kit being installed')
        current_ed = current_pq = current_slh = None
        if not recovery:
            current_ed = _current_signer('ed25519', PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)
            current_pq = _current_signer(current_suite.pq.role, *role_key_paths(current_suite.pq.role))
            if current_suite.slh is not None:
                current_slh = _current_signer('slhdsa', *role_key_paths('slhdsa'))
            if _raw_public(current_ed.public_key()) != node_ed_raw \
                    or _pq_key_id(_raw_public(current_pq.public_key())) != node_pq[1] \
                    or (current_slh is not None and node_slh is not None and _keys.key_id(
                        _keys.SLHDSA, _raw_public(current_slh.public_key())) != node_slh[1]):
                raise ValueError('the node private keys do not match its public keys')
        new_ed, new_pq, new_slh = _kit_signers(kit)

        ledger = _verified_ledger(anchors)
        _check_extends_newest_anchor(ledger, anchors, created_at)
        following = _generate_kit(new_kit_dir, new_device_roles,
                                  forbidden=set(periods.used) | {i for i in kit_ids if i},
                                  suite=following_suite)
        rotation: dict[str, Any] = {
            'mode': mode, 'prev_key_id': node_key_id, 'prev_pq_key_id': node_pq[1],
            'prev_public_key': _b64(node_ed_raw), 'prev_pq_public_key': _b64(_pq_raw(node_pq[0])),
            'prev_next_key_digest': periods.commitment,
            'public_key': _b64(kit['ed_raw']), 'pq_public_key': _b64(kit['pq_raw']),
        }
        core = {
            'schema': suite.schema, 'seq': len(anchors) + 1, 'created_at': created_at,
            'ledger_count': ledger.count,
            'ledger_head': ledger.head,
            'prev_anchor_hash': newest['anchor_hash'],
            'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'],
            'merkle_root': ledger.root(),
            'next_key_digest': following['next_key_digest'],
            'rotation': rotation,
        }
        if suite.slh is not None:
            core['slh_key_id'] = kit['slh_key_id']
            rotation['prev_slh_key_id'] = node_slh[1] if node_slh else None
            rotation['prev_slh_public_key'] = _b64(_raw_public(node_slh[0])) if node_slh else None
            rotation['slh_public_key'] = _b64(kit['slh_raw'])
        anchor_hash = _canonical_anchor_hash(core)
        signed = anchor_hash.encode('ascii')
        try:
            # Devices can fail here (locked, unreachable, wrong key). Nothing is written
            # until every signature is in hand and verified, and the new kit, which no
            # anchor committed to, is removed again so the same command can be rerun.
            anchor = {**core, 'anchor_hash': anchor_hash,
                      'signature': _b64(new_ed.sign(signed)),
                      'pq_signature': _b64(new_pq.sign(signed, PQ_CONTEXTS[suite.schema]))}
            if new_slh is not None:
                anchor['slh_signature'] = _b64(new_slh.sign(signed, SLH_CONTEXT))
            if current_ed is not None and current_pq is not None:  # not a recovery
                anchor['rotation_signature'] = _b64(current_ed.sign(_rotation.ROTATION_ED25519_PREFIX + signed))
                anchor['rotation_pq_signature'] = _b64(current_pq.sign(signed, _rotation.ROTATION_CONTEXT))
                if current_slh is not None:
                    anchor[_rotation.ROTATION_SLH_SIGNATURE] = _b64(
                        current_slh.sign(signed, _rotation.ROTATION_CONTEXT))
            voided = periods.pending['replaced_at'] if periods.pending is not None else None
            periods.anchor(anchor, core['seq'])  # self-check against the rotation rules
        except BaseException:
            _discard_kit(new_kit_dir, following)
            raise
        _append_anchor_line(anchor)
        _install_kit(kit)
    return {'status': 'rotated', 'mode': mode, 'seq': core['seq'], 'anchor_hash': anchor_hash,
            'schema': suite.schema, 'suite': suite.name, 'previous_suite': current_suite.name,
            'previous_key_id': node_key_id, 'previous_pq_key_id': node_pq[1],
            'previous_slh_key_id': node_slh[1] if node_slh else None,
            'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'], 'slh_key_id': kit['slh_key_id'],
            'committed_in_advance': periods.rotations[-1]['committed'],
            'next_key_digest': following['next_key_digest'], 'new_kit': str(_kit_directory(new_kit_dir)),
            'new_kit_suite': following_suite.name,
            'custody': kit['custody'], 'new_kit_custody': following['custody'],
            'notes': _custody_notes(kit, current_suite) + ([
                f'the kit replacement made at anchor {voided} is void: this rotation used the kit '
                'committed before it'] if voided is not None else [])}


def _remove_bridge(bridge: Path, kit: dict[str, Any]) -> None:
    """Delete the bridge kit: its keys are the node's own keys now, or no anchor committed to them."""
    _discard_kit(bridge, kit)
    with contextlib.suppress(OSError):
        bridge.rmdir()


def upgrade_keys(kit_dir: str | Path | None, new_kit_dir: str | Path,
                 new_device_roles: Any = ()) -> dict[str, Any]:
    """Move a suite v5 node to suite v6 keys (rf.anchor.v6) with signed rotations.

    The keys a rotation installs must be the keys committed in advance, so how many
    rotations it takes depends on the commitment in force:

    * committed to suite v6 keys (a kit from prepare --suite v6): one rotation, to `kit_dir`;
    * committed to suite v5 keys: two. The first installs `kit_dir`, the committed v5 kit,
      and commits to suite v6 keys made on the node (the bridge, DATA_DIR/rotation-bridge);
      the second installs those and commits to the new kit;
    * nothing committed: one rotation to bridge keys, not committed to in advance (the
      verifier says so), and committing to the new kit.

    Every rotation is planned: the keys it replaces sign it. The node ends with suite v6
    keys, committed to the new kit in `new_kit_dir`, which then goes off the node like
    every kit. The bridge's keys become the node's own and the bridge is deleted. After
    an interruption, run the same command again: it continues where it stopped.
    """
    _secure_directory()
    require_suite(_keys.SUITE_V6)
    bridge = DATA_DIR / BRIDGE_KIT_NAME
    anchors = _read_anchors()
    if not anchors:
        raise ValueError('the ledger has no anchors yet; create one before upgrading the keys')
    bridge_kit = _read_kit(bridge) if (bridge / KIT_MANIFEST_NAME).exists() else None
    last_rotation = next((a for a in reversed(anchors) if _rotation.is_rotation(a)), None)
    steps: list[dict[str, Any]] = []

    def done() -> dict[str, Any]:
        status = key_status()
        return {'status': 'upgraded', 'steps': steps, 'suite': status['suite'],
                'key_id': status['key_id'], 'pq_key_id': status['pq_key_id'],
                'slh_key_id': status['slh_key_id'], 'next_key_digest': status['next_key_digest'],
                'new_kit': str(_kit_directory(new_kit_dir)),
                'notes': [note for step in steps for note in step.get('notes', [])]}

    if bridge_kit is not None and last_rotation is not None and \
            (last_rotation.get('key_id'), last_rotation.get('pq_key_id'),
             last_rotation.get('slh_key_id')) == _kit_ids(bridge_kit):
        steps.append(rotate_keys(bridge, new_kit_dir))  # finishes an interrupted install
        _remove_bridge(bridge, bridge_kit)
        return done()
    if node_suite() is _keys.SUITE_V6:
        raise ValueError('the node already signs rf.anchor.v6 with suite v6 keys; rotate them '
                         'with tools/rf_rotate_keys.py rotate')
    state = _rotation.commitment_state(anchors, _utc_now())
    commitment, since, pending = state['commitment'], state['since'], state['pending']
    if bridge_kit is not None and commitment != bridge_kit['next_key_digest']:
        # Left by a first step interrupted before its anchor: nothing commits to it.
        _remove_bridge(bridge, bridge_kit)
        bridge_kit = None
    if bridge_kit is None:
        if commitment is None:
            if _read_next_key() is not None:
                raise ValueError('next keys are prepared but no anchor has committed to them yet: '
                                 'create an anchor, then rotate to their kit')
            _generate_kit(bridge, forbidden=_used_key_ids(anchors), suite=_keys.SUITE_V6)
            bridge_kit = _read_kit(bridge)
        else:
            if kit_dir is None:
                raise ValueError(f'the next keys were committed at anchor {since}: give their kit (--kit)')
            kit = _read_kit(kit_dir)
            if pending is not None and kit['next_key_digest'] == pending['next_key_digest']:
                raise ValueError(f'{kit["path"]} is the replacement kit made at anchor '
                                 f'{pending["replaced_at"]}; it can be used from '
                                 f'{pending["effective_at"]}')
            if kit['next_key_digest'] != commitment:
                raise ValueError(f'{kit["path"]} is not the kit committed at anchor {since}')
            if kit['suite'] is _keys.SUITE_V6:
                steps.append(rotate_keys(kit_dir, new_kit_dir, new_device_roles=new_device_roles))
                return done()
            steps.append(rotate_keys(kit_dir, bridge, new_suite='v6'))
            bridge_kit = _read_kit(bridge)
    else:
        # The first step's anchor is in the log; finish installing its keys if interrupted.
        _, node_key_id, node_pq, node_slh = _node_public_ids()
        newest = _read_anchors()[-1]
        if _rotation.is_rotation(newest) and _node_ids(node_key_id, node_pq, node_slh) != (
                newest.get('key_id'), newest.get('pq_key_id'), newest.get('slh_key_id')):
            if kit_dir is None:
                raise ValueError('a key rotation was interrupted: rerun with the same --kit')
            steps.append(rotate_keys(kit_dir, bridge, new_suite='v6'))
    steps.append(rotate_keys(bridge, new_kit_dir, new_device_roles=new_device_roles))
    _remove_bridge(bridge, bridge_kit)
    return done()


def check_kit(kit_dir: str | Path) -> dict[str, Any]:
    """Check a rotation kit without using it, and say what the node's record holds it for.

    The kit's file keys are opened (unsealed under RF_KEY_PASSPHRASE, as a rotation would)
    and must match its manifest; a ValueError says what is wrong otherwise. Nothing is
    written. Its role, at the node's clock:

      next         the commitment in force: the next rotation installs these keys
      replacement  a kit replacement commits to it; usable from its effective_at
      in force     the node signs with these keys now (a used kit)
      none         nothing in the record refers to it
    """
    kit = _read_kit(kit_dir)
    state = _rotation.commitment_state(_read_anchors(), _utc_now())
    _, node_key_id, node_pq, node_slh = _node_public_ids()
    digest, pending = kit['next_key_digest'], state['pending']
    result: dict[str, Any] = {'kit': str(kit['path']), 'suite': kit['suite'].name,
                              'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'],
                              'slh_key_id': kit['slh_key_id'], 'next_key_digest': digest,
                              'custody': kit['custody'], 'committed_at_anchor': None, 'effective_at': None}
    if digest == state['commitment']:
        result.update(role='next', committed_at_anchor=state['since'])
    elif pending is not None and digest == pending['next_key_digest']:
        result.update(role='replacement', committed_at_anchor=pending['replaced_at'],
                      effective_at=pending['effective_at'])
    elif _kit_ids(kit) == _node_ids(node_key_id, node_pq, node_slh):
        result['role'] = 'in force'
    else:
        result['role'] = 'none'
    return result


def key_status() -> dict[str, Any]:
    """Public key-rotation status: keys in force, the commitment, rotations so far."""
    anchors = _read_anchors()
    _, node_key_id, node_pq, node_slh = _node_public_ids()
    state = _rotation.commitment_state(anchors, _utc_now())
    commitment, since = state['commitment'], state['since']
    staged = _read_next_key()
    rotations = []
    for index, anchor in enumerate(anchors, 1):
        if _rotation.is_rotation(anchor):
            rotations.append({'seq': index, 'mode': anchor['rotation'].get('mode'),
                              'schema': anchor.get('schema'),
                              'key_id': anchor.get('key_id'), 'pq_key_id': anchor.get('pq_key_id'),
                              'slh_key_id': anchor.get('slh_key_id'),
                              'committed_in_advance': anchor['rotation'].get('prev_next_key_digest') is not None})
    newest = anchors[-1] if anchors else {}
    pending = bool(anchors) and 'key_id' in newest and newest.get('key_id') != node_key_id
    suite = node_suite()
    custody = {role: 'file' if role_key_paths(role)[0].exists() else 'device' for role in suite.roles}
    return {'suite': suite.name, 'key_id': node_key_id, 'pq_key_id': node_pq[1] if node_pq else None,
            'slh_key_id': node_slh[1] if node_slh else None,
            'custody': custody, 'next_key_digest': commitment, 'committed_at_anchor': since,
            'prepared_next_key_id': staged['key_id'] if staged else None,
            'prepared_next_suite': _record_suite(staged).name if staged else None,
            'prepared_next_custody': staged.get('custody') if staged else None,
            'rotations': rotations, 'install_pending': pending,
            'upgrade_in_progress': (DATA_DIR / BRIDGE_KIT_NAME / KIT_MANIFEST_NAME).exists(),
            # A replacement of a lost kit waiting for its effective_at, and every one so far.
            'kit_replacement_pending': state['pending'], 'kit_replacements': state['replacements']}


def repair_anchor_log() -> dict[str, Any]:
    """Recover from an interrupted anchor append without destroying evidence.

    An append that broke off is finished: the whole anchor was on the disk before the log was
    touched ('finished'). What an older release left of one has nothing to finish it from.
    Under the anchor lock: if the log does not end in a newline, the trailing fragment
    is copied to anchors.torn.<UTC timestamp>.bin (mode 0600), the repair is recorded in
    the ledger itself as a `maintenance.anchor_log.repaired` entry with the fragment's
    SHA-256, so it is tamper-evident, and the log's last line is either terminated (the
    fragment is a complete JSON object that only lost its newline; verify_anchors still
    checks its hash and signatures) or cut off. Nothing before it is written again, and a
    log that is not torn is left untouched.
    """
    broke_off = _durable.append_broke_off(ANCHOR_PATH)
    with _anchor_lock():
        if not _anchor_log_is_torn():
            return {'status': 'finished' if broke_off else 'clean'}
        fragment = _anchorlog.torn_fragment(ANCHOR_PATH)
        try:
            complete = isinstance(json.loads(fragment.decode('utf-8')), dict)
        except ValueError:
            complete = False
        stamp = _utc_now().replace(':', '').replace('-', '').replace('.', '')
        quarantine = DATA_DIR / f'anchors.torn.{stamp}.bin'
        _atomic_write(quarantine, fragment, 0o600)
        action = 'terminated' if complete else 'truncated'
        # Record first, rewrite second: a crash in between leaves the log torn, so the
        # repair runs again (a second entry), and no repair can ever go unrecorded.
        entry = append_entry('maintenance.anchor_log.repaired', {
            'action': action,
            'fragment_bytes': len(fragment),
            'fragment_sha256': _sha256(fragment),
            'quarantine': quarantine.name,
        })
        with ANCHOR_PATH.open('r+b') as handle:
            end = handle.seek(0, os.SEEK_END)
            if complete:
                handle.write(b'\n')
            else:
                handle.truncate(end - len(fragment))
            handle.flush()
            os.fsync(handle.fileno())
    return {'status': 'repaired', 'action': action, 'fragment_bytes': len(fragment),
            'quarantine': str(quarantine), 'ledger_entry': entry['id']}


def health() -> dict[str, Any]:
    (chain_ok, chain_reason), (anchor_ok, anchor_reason) = verify_node()
    if not chain_ok:
        LOG.warning('ledger verification failed: %s', chain_reason)
    if not anchor_ok:
        LOG.warning('anchor verification failed: %s', anchor_reason)

    return {
        'service': 'rightsframes-core',
        'status': 'ok' if chain_ok and anchor_ok else 'degraded',
        'ledger': {
            'ok': chain_ok,
            'reason': chain_reason,
        },
        'anchors': {
            'ok': anchor_ok,
            'reason': anchor_reason,
        },
    }
