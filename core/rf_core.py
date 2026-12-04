"""RightsFrames production ledger core with transactional integrity controls."""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import json
import os
import secrets
import sqlite3
import stat
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:  # imported as core.rf_core (package) or as rf_core (core/ on sys.path)
    from . import rf_keyseal as _keyseal
    from . import rf_merkle as _merkle
    from . import rf_rotation as _rotation
    from . import rf_signer as _signer
    from .rf_filelock import exclusive_file_lock
except ImportError:
    import rf_keyseal as _keyseal  # type: ignore[no-redef]
    import rf_merkle as _merkle  # type: ignore[no-redef]
    import rf_rotation as _rotation  # type: ignore[no-redef]
    import rf_signer as _signer  # type: ignore[no-redef]
    from rf_filelock import exclusive_file_lock

DATA_DIR = Path(os.environ.get('RF_DATA_DIR', '/data')).absolute()
DB_PATH = DATA_DIR / 'ledger.db'
PRIVATE_KEY_PATH = DATA_DIR / 'signing_key.pem'
PUBLIC_KEY_PATH = DATA_DIR / 'signing_key.pub.pem'
KEY_ID_PATH = DATA_DIR / 'signing_key.id'
ANCHOR_PATH = DATA_DIR / 'anchors.jsonl'
LOCK_PATH = DATA_DIR / 'anchors.lock'

MAX_ENTRY_TYPE = 128
MAX_PAYLOAD_BYTES = 262144
# Hybrid (Ed25519 + ML-DSA-65) anchors are ~4.9 KB per line, so the log cap
# matches the verifier's 256 MiB member limit (~54,000 hybrid anchors).
MAX_ANCHOR_BYTES = 268435456
MAX_ANCHOR_CORE_BYTES = 65536
MAX_ANCHOR_CHAIN_LENGTH = 1000000

ANCHOR_SCHEMA_V2 = 'rf.anchor.v2'
ANCHOR_SCHEMA_V3 = 'rf.anchor.v3'
ANCHOR_SCHEMA_V4 = 'rf.anchor.v4'
ANCHOR_SCHEMA_V5 = _rotation.ANCHOR_SCHEMA_V5
HYBRID_SCHEMAS = (ANCHOR_SCHEMA_V3, ANCHOR_SCHEMA_V4, ANCHOR_SCHEMA_V5)
MERKLE_SCHEMAS = (ANCHOR_SCHEMA_V4, ANCHOR_SCHEMA_V5)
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

# Post-quantum co-signature: ML-DSA-65 (NIST FIPS 204), domain-separated by
# context string. v3 anchors are valid only if BOTH signatures verify, so an
# anchor stays unforgeable while either Ed25519 or ML-DSA-65 remains unbroken.
PQ_ALGORITHM = 'ML-DSA-65'
PQ_KEY_PREFIX = 'mldsa65:'
PQ_SIGNATURE_CONTEXT = b'rf.anchor.v3'
# Each hybrid schema signs under its own ML-DSA context string (its schema name).
PQ_CONTEXTS = {ANCHOR_SCHEMA_V3: b'rf.anchor.v3', ANCHOR_SCHEMA_V4: b'rf.anchor.v4',
               ANCHOR_SCHEMA_V5: b'rf.anchor.v5'}
PQ_MODES = ('auto', 'on', 'off')
PQ_PRIVATE_KEY_NAME = 'signing_key_mldsa65.pem'
PQ_PUBLIC_KEY_NAME = 'signing_key_mldsa65.pub.pem'

# Key rotation. A rotation kit is a directory holding a prepared next key pair (private
# keys sealed under RF_KEY_PASSPHRASE when set); keep it OFF the node, so stealing the
# node's keys does not also steal the keys that can rotate past them. next_key.json in
# the data directory names the prepared pair (public ids only) until anchors commit to it.
# Verification results reach the API and /health, so they never carry exception text;
# the independent verifier names the exact rotation rule broken.
ROTATION_FAILED = ('key rotation rules broken at anchor {index}; verify an exported bundle '
                   'with verifier/rf_verify.py for the reason')
NEXT_KEY_NAME = 'next_key.json'
NEXT_KEY_SCHEMA = 'rf.next-key.v1'
KIT_MANIFEST_NAME = 'rf-next-key.json'
KIT_FILES = ('signing_key.pem', 'signing_key.pub.pem', PQ_PRIVATE_KEY_NAME, PQ_PUBLIC_KEY_NAME)
KEY_ROLES = ('ed25519', 'mldsa65')
KIT_ROLE_FILES = {'ed25519': ('signing_key.pem', 'signing_key.pub.pem'),
                  'mldsa65': (PQ_PRIVATE_KEY_NAME, PQ_PUBLIC_KEY_NAME)}
KIT_CUSTODY = ('file', 'device')


def _secure_directory() -> None:
    # Restrict the leaf directory from creation; ancestors must be trusted.
    DATA_DIR.mkdir(mode=stat.S_IRWXU, parents=True, exist_ok=True)
    if os.name != "posix":
        # Windows ACL enforcement is a separate platform requirement.
        return
    fd = os.open(DATA_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError("Unsafe data directory ownership")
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


def _load_private_key_file(path: Path, role: str) -> Any:
    data = path.read_bytes()
    if not _keyseal.is_sealed(data):
        return _keyseal.load_private_key(data, role, None)
    passphrase = _keyseal.passphrase_from_env()
    if passphrase is None:
        return _keyseal.load_private_key(data, role, None)
    info = path.stat()
    # Keyed by file identity and the sealed (ciphertext) content only; the passphrase
    # is never hashed. A hit must present the same passphrase the key was opened
    # with, compared in constant time, so a changed or wrong passphrase always goes
    # through full unsealing (and fails there if it is wrong).
    cache_key = (str(path), info.st_ino, info.st_mtime_ns, role, hashlib.sha256(data).digest())
    cached = _SEALED_KEY_CACHE.get(cache_key)
    if cached is not None and secrets.compare_digest(cached[0], passphrase):
        return cached[1]
    private = _keyseal.load_private_key(data, role, passphrase)
    if len(_SEALED_KEY_CACHE) >= _SEALED_KEY_CACHE_LIMIT:
        _SEALED_KEY_CACHE.clear()
    _SEALED_KEY_CACHE[cache_key] = (passphrase, private)
    return private


def _store_private_key(path: Path, private: Any, role: str) -> None:
    blob = _keyseal.serialize_private_key(private, role, _keyseal.passphrase_from_env())
    _atomic_write(path, blob, 0o600)


def key_custody() -> dict[str, Any]:
    """Non-secret at-rest status of both private signing keys (sealed, plaintext or absent)."""
    report: dict[str, Any] = {'sealing_required': _keyseal.sealing_required()}
    for role, path in (('ed25519', PRIVATE_KEY_PATH), ('mldsa65', pq_private_key_path())):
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
    return _signer.mldsa65_signer(public_path.read_bytes())


def _check_key_id_file(key_id: str) -> None:
    if KEY_ID_PATH.exists():
        if KEY_ID_PATH.read_text(encoding='utf-8').strip() != key_id:
            raise ValueError('signing key identity mismatch')
    else:
        _write_text_atomic(KEY_ID_PATH, key_id + '\n', 0o600)


def load_or_create_keypair() -> tuple[Ed25519PrivateKey, bytes, str]:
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


def pq_mode() -> str:
    mode = os.environ.get('RF_PQ_SIGNING', 'auto').strip().lower() or 'auto'
    if mode not in PQ_MODES:
        raise ValueError(f'RF_PQ_SIGNING must be one of {", ".join(PQ_MODES)}')
    return mode


def pq_private_key_path() -> Path:
    return DATA_DIR / PQ_PRIVATE_KEY_NAME


def pq_public_key_path() -> Path:
    return DATA_DIR / PQ_PUBLIC_KEY_NAME


def _pq_key_id(public_raw: bytes) -> str:
    return PQ_KEY_PREFIX + _sha256(public_raw)


def _pq_raw(public_key: Any) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def load_pq_public_key() -> tuple[Any, str] | None:
    """Return (ML-DSA-65 public key, pq_key_id), or None when no PQ key exists."""
    path = pq_public_key_path()
    if not path.exists():
        return None
    mldsa = _pq_module()
    if mldsa is None:
        raise RuntimeError('post-quantum key present but this cryptography build lacks ML-DSA')
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, mldsa.MLDSA65PublicKey):
        raise TypeError('post-quantum public key is not ML-DSA-65')
    return key, _pq_key_id(_pq_raw(key))


def load_or_create_pq_keypair() -> tuple[Any, str]:
    """Load or create the ML-DSA-65 co-signing key; returns (private key, pq_key_id)."""
    mldsa = _pq_module()
    if mldsa is None:
        raise RuntimeError('ML-DSA-65 is unavailable in this cryptography build')
    _secure_directory()
    private_path, public_path = pq_private_key_path(), pq_public_key_path()
    if _signer.configured('mldsa65'):
        signer = _external_signer('mldsa65', private_path, public_path)
        return signer, signer.key_id

    if private_path.exists():
        private = _load_private_key_file(private_path, 'mldsa65')
        if not isinstance(private, mldsa.MLDSA65PrivateKey):
            raise TypeError('post-quantum signing key is not ML-DSA-65')
    else:
        if public_path.exists():
            raise ValueError('post-quantum public key exists without its private key; '
                             'refusing to rotate silently (if the key is held in a device, '
                             'set RF_MLDSA65_SIGNER_COMMAND)')
        private = mldsa.MLDSA65PrivateKey.generate()
        _store_private_key(private_path, private, 'mldsa65')

    public_raw = _pq_raw(private.public_key())
    if public_path.exists():
        stored = serialization.load_pem_public_key(public_path.read_bytes())
        if (not isinstance(stored, mldsa.MLDSA65PublicKey)
                or not secrets.compare_digest(_pq_raw(stored), public_raw)):
            raise ValueError('post-quantum public key does not match private key')
    else:
        public_pem = private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _atomic_write(public_path, public_pem, 0o600)

    return private, _pq_key_id(public_raw)


def init_db() -> None:
    _secure_directory()
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute('PRAGMA journal_mode=WAL')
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
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_ledger_entries_entry_hash '
            'ON ledger_entries(entry_hash)'
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _connect() -> sqlite3.Connection:
    init_db()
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
    except Exception:
        conn.close()
        raise
    return conn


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
    if not conn.in_transaction:
        raise RuntimeError('append_entry_in requires an open write_transaction()')
    return _insert_entry(conn, entry_type, payload, _validated_entry(entry_type, payload))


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


def _ledger_snapshot() -> list[tuple[Any, ...]]:
    """Every ledger row from ONE read (a single SQLite snapshot, even under concurrent appends)."""
    conn = _connect()
    try:
        return _ledger_rows(conn).fetchall()
    finally:
        conn.close()


def verify_chain() -> tuple[bool, str]:
    return _check_chain_rows(_ledger_snapshot())


def _check_chain_rows(rows: Iterable[tuple[Any, ...]]) -> tuple[bool, str]:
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

        if not secrets.compare_digest(expected_hash, entry_hash):
            return False, f'hash mismatch at {entry_id}'

        expected_previous = entry_hash
        expected_id += 1

    return True, f'verified {expected_id - 1} entries'


@contextlib.contextmanager
def _anchor_lock() -> Iterator[None]:
    _secure_directory()
    with exclusive_file_lock(LOCK_PATH):
        yield

class AnchorLogTornError(ValueError):
    """The anchor log ends in an incomplete line: an append was interrupted (crash, power loss)."""


ANCHOR_TORN_MESSAGE = ('anchor log ends with an incomplete line from an interrupted write; '
                       'run tools/rf_repair_anchor_log.py')


def _anchor_log_is_torn() -> bool:
    with ANCHOR_PATH.open('rb') as handle:
        if handle.seek(0, os.SEEK_END) == 0:
            return False
        handle.seek(-1, os.SEEK_END)
        return handle.read(1) != b'\n'


def _read_anchors() -> list[dict[str, Any]]:
    if not ANCHOR_PATH.exists():
        return []

    if ANCHOR_PATH.stat().st_size > MAX_ANCHOR_BYTES:
        raise ValueError('anchor log exceeds maximum size')

    # Every anchor is written as one line ending in a newline. A missing final newline
    # means an append was cut short; refuse to parse (or append after) a torn tail.
    if _anchor_log_is_torn():
        raise AnchorLogTornError(ANCHOR_TORN_MESSAGE)

    anchors: list[dict[str, Any]] = []

    with ANCHOR_PATH.open('r', encoding='utf-8') as handle:
        for line_number, line in enumerate(handle, 1):
            if len(line.encode('utf-8')) > MAX_ANCHOR_CORE_BYTES:
                raise ValueError(f'anchor line too large at {line_number}')
            if not line.strip():
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError(f'anchor is not an object at {line_number}')
            anchors.append(item)
            if len(anchors) > MAX_ANCHOR_CHAIN_LENGTH:
                raise ValueError('anchor chain exceeds maximum length')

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

    if len(line) > MAX_ANCHOR_CORE_BYTES:
        raise ValueError('anchor exceeds maximum size')

    with ANCHOR_PATH.open('ab') as handle:
        handle.write(line)
        handle.flush()
        os.fsync(handle.fileno())

    if os.name == 'posix':
        dir_fd = os.open(str(DATA_DIR), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def _select_pq_signer(anchors: list[dict[str, Any]]) -> tuple[Any, str] | None:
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


def _check_extends_newest_anchor(rows: list[tuple[Any, ...]], anchors: list[dict[str, Any]],
                                 created_at: str) -> None:
    """Refuse to anchor state that contradicts what the newest anchor already signed.

    The newest anchor commits to the entry hash at its ledger_count and, through the
    hash chain, to every entry before it. A ledger that is shorter than that, or holds
    another hash at that position, was truncated or rewritten after it was signed (or
    restored from an older copy). A new anchor over it would put a valid signature on
    the divergent history, and no verifier accepts such an anchor after its
    predecessor, so the anchor log could never verify again. The same is true of an
    anchor dated before its predecessor, which the independent verifier rejects.

    `rows` must already have passed _check_chain_rows (ids 1..n, hashes chained). This
    is a consistency guard for the signer, not a defence against an attacker who can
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
    if count > len(rows):
        raise ValueError(f'ledger has {len(rows)} entries but anchor {seq} signed {count}; '
                         'refusing to anchor a truncated ledger')
    stored = str(rows[count - 1][5]) if count else '0' * 64
    if stored != head:
        raise ValueError(f'ledger entry {count} differs from the head signed by anchor {seq}; '
                         'refusing to anchor rewritten history')
    if created_at < previous_created:
        raise ValueError(f'system clock ({created_at}) is behind anchor {seq} '
                         f'({previous_created}); correct the clock before anchoring')


def next_key_path() -> Path:
    return DATA_DIR / NEXT_KEY_NAME


def _commitment_in_force(anchors: list[dict[str, Any]]) -> tuple[str | None, int | None]:
    """The next-key commitment of the current key period and the anchor that made it."""
    commitment: str | None = None
    since: int | None = None
    for index, anchor in enumerate(anchors, 1):
        if _rotation.is_rotation(anchor):
            commitment, since = None, None
        if anchor.get('schema') == ANCHOR_SCHEMA_V5 and commitment is None:
            commitment, since = anchor.get('next_key_digest'), index
    return commitment, since


def _read_next_key() -> dict[str, Any] | None:
    path = next_key_path()
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text(encoding='utf-8'))
    except ValueError as exc:
        raise ValueError(f'{NEXT_KEY_NAME} is not JSON') from exc
    if (not isinstance(record, dict) or record.get('schema') != NEXT_KEY_SCHEMA
            or not isinstance(record.get('key_id'), str)
            or not isinstance(record.get('pq_key_id'), str)
            or record.get('next_key_digest') != _rotation.next_key_digest(record['key_id'],
                                                                          record['pq_key_id'])
            or ('custody' in record and not _valid_custody(record['custody']))):
        raise ValueError(f'{NEXT_KEY_NAME} is malformed')
    return record


def _check_node_keys_sign_newest(anchors: list[dict[str, Any]], key_id: str,
                                 pq_signer: tuple[Any, str] | None) -> None:
    """The node's keys must be the keys of the newest anchor's key period."""
    if not anchors:
        return
    newest = anchors[-1]
    if ('key_id' in newest and newest.get('key_id') != key_id) or (
            pq_signer is not None and 'pq_key_id' in newest
            and newest.get('pq_key_id') != pq_signer[1]):
        raise ValueError(f'the node keys did not sign anchor {len(anchors)}; if a key rotation '
                         'was interrupted, finish it: tools/rf_rotate_keys.py rotate --kit KIT')


def _next_commitment(anchors: list[dict[str, Any]], key_id: str,
                     pq_signer: tuple[Any, str] | None) -> str | None:
    """The next_key_digest the new anchor must carry, or None for a v4 anchor.

    Within a key period the commitment is the one its first v5 anchor made. A period
    without one starts committing as soon as next keys are prepared (next_key.json).
    """
    commitment, since = _commitment_in_force(anchors)
    staged = _read_next_key()
    if commitment is None and staged is not None:
        commitment = staged['next_key_digest']
    elif commitment is not None and staged is not None and staged['next_key_digest'] != commitment:
        raise ValueError(f'{NEXT_KEY_NAME} names other keys than the next keys committed at '
                         f'anchor {since}; a key period cannot change its commitment')
    if commitment is None:
        return None
    if pq_signer is None:
        raise ValueError('next-key commitments (rf.anchor.v5) need post-quantum signing')
    if commitment == _rotation.next_key_digest(key_id, pq_signer[1]):
        raise ValueError('the prepared next keys are the current keys')
    return commitment


def create_anchor() -> dict[str, Any]:
    private, public, key_id = load_or_create_keypair()
    init_db()

    with _anchor_lock():
        # Verify, take the head and build the Merkle leaves from ONE snapshot, so an
        # entry written (or forged) after verification can never be signed unverified.
        rows = _ledger_snapshot()
        ok, reason = _check_chain_rows(rows)
        if not ok:
            raise ValueError(f'ledger verification failed: {reason}')
        row = (rows[-1][0], rows[-1][5]) if rows else None

        anchors = _read_anchors()
        created_at = _utc_now()
        _check_extends_newest_anchor(rows, anchors, created_at)
        pq_signer = _select_pq_signer(anchors)
        _check_node_keys_sign_newest(anchors, key_id, pq_signer)
        commitment = _next_commitment(anchors, key_id, pq_signer)
        previous_anchor_hash = (
            anchors[-1]['anchor_hash'] if anchors else '0' * 64
        )

        last_id = int(row[0]) if row else 0
        head_hash = str(row[1]) if row else '0' * 64

        sequence = len(anchors) + 1

        core = {
            'schema': ANCHOR_SCHEMA_V2,
            'seq': sequence,
            'created_at': created_at,
            'ledger_count': last_id,
            'ledger_head': head_hash,
            'prev_anchor_hash': previous_anchor_hash,
            'key_id': key_id,
        }
        if pq_signer is not None:
            core['schema'] = ANCHOR_SCHEMA_V5 if commitment else ANCHOR_SCHEMA_V4
            core['pq_key_id'] = pq_signer[1]
            core['merkle_root'] = _merkle.merkle_root(str(item[5]) for item in rows)
            if commitment:
                core['next_key_digest'] = commitment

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

        _append_anchor_line(anchor)

        return anchor


def verify_anchors() -> tuple[bool, str]:
    """Verify the anchor log; also fails when the node cannot open its signing key (health)."""
    try:
        _, _, current_key_id = load_or_create_keypair()
        anchors = _read_anchors()
    except AnchorLogTornError:
        return False, ANCHOR_TORN_MESSAGE
    except Exception:
        return False, 'anchor verification initialization failed'

    if not anchors:
        return True, 'no anchors'

    return _verify_anchor_records(anchors, current_key_id)


def verify_anchor_log() -> tuple[bool, str]:
    """Verify the anchor log with the node's public keys only, wherever its private keys are.

    For tools that run while keys move into a device: the signer variable is then set
    for the device's new key while the current key is still a file, which signing (and
    so verify_anchors) refuses as ambiguous.
    """
    try:
        _, current_key_id, _ = _node_public_ids()
        if KEY_ID_PATH.exists() and KEY_ID_PATH.read_text(encoding='utf-8').strip() != current_key_id:
            return False, 'signing key identity mismatch'
        anchors = _read_anchors()
    except AnchorLogTornError:
        return False, ANCHOR_TORN_MESSAGE
    except Exception:
        return False, 'anchor verification initialization failed'

    if not anchors:
        return True, 'no anchors'

    return _verify_anchor_records(anchors, current_key_id)


def verify_existing_ledger() -> tuple[tuple[bool, str], tuple[bool, str]]:
    """Check an existing ledger and its anchors using public keys and one read transaction."""
    # Read anchors first so concurrently appended anchors never outrun the DB snapshot.
    anchors = _read_anchors()
    uri = DB_PATH.as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as conn:
        conn.execute('BEGIN')
        chain = _check_chain_rows(_ledger_rows(conn))
        if not chain[0]:
            return chain, (False, 'anchor checks skipped after chain failure')
        if not anchors:
            return chain, (True, 'no anchors')
        public_key = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
        if not isinstance(public_key, Ed25519PublicKey):
            return chain, (False, 'expected an Ed25519 public key')
        key_id = _key_id(public_key.public_bytes(serialization.Encoding.Raw,
                                                 serialization.PublicFormat.Raw))
        if KEY_ID_PATH.exists() and KEY_ID_PATH.read_text(encoding='utf-8').strip() != key_id:
            return chain, (False, 'signing key identity mismatch')
        return chain, _verify_anchor_records(anchors, key_id, conn, public_key)


def _anchor_fields(anchor: dict[str, Any]) -> tuple[tuple[str, ...], set[str]]:
    """The hashed core fields and the signature fields an anchor of its schema must have."""
    schema = anchor.get('schema')
    if 'key_id' not in anchor:
        return ANCHOR_CORE_LEGACY, {'anchor_hash', 'signature'}
    if schema == ANCHOR_SCHEMA_V5:
        rotating = 'rotation' in anchor
        planned = rotating and isinstance(anchor['rotation'], dict) and \
            anchor['rotation'].get('mode') == 'planned'
        return (ANCHOR_CORE_V5 + (('rotation',) if rotating else ()),
                {'anchor_hash', 'signature', 'pq_signature'}
                | (set(_rotation.ROTATION_SIGNATURES) if planned else set()))
    if schema == ANCHOR_SCHEMA_V4:
        return ANCHOR_CORE_V4, {'anchor_hash', 'signature', 'pq_signature'}
    if schema == ANCHOR_SCHEMA_V3:
        return ANCHOR_CORE_V3, {'anchor_hash', 'signature', 'pq_signature'}
    return ANCHOR_CORE_V2, {'anchor_hash', 'signature'}


def _period_public_keys(anchors: list[dict[str, Any]]) -> dict[str, Any]:
    """Public key objects of every earlier key period, from the rotation anchors."""
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    keys: dict[str, Any] = {}
    for anchor in anchors:
        if _rotation.is_rotation(anchor):
            parsed = _rotation.parse_rotation(anchor)
            keys[parsed['key_id']] = Ed25519PublicKey.from_public_bytes(parsed['ed_raw'])
            keys[parsed['prev_key_id']] = Ed25519PublicKey.from_public_bytes(parsed['prev_ed_raw'])
            keys[parsed['pq_key_id']] = MLDSA65PublicKey.from_public_bytes(parsed['pq_raw'])
            keys[parsed['prev_pq_key_id']] = MLDSA65PublicKey.from_public_bytes(parsed['prev_pq_raw'])
    return keys


def _verify_anchor_records(anchors: list[dict[str, Any]], current_key_id: str,
                           snapshot: sqlite3.Connection | None = None,
                           public_key: Ed25519PublicKey | None = None) -> tuple[bool, str]:
    previous_anchor_hash = '0' * 64
    previous_ledger_count = 0
    previous_created = ''
    seen_pq = False
    seen_merkle = False
    ledger_heads: list[str] = []
    merkle_claims: dict[int, list[tuple[int, str]]] = {}

    # The node's keys are the keys of the newest key period; earlier periods' public keys
    # come from the rotation anchors, which carry them.
    node_pq: tuple[Any, str] | None = None
    first_hybrid = next((i for i, a in enumerate(anchors, 1)
                         if isinstance(a, dict) and a.get('schema') in HYBRID_SCHEMAS), None)
    if first_hybrid is not None:
        try:
            node_pq = load_pq_public_key()
        except Exception:
            return False, 'post-quantum verification unavailable'
        if node_pq is None:
            return False, f'post-quantum public key missing for anchor {first_hybrid}'
    try:
        period_keys = _period_public_keys(anchors)
        periods = _rotation.KeyPeriods.for_log(anchors, current_key_id,
                                               node_pq[1] if node_pq else None)
    except _rotation.RotationError:
        return False, ROTATION_FAILED.format(index=next(
            (i for i, a in enumerate(anchors, 1) if _rotation.is_rotation(a)), 1))
    except Exception:
        return False, 'anchor verification initialization failed'
    if public_key is not None:
        period_keys[current_key_id] = public_key
    if node_pq is not None:
        period_keys[node_pq[1]] = node_pq[0]

    for index, anchor in enumerate(anchors, 1):
        try:
            sequence = int(anchor['seq'])
            ledger_count = int(anchor['ledger_count'])
            # Compared with the ledger entry it names once the signature
            # chain is verified (below).
            ledger_heads.append(str(anchor['ledger_head']))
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
        schema = anchor.get('schema')
        hybrid = schema in HYBRID_SCHEMAS
        merkle = schema in MERKLE_SCHEMAS

        if legacy and hybrid:
            return False, f'anchor {index} claims {schema} without a key identity'
        if seen_pq and not hybrid:
            return False, f'post-quantum downgrade at anchor {index}'
        if seen_merkle and not merkle:
            return False, f'merkle commitment downgrade at anchor {index}'

        fields, signatures = _anchor_fields(anchor)
        if not legacy and set(anchor) - set(fields) - signatures:
            return False, f'anchor {index} has unexpected fields'
        try:
            periods.anchor(anchor, index)
        except _rotation.RotationError:
            return False, ROTATION_FAILED.format(index=index)
        key_id, pq_key_id = periods.key_id, periods.pq_key_id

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
                    merkle_claims.setdefault(ledger_count, []).append((index, root))
        except (KeyError, ValueError):
            return False, f'anchor {index} malformed'

        if not secrets.compare_digest(expected_hash, anchor_hash):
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
            if anchor.get('pq_key_id') != pq_key_id or pq_key_id not in period_keys:
                return False, f'post-quantum key identity mismatch at anchor {index}'
            try:
                pq_signature = _b64_canonical(anchor['pq_signature'])
                period_keys[pq_key_id].verify(pq_signature, anchor_hash.encode('ascii'),
                                              PQ_CONTEXTS[schema])
            except Exception:
                return False, f'post-quantum signature invalid at anchor {index}'
            seen_pq = True
            seen_merkle = seen_merkle or merkle
        periods.signed(hybrid)

        previous_anchor_hash = anchor_hash
        previous_ledger_count = ledger_count
        previous_created = created

    if periods.rotations and (periods.key_id, periods.pq_key_id) != (
            current_key_id, node_pq[1] if node_pq else None):
        return False, ('the node keys are not the keys of the newest key period; if a key '
                       'rotation was interrupted, finish it: tools/rf_rotate_keys.py rotate --kit KIT')

    try:
        with (contextlib.nullcontext(snapshot) if snapshot is not None
              else contextlib.closing(_connect())) as anchor_conn:
            if snapshot is None:
                anchor_conn.execute('BEGIN')
            row = anchor_conn.execute(
                'SELECT id, entry_hash FROM ledger_entries ORDER BY id DESC LIMIT 1'
            ).fetchone()
            for index, item in enumerate(anchors, 1):
                anchored_count = int(item['ledger_count'])
                if anchored_count == 0:
                    stored_head = '0' * 64
                else:
                    found = anchor_conn.execute(
                        'SELECT entry_hash FROM ledger_entries WHERE id = ?',
                        (anchored_count,),
                    ).fetchone()
                    if found is None:
                        return (
                            False,
                            f'anchor {index} references missing ledger entry '
                            f'{anchored_count}',
                        )
                    stored_head = str(found[0])
                if not secrets.compare_digest(
                    stored_head, ledger_heads[index - 1]
                ):
                    return (
                        False,
                        f'anchor {index} ledger head differs from ledger '
                        f'entry {anchored_count}',
                    )
            if merkle_claims:
                hashes = [str(item[0]) for item in anchor_conn.execute(
                    'SELECT entry_hash FROM ledger_entries WHERE id <= ? ORDER BY id ASC',
                    (max(merkle_claims),),
                ).fetchall()]
                try:
                    roots = _merkle.roots_at(hashes, merkle_claims)
                except ValueError:
                    return False, 'merkle commitment references missing ledger entries'
                for count, claims in merkle_claims.items():
                    for index, claimed in claims:
                        if not secrets.compare_digest(roots[count], claimed):
                            return False, f'merkle root mismatch at anchor {index}'
    except sqlite3.Error:
        return False, 'ledger unreadable'

    current_count = int(row[0]) if row else 0
    current_head = str(row[1]) if row else '0' * 64

    latest = anchors[-1]

    if int(latest['ledger_count']) > current_count:
        return False, 'ledger is shorter than latest anchor'

    if int(latest['ledger_count']) == current_count:
        if latest['ledger_head'] != current_head:
            return False, 'ledger head differs from latest anchor'

    return True, f'verified {len(anchors)} anchors'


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


def _custody(device_roles: Any) -> dict[str, str]:
    """Where each key of a kit lives: 'device' for the roles named, 'file' for the others."""
    roles = tuple(device_roles or ())
    unknown = sorted(set(roles) - set(KEY_ROLES))
    if unknown:
        raise ValueError(f'unknown key role {unknown[0]!r}; the roles are ed25519 and mldsa65')
    return {role: 'device' if role in roles else 'file' for role in KEY_ROLES}


def _valid_custody(custody: Any) -> bool:
    return (isinstance(custody, dict) and set(custody) == set(KEY_ROLES)
            and all(custody[role] in KIT_CUSTODY for role in KEY_ROLES))


def _raw_public(public: Any) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _load_public_key(path: Path, role: str) -> Any:
    """A role's public key from a SubjectPublicKeyInfo PEM file, of the right type."""
    try:
        public = serialization.load_pem_public_key(path.read_bytes())
    except ValueError as exc:
        raise ValueError(f'{path} is not a PEM public key') from exc
    if role == 'ed25519':
        expected, name = Ed25519PublicKey, 'Ed25519'
    else:
        mldsa = _pq_module()
        expected, name = (mldsa.MLDSA65PublicKey if mldsa else ()), 'ML-DSA-65'
    if not isinstance(public, expected):
        raise ValueError(f'{path} does not hold an {name} public key')
    return public


def _device_signer(role: str, public: Any) -> Any:
    """Sign with a key held in a device, through the role's signer command (it is told the key id)."""
    if not _signer.configured(role):
        raise ValueError(f'the {role} key is held in a device: set {_signer.COMMAND_VARIABLES[role]} '
                         'to the command that signs with it (docs/EXTERNAL-SIGNERS.md)')
    return _signer.ExternalSigner(role, public)


def _used_key_ids(anchors: list[dict[str, Any]]) -> set[str]:
    """Every key id the ledger has used, and the node's own; a kit may reuse none of them."""
    used: set[str] = set()
    for anchor in anchors:
        rotation = anchor.get('rotation') if isinstance(anchor.get('rotation'), dict) else {}
        for value in (anchor.get('key_id'), anchor.get('pq_key_id'),
                      rotation.get('prev_key_id'), rotation.get('prev_pq_key_id')):
            if isinstance(value, str):
                used.add(value)
    if PUBLIC_KEY_PATH.exists():
        _, key_id, node_pq = _node_public_ids()
        used.add(key_id)
        if node_pq is not None:
            used.add(node_pq[1])
    return used


def _generate_kit(kit_dir: str | Path, device_roles: Any = (),
                  forbidden: set[str] | frozenset[str] = frozenset()) -> dict[str, Any]:
    """Make a rotation kit in a new directory; return its manifest record.

    Each key is generated here as a file, sealed under RF_KEY_PASSPHRASE when set, unless
    its role is in `device_roles`. A device key's private key never leaves its device:
    the kit directory must already hold the public key exported from it, and the device
    must prove it holds that key by signing a random challenge before anything is
    written. Keys whose ids are in `forbidden` (keys the ledger has used) are refused.
    """
    mldsa = _pq_module()
    if mldsa is None:
        raise ValueError('key rotation needs ML-DSA-65, which this cryptography build lacks')
    custody = _custody(device_roles)
    path = _kit_directory(kit_dir)
    path.mkdir(mode=stat.S_IRWXU, parents=True, exist_ok=True)
    if (path / KIT_MANIFEST_NAME).exists():
        raise ValueError(f'{path} already holds a rotation kit; use an empty directory')
    keys: dict[str, tuple[Any, Any]] = {}
    for role in KEY_ROLES:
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
            private = (Ed25519PrivateKey.generate() if role == 'ed25519'
                       else mldsa.MLDSA65PrivateKey.generate())
            keys[role] = (private, private.public_key())
    key_id = _key_id(_raw_public(keys['ed25519'][1]))
    pq_key_id = _pq_key_id(_raw_public(keys['mldsa65'][1]))
    if key_id in forbidden or pq_key_id in forbidden:
        raise ValueError(f'{path} holds a key this ledger has used before; a kit needs new keys')
    for role in KEY_ROLES:
        if custody[role] == 'device':
            _signer.prove_possession(_device_signer(role, keys[role][1]))
    spki = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    passphrase = _keyseal.passphrase_from_env()
    record = {'schema': NEXT_KEY_SCHEMA, 'key_id': key_id, 'pq_key_id': pq_key_id,
              'next_key_digest': _rotation.next_key_digest(key_id, pq_key_id),
              'custody': custody, 'created_at': _utc_now()}
    for role in KEY_ROLES:
        private, public = keys[role]
        if private is not None:
            private_name, public_name = KIT_ROLE_FILES[role]
            _write_kit_file(path, private_name, _keyseal.serialize_private_key(private, role, passphrase))
            _write_kit_file(path, public_name, public.public_bytes(*spki))
    _write_kit_file(path, KIT_MANIFEST_NAME, (_canonical_json(record) + '\n').encode('utf-8'))
    return record


def _discard_kit(kit_dir: str | Path, record: dict[str, Any]) -> None:
    """Remove what _generate_kit wrote for a kit no anchor committed to (never a device's public key)."""
    path = _kit_directory(kit_dir)
    (path / KIT_MANIFEST_NAME).unlink(missing_ok=True)
    for role in KEY_ROLES:
        if record['custody'][role] == 'file':
            for name in KIT_ROLE_FILES[role]:
                (path / name).unlink(missing_ok=True)


def _read_kit(kit_dir: str | Path) -> dict[str, Any]:
    """Load a rotation kit: its keys must match its manifest.

    A file key is loaded (and unsealed). A device key is its public key; it signs through
    the device when the kit is used.
    """
    mldsa = _pq_module()
    if mldsa is None:
        raise ValueError('key rotation needs ML-DSA-65, which this cryptography build lacks')
    path = _kit_directory(kit_dir)
    try:
        record = json.loads((path / KIT_MANIFEST_NAME).read_text(encoding='utf-8'))
    except FileNotFoundError as exc:
        raise ValueError(f'{path} is not a complete rotation kit: {exc.filename} is missing') from exc
    except ValueError as exc:
        raise ValueError(f'{path}: {KIT_MANIFEST_NAME} is not JSON') from exc
    if not isinstance(record, dict):
        raise ValueError(f'{path}: {KIT_MANIFEST_NAME} is malformed')
    # Kits written before keys could be held in a device hold both keys as files.
    custody = record.get('custody', {role: 'file' for role in KEY_ROLES})
    if not _valid_custody(custody):
        raise ValueError(f'{path}: {KIT_MANIFEST_NAME} has a malformed custody field')
    kit: dict[str, Any] = {'path': path, 'custody': dict(custody)}
    for role, short in (('ed25519', 'ed'), ('mldsa65', 'pq')):
        private_name, public_name = KIT_ROLE_FILES[role]
        try:
            if custody[role] == 'file':
                private = _load_private_key_file(path / private_name, role)
                expected = Ed25519PrivateKey if role == 'ed25519' else mldsa.MLDSA65PrivateKey
                if not isinstance(private, expected):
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
    key_id, pq_key_id = _key_id(kit['ed_raw']), _pq_key_id(kit['pq_raw'])
    if (record.get('key_id'), record.get('pq_key_id')) != (key_id, pq_key_id):
        raise ValueError(f'{path}: the keys do not match {KIT_MANIFEST_NAME}')
    kit.update(key_id=key_id, pq_key_id=pq_key_id,
               next_key_digest=_rotation.next_key_digest(key_id, pq_key_id))
    return kit


def _kit_signers(kit: dict[str, Any]) -> tuple[Any, Any]:
    """The kit's two signers: its file keys, or its device keys through the signer commands."""
    return (kit['ed'] or _device_signer('ed25519', kit['ed_public']),
            kit['pq'] or _device_signer('mldsa65', kit['pq_public']))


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


def _custody_notes(kit: dict[str, Any]) -> list[str]:
    """What the operator must change in the node's environment after installing `kit`."""
    notes = []
    for role in KEY_ROLES:
        variable = _signer.COMMAND_VARIABLES[role]
        if kit['custody'][role] == 'device':
            notes.append(f'the {role} key is held in a device: keep {variable} set for the node')
        elif _signer.configured(role):
            notes.append(f'the {role} key is now a file in the data directory: unset {variable} '
                         'for the node')
    return notes


def _node_public_ids() -> tuple[bytes, str, tuple[Any, str] | None]:
    public = serialization.load_pem_public_key(PUBLIC_KEY_PATH.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise TypeError('the node public key is not Ed25519')
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw, _key_id(raw), load_pq_public_key()


def _install_kit(kit: dict[str, Any]) -> None:
    """Make a kit's keys the node's keys. Idempotent, so an interrupted install can rerun.

    Private keys first (a file key is stored; for a device key the retired key file is
    removed), then public keys, then the key id file, so a matching key id file means the
    whole install finished. The public key writes fsync the directory, which also makes
    the removals durable.
    """
    spki = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    for role, short, private_path in (('ed25519', 'ed', PRIVATE_KEY_PATH),
                                      ('mldsa65', 'pq', pq_private_key_path())):
        if kit[short] is not None:
            _store_private_key(private_path, kit[short], role)
        else:
            private_path.unlink(missing_ok=True)
    _atomic_write(PUBLIC_KEY_PATH, kit['ed_public'].public_bytes(*spki), 0o600)
    _atomic_write(pq_public_key_path(), kit['pq_public'].public_bytes(*spki), 0o600)
    _write_text_atomic(KEY_ID_PATH, kit['key_id'] + '\n', 0o600)
    _SEALED_KEY_CACHE.clear()
    next_key_path().unlink(missing_ok=True)  # the log holds the commitment from now on


def prepare_next_keys(kit_dir: str | Path, replace: bool = False,
                      device_roles: Any = ()) -> dict[str, Any]:
    """Make the next key pair's kit in `kit_dir` and commit to it from the next anchor on.

    For a key period without a commitment yet (every ledger before rf.anchor.v5). After
    the first rotation each rotation prepares its own successor, so this is not needed
    again. Keys of the roles in `device_roles` stay in a device (see _generate_kit). Move
    the kit off the node once it is written.
    """
    _secure_directory()
    with _anchor_lock():
        anchors = _read_anchors()
        commitment, since = _commitment_in_force(anchors)
        if commitment is not None:
            raise ValueError(f'the next keys were committed at anchor {since}; rotate to them '
                             '(tools/rf_rotate_keys.py rotate) instead of preparing others')
        staged = _read_next_key()
        if staged is not None and not replace:
            raise ValueError(f'next keys {staged["key_id"]} are already prepared; no anchor has '
                             'committed to them yet, so they can still be replaced (--replace)')
        record = _generate_kit(kit_dir, device_roles, forbidden=_used_key_ids(anchors))
        _write_text_atomic(next_key_path(), _canonical_json(record) + '\n', 0o600)
    return {'status': 'prepared', 'kit': str(_kit_directory(kit_dir)), **record}


def rotate_keys(kit_dir: str | Path, new_kit_dir: str | Path | None = None,
                recovery: bool = False, new_device_roles: Any = ()) -> dict[str, Any]:
    """Rotate the node to the keys in `kit_dir`, committing to a new kit in `new_kit_dir`.

    planned (default): the rotation anchor is signed by the new keys AND the current
    keys. recovery: the current keys are lost or stolen, so only the new keys sign, and
    the kit must hold exactly the keys the current period committed to.

    Keys held in a device sign through its signer command, current and new keys alike
    (the command is told which key id to use). The new kit's keys for the roles in
    `new_device_roles` stay in a device too.

    The rotation anchor is appended first (the commit point), then the kit's keys are
    installed. If installation is interrupted, rerun with the same kit: it finishes it.
    If signing fails before that, nothing is written and the new kit is removed again.
    """
    mode = 'recovery' if recovery else 'planned'
    kit = _read_kit(kit_dir)
    init_db()
    with _anchor_lock():
        anchors = _read_anchors()
        if not anchors:
            raise ValueError('the ledger has no anchors yet; create one before rotating keys')
        node_ed_raw, node_key_id, node_pq = _node_public_ids()
        newest = anchors[-1]
        kit_ids = (kit['key_id'], kit['pq_key_id'])
        if _rotation.is_rotation(newest) and (newest.get('key_id'), newest.get('pq_key_id')) == kit_ids:
            installed = (node_key_id, node_pq[1] if node_pq else None) == kit_ids and \
                KEY_ID_PATH.exists() and KEY_ID_PATH.read_text(encoding='utf-8').strip() == kit['key_id']
            if not installed:
                _install_kit(kit)
            return {'status': 'already installed' if installed else 'resumed',
                    'seq': len(anchors), 'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'],
                    'custody': kit['custody'], 'notes': _custody_notes(kit)}
        if node_pq is None:
            raise ValueError('key rotation needs a post-quantum (hybrid) ledger')
        ok, reason = _verify_anchor_records(anchors, node_key_id)
        if not ok:
            raise ValueError(f'refusing to rotate the keys of a ledger that does not verify: {reason}')
        periods = _rotation.KeyPeriods.for_log(anchors, node_key_id, node_pq[1])
        for index, anchor in enumerate(anchors, 1):
            periods.anchor(anchor, index)
            periods.signed(anchor.get('schema') in HYBRID_SCHEMAS)
        if newest.get('schema') not in HYBRID_SCHEMAS:
            raise ValueError('the newest anchor has no post-quantum signature; create a hybrid anchor first')
        if kit['key_id'] in periods.used or kit['pq_key_id'] in periods.used:
            raise ValueError('the kit holds a key this ledger has used before')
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
        if not recovery:
            current_ed = _current_signer('ed25519', PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)
            current_pq = _current_signer('mldsa65', pq_private_key_path(), pq_public_key_path())
            if _raw_public(current_ed.public_key()) != node_ed_raw \
                    or _pq_key_id(_raw_public(current_pq.public_key())) != node_pq[1]:
                raise ValueError('the node private keys do not match its public keys')
        new_ed, new_pq = _kit_signers(kit)

        rows = _ledger_snapshot()
        ok, reason = _check_chain_rows(rows)
        if not ok:
            raise ValueError(f'ledger verification failed: {reason}')
        created_at = _utc_now()
        _check_extends_newest_anchor(rows, anchors, created_at)
        following = _generate_kit(new_kit_dir, new_device_roles,
                                  forbidden=set(periods.used) | {kit['key_id'], kit['pq_key_id']})
        core = {
            'schema': ANCHOR_SCHEMA_V5, 'seq': len(anchors) + 1, 'created_at': created_at,
            'ledger_count': int(rows[-1][0]) if rows else 0,
            'ledger_head': str(rows[-1][5]) if rows else '0' * 64,
            'prev_anchor_hash': newest['anchor_hash'],
            'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'],
            'merkle_root': _merkle.merkle_root(str(item[5]) for item in rows),
            'next_key_digest': following['next_key_digest'],
            'rotation': {
                'mode': mode, 'prev_key_id': node_key_id, 'prev_pq_key_id': node_pq[1],
                'prev_public_key': base64.b64encode(node_ed_raw).decode('ascii'),
                'prev_pq_public_key': base64.b64encode(_pq_raw(node_pq[0])).decode('ascii'),
                'prev_next_key_digest': periods.commitment,
                'public_key': base64.b64encode(kit['ed_raw']).decode('ascii'),
                'pq_public_key': base64.b64encode(kit['pq_raw']).decode('ascii'),
            },
        }
        anchor_hash = _canonical_anchor_hash(core)
        signed = anchor_hash.encode('ascii')
        try:
            # Devices can fail here (locked, unreachable, wrong key). Nothing is written
            # until every signature is in hand and verified, and the new kit, which no
            # anchor committed to, is removed again so the same command can be rerun.
            anchor = {**core, 'anchor_hash': anchor_hash,
                      'signature': base64.b64encode(new_ed.sign(signed)).decode('ascii'),
                      'pq_signature': base64.b64encode(
                          new_pq.sign(signed, PQ_CONTEXTS[ANCHOR_SCHEMA_V5])).decode('ascii')}
            if not recovery:
                anchor['rotation_signature'] = base64.b64encode(
                    current_ed.sign(_rotation.ROTATION_ED25519_PREFIX + signed)).decode('ascii')
                anchor['rotation_pq_signature'] = base64.b64encode(
                    current_pq.sign(signed, _rotation.ROTATION_CONTEXT)).decode('ascii')
            periods.anchor(anchor, core['seq'])  # self-check against the rotation rules
        except BaseException:
            _discard_kit(new_kit_dir, following)
            raise
        _append_anchor_line(anchor)
        _install_kit(kit)
    return {'status': 'rotated', 'mode': mode, 'seq': core['seq'], 'anchor_hash': anchor_hash,
            'previous_key_id': node_key_id, 'previous_pq_key_id': node_pq[1],
            'key_id': kit['key_id'], 'pq_key_id': kit['pq_key_id'],
            'committed_in_advance': periods.rotations[-1]['committed'],
            'next_key_digest': following['next_key_digest'], 'new_kit': str(_kit_directory(new_kit_dir)),
            'custody': kit['custody'], 'new_kit_custody': following['custody'],
            'notes': _custody_notes(kit)}


def key_status() -> dict[str, Any]:
    """Public key-rotation status: keys in force, the commitment, rotations so far."""
    anchors = _read_anchors()
    _, node_key_id, node_pq = _node_public_ids()
    commitment, since = _commitment_in_force(anchors)
    staged = _read_next_key()
    rotations = []
    for index, anchor in enumerate(anchors, 1):
        if _rotation.is_rotation(anchor):
            rotations.append({'seq': index, 'mode': anchor['rotation'].get('mode'),
                              'key_id': anchor.get('key_id'), 'pq_key_id': anchor.get('pq_key_id'),
                              'committed_in_advance': anchor['rotation'].get('prev_next_key_digest') is not None})
    newest = anchors[-1] if anchors else {}
    pending = bool(anchors) and 'key_id' in newest and newest.get('key_id') != node_key_id
    custody = {role: 'file' if path.exists() else 'device'
               for role, path in (('ed25519', PRIVATE_KEY_PATH), ('mldsa65', pq_private_key_path()))}
    return {'key_id': node_key_id, 'pq_key_id': node_pq[1] if node_pq else None,
            'custody': custody, 'next_key_digest': commitment, 'committed_at_anchor': since,
            'prepared_next_key_id': staged['key_id'] if staged else None,
            'prepared_next_custody': staged.get('custody') if staged else None,
            'rotations': rotations, 'install_pending': pending}


def repair_anchor_log() -> dict[str, Any]:
    """Recover from an interrupted anchor append without destroying evidence.

    Under the anchor lock: if the log does not end in a newline, the trailing fragment
    is copied to anchors.torn.<UTC timestamp>.bin (mode 0600) and the log is rewritten
    atomically, either terminated (the fragment is a complete JSON object that only lost
    its newline; verify_anchors still checks its hash and signatures) or truncated to its
    last complete line. The repair is then recorded in the ledger itself as a
    `maintenance.anchor_log.repaired` entry with the fragment's SHA-256, so the repair is
    tamper-evident. A log that is not torn is left untouched.
    """
    with _anchor_lock():
        if not ANCHOR_PATH.exists() or not _anchor_log_is_torn():
            return {'status': 'clean'}
        raw = ANCHOR_PATH.read_bytes()
        cut = raw.rfind(b'\n') + 1
        fragment = raw[cut:]
        try:
            complete = isinstance(json.loads(fragment.decode('utf-8')), dict)
        except ValueError:
            complete = False
        stamp = _utc_now().replace(':', '').replace('-', '').replace('.', '')
        quarantine = DATA_DIR / f'anchors.torn.{stamp}.bin'
        _atomic_write(quarantine, fragment, 0o600)
        action = 'terminated' if complete else 'truncated'
        _atomic_write(ANCHOR_PATH, raw + b'\n' if complete else raw[:cut], 0o600)
        entry = append_entry('maintenance.anchor_log.repaired', {
            'action': action,
            'fragment_bytes': len(fragment),
            'fragment_sha256': _sha256(fragment),
            'quarantine': quarantine.name,
        })
    return {'status': 'repaired', 'action': action, 'fragment_bytes': len(fragment),
            'quarantine': str(quarantine), 'ledger_entry': entry['id']}


def health() -> dict[str, Any]:
    import logging
    log = logging.getLogger('rightsframes.core')
    chain_ok, chain_reason = verify_chain()
    anchor_ok, anchor_reason = verify_anchors()
    if not chain_ok:
        log.warning('ledger verification failed: %s', chain_reason)
    if not anchor_ok:
        log.warning('anchor verification failed: %s', anchor_reason)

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
