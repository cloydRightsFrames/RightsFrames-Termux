"""Per-principal credentials, scopes and idempotency for RightsFrames API v1.

Tokens look like rfp1.<principal-id>.<secret>. Only a salted hash of the secret is
stored. Principal ids are never reused.

The secret is 256 bits from the operating system's random source, so it cannot be
guessed and a deliberately slow hash adds no strength: NIST SP 800-63B asks for a
memory- or time-hard KDF only for secrets people choose. New tokens are stored as a
salted, domain-separated SHA-256 (`sha256$SALT$HASH`). Tokens issued before this kept
the PBKDF2-SHA256 form (`pbkdf2_sha256$ITERATIONS$SALT$HASH`) and still verify; a slow
KDF on every request made each call, and each forged one, cost about 0.1 s of CPU on a
phone. Rotate an old token (revoke the principal, create a new one) to move it over.

Principals and idempotency records live in ledger.db next to the ledger itself, so every
credential change and its audit entry commit in ONE SQLite transaction: either both are
durable or neither is, across crashes and power loss. Earlier releases kept them in a
separate principals.db; it is migrated into ledger.db once, in a single transaction that
also appends an `auth.store.migrated` ledger entry, and then renamed to
principals.db.migrated (kept for the operator to inspect and delete).
"""
from __future__ import annotations

import hashlib
import hmac
import contextlib
import json
import os
import re
import secrets
import sqlite3
from typing import Any, Callable, Iterator

if __package__:
    from . import rf_core
else:
    import rf_core

SCOPES = frozenset({
    'entries:write', 'ledger:read', 'anchor:create', 'evidence:export', 'admin:principals',
})
TOKEN_PREFIX = 'rfp1'
_ID = re.compile(r'^[a-z0-9][a-z0-9-]{2,39}\Z')
_PBKDF2_NAME = 'sha256'
_PBKDF2_ITERATIONS = 310_000
# Stored tokens of earlier releases name their own iteration count; one far above any
# this code wrote is refused rather than run (a damaged or planted row is not a way to
# make every request spin).
_PBKDF2_MAX_ITERATIONS = 10_000_000
_SHA256_SCHEME = 'sha256'
_PBKDF2_SCHEME = 'pbkdf2_sha256'
_TOKEN_DOMAIN = b'rf.api-token.v1\x00'
_SALT_HEX = re.compile(r'^[0-9a-f]{32}\Z')
_HASH_HEX = re.compile(r'^[0-9a-f]{64}\Z')


def _token_hash(secret: str, salt_hex: str) -> str:
    """PBKDF2-SHA256 of a secret: the form tokens issued before the SHA-256 form use."""
    return hashlib.pbkdf2_hmac(
        _PBKDF2_NAME, secret.encode('utf-8'), bytes.fromhex(salt_hex), _PBKDF2_ITERATIONS
    ).hex()


def _sha256_token_hash(secret: str, salt_hex: str) -> str:
    return hashlib.sha256(_TOKEN_DOMAIN + bytes.fromhex(salt_hex) + secret.encode('utf-8')).hexdigest()


def _stored_token_hash(secret: str) -> str:
    salt_hex = secrets.token_hex(16)
    return f'{_SHA256_SCHEME}${salt_hex}${_sha256_token_hash(secret, salt_hex)}'


def _token_matches(stored: str, secret: str) -> bool:
    """True when `secret` is the token whose hash is `stored` (either form); constant time."""
    parts = stored.split('$')
    try:
        if len(parts) == 3 and parts[0] == _SHA256_SCHEME:
            _, salt_hex, expected = parts
            if not _SALT_HEX.match(salt_hex) or not _HASH_HEX.match(expected):
                return False
            supplied = _sha256_token_hash(secret, salt_hex)
        elif len(parts) == 4 and parts[0] == _PBKDF2_SCHEME:
            _, iterations_text, salt_hex, expected = parts
            iterations = int(iterations_text)
            if not 1 <= iterations <= _PBKDF2_MAX_ITERATIONS or not _HASH_HEX.match(expected):
                return False
            supplied = hashlib.pbkdf2_hmac(_PBKDF2_NAME, secret.encode('utf-8'),
                                           bytes.fromhex(salt_hex), iterations).hex()
        else:
            return False
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(supplied, expected)


# Checked for a principal id that does not exist, so that path costs what a principal with a
# SHA-256 hash does. A principal still on a PBKDF2 hash takes measurably longer, so its id
# can be told from an unknown one by timing; ids are names, not secrets (every token and
# audit entry carries one), and rotating the token removes the difference.
_DUMMY_STORED = _stored_token_hash(secrets.token_urlsafe(32))


class Conflict(ValueError):
    """State conflict (exists, already revoked, last admin)."""


class IdempotencyConflict(Exception):
    """Idempotency key reused with a different request."""


_AUTH_SCHEMA = (
    'CREATE TABLE IF NOT EXISTS principals ('
    'id TEXT PRIMARY KEY, scopes TEXT NOT NULL, label TEXT NOT NULL, '
    'token_hash TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)',
    'CREATE TABLE IF NOT EXISTS idempotency ('
    'principal_id TEXT NOT NULL, key TEXT NOT NULL, request_hash TEXT NOT NULL, '
    'response TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (principal_id, key))',
    'CREATE TABLE IF NOT EXISTS rf_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
)
LEGACY_DB_NAME = 'principals.db'
_MIGRATION_KEY = 'auth_store'


def _ensure_schema(conn: sqlite3.Connection) -> None:
    for statement in _AUTH_SCHEMA:
        conn.execute(statement)


def _migrate_legacy_store(conn: sqlite3.Connection) -> None:
    """Move a pre-0.4 principals.db into ledger.db exactly once, atomically and audited."""
    legacy = rf_core.DATA_DIR / LEGACY_DB_NAME
    if not legacy.exists():
        return
    conn.execute('BEGIN IMMEDIATE')
    try:
        done = conn.execute('SELECT value FROM rf_meta WHERE key = ?', (_MIGRATION_KEY,)).fetchone()
        if done is None:
            source = sqlite3.connect(str(legacy), timeout=5)
            try:
                tables = {row[0] for row in source.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'")}
                principals = source.execute(
                    'SELECT id, scopes, label, token_hash, created_at, revoked_at FROM principals'
                ).fetchall() if 'principals' in tables else []
                idempotency = source.execute(
                    'SELECT principal_id, key, request_hash, response, created_at FROM idempotency'
                ).fetchall() if 'idempotency' in tables else []
            finally:
                source.close()
            conn.executemany('INSERT INTO principals (id, scopes, label, token_hash, created_at, '
                             'revoked_at) VALUES (?, ?, ?, ?, ?, ?)', principals)
            conn.executemany('INSERT INTO idempotency (principal_id, key, request_hash, response, '
                             'created_at) VALUES (?, ?, ?, ?, ?)', idempotency)
            record = {'from': LEGACY_DB_NAME, 'principals': len(principals),
                      'idempotency_keys': len(idempotency)}
            rf_core.append_entry_in(conn, 'auth.store.migrated', record)
            conn.execute('INSERT INTO rf_meta (key, value) VALUES (?, ?)',
                         (_MIGRATION_KEY, json.dumps({**record, 'at': rf_core._utc_now()},
                                                     sort_keys=True)))
        conn.execute('COMMIT')
    except Exception:
        _rollback(conn)
        raise
    # Committed: retire the legacy file so credentials are not kept in two places.
    try:
        os.replace(legacy, legacy.with_name(LEGACY_DB_NAME + '.migrated'))
    except FileNotFoundError:
        pass  # another process already retired it


def _db() -> sqlite3.Connection:
    """Connection to ledger.db with the auth tables present (autocommit; reads only)."""
    conn = rf_core._connect()
    try:
        _ensure_schema(conn)
        _migrate_legacy_store(conn)
    except Exception:
        conn.close()
        raise
    return conn


@contextlib.contextmanager
def _write() -> Iterator[sqlite3.Connection]:
    """One IMMEDIATE transaction on ledger.db covering auth rows and ledger entries."""
    _db().close()  # schema and one-time migration, before taking the write lock
    with rf_core.write_transaction() as conn:
        yield conn


def _rollback(conn: sqlite3.Connection) -> None:
    try:
        conn.execute('ROLLBACK')
    except sqlite3.Error:
        # Best-effort cleanup: avoid masking the original exception path
        # if rollback itself fails (for example, no active transaction).
        pass


def validate_scopes(scopes: Any) -> list[str]:
    if not isinstance(scopes, (list, tuple, set, frozenset)) or not scopes:
        raise ValueError('at least one scope is required')
    unique = sorted(set(scopes))
    unknown = [item for item in unique if item not in SCOPES]
    if unknown:
        raise ValueError(f'unknown scopes: {unknown}')
    return unique


def valid_principal_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_ID.match(value))


def create_principal(principal_id: str, scopes: Any, label: str = '', actor: str = 'unknown') -> str:
    if not valid_principal_id(principal_id):
        raise ValueError('invalid principal id')
    if not isinstance(label, str) or len(label) > 128:
        raise ValueError('invalid label')
    scope_list = validate_scopes(scopes)
    secret = secrets.token_urlsafe(32)
    stored_hash = _stored_token_hash(secret)
    with _write() as conn:
        try:
            conn.execute(
                'INSERT INTO principals (id, scopes, label, token_hash, created_at, revoked_at) '
                'VALUES (?, ?, ?, ?, ?, NULL)',
                (principal_id, json.dumps(scope_list), label, stored_hash, rf_core._utc_now()),
            )
        except sqlite3.IntegrityError:
            raise Conflict('principal already exists') from None
        rf_core.append_entry_in(conn, 'auth.principal.created', {
            'principal': principal_id, 'scopes': scope_list, 'label': label, 'actor': actor,
        })
    return f'{TOKEN_PREFIX}.{principal_id}.{secret}'


def authenticate(token: Any) -> dict[str, Any] | None:
    if not isinstance(token, str) or len(token) > 256:
        return None
    parts = token.split('.')
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX or not valid_principal_id(parts[1]) or not parts[2]:
        return None
    conn = _db()
    try:
        row = conn.execute(
            'SELECT scopes, token_hash, revoked_at FROM principals WHERE id = ?', (parts[1],)
        ).fetchone()
    finally:
        conn.close()
    stored = row[1] if row is not None and isinstance(row[1], str) else _DUMMY_STORED
    matched = _token_matches(stored, parts[2])
    if row is None or not matched or row[2] is not None:
        return None
    return {'id': parts[1], 'scopes': frozenset(json.loads(row[0]))}


def get_principal(principal_id: str) -> dict[str, Any] | None:
    conn = _db()
    try:
        row = conn.execute(
            'SELECT id, scopes, label, created_at, revoked_at FROM principals WHERE id = ?',
            (principal_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return {'id': row[0], 'scopes': json.loads(row[1]), 'label': row[2],
            'created_at': row[3], 'revoked_at': row[4]}


def list_principals() -> list[dict[str, Any]]:
    conn = _db()
    try:
        rows = conn.execute(
            'SELECT id, scopes, label, created_at, revoked_at FROM principals ORDER BY created_at, id'
        ).fetchall()
    finally:
        conn.close()
    return [{'id': r[0], 'scopes': json.loads(r[1]), 'label': r[2],
             'created_at': r[3], 'revoked_at': r[4]} for r in rows]


def revoke_principal(principal_id: str, actor: str) -> None:
    with _write() as conn:
        row = conn.execute(
            'SELECT scopes, revoked_at FROM principals WHERE id = ?', (principal_id,)
        ).fetchone()
        if row is None:
            raise LookupError('principal not found')
        if row[1] is not None:
            raise Conflict('principal already revoked')
        if 'admin:principals' in json.loads(row[0]):
            active_admins = sum(
                1 for (scopes,) in conn.execute('SELECT scopes FROM principals WHERE revoked_at IS NULL')
                if 'admin:principals' in json.loads(scopes)
            )
            if active_admins <= 1:
                raise Conflict('cannot revoke the last active admin')
        conn.execute('UPDATE principals SET revoked_at = ? WHERE id = ?',
                     (rf_core._utc_now(), principal_id))
        rf_core.append_entry_in(conn, 'auth.principal.revoked',
                                {'principal': principal_id, 'actor': actor})


def idempotent_append(principal_id: str, key: str, request_hash: str,
                      action: Callable[[sqlite3.Connection], dict[str, Any]]
                      ) -> tuple[dict[str, Any], bool]:
    """Run action(conn) at most once per (principal, key). Returns (result, replayed).

    action receives the open ledger.db write transaction and must write its entries with
    rf_core.append_entry_in(conn, ...). Its entries and the idempotency record commit
    together, so a crash at any point leaves either all of them or none: a retry after
    a crash can never append a second copy.
    """
    with _write() as conn:
        row = conn.execute(
            'SELECT request_hash, response FROM idempotency WHERE principal_id = ? AND key = ?',
            (principal_id, key),
        ).fetchone()
        if row is not None:
            if not hmac.compare_digest(row[0], request_hash):
                raise IdempotencyConflict()
            return json.loads(row[1]), True
        result = action(conn)
        conn.execute(
            'INSERT INTO idempotency (principal_id, key, request_hash, response, created_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (principal_id, key, request_hash, json.dumps(result, sort_keys=True), rf_core._utc_now()),
        )
    return result, False
