"""Per-principal credentials, scopes and idempotency for RightsFrames API v1.

Tokens look like rfp1.<principal-id>.<secret>. Only a salted PBKDF2-SHA256 hash of the
secret is stored (`pbkdf2_sha256$ITERATIONS$SALT$HASH`). Principal ids are never reused. A
token can have an end (`expires_at`), and rotate_token() replaces it, with the old one valid
a while longer if asked. Every request reads its principal's row, so a revocation counts from
the next request on.

Principals and idempotency records live in ledger.db next to the ledger itself, so every
credential change and its audit entry commit in ONE SQLite transaction: either both are
durable or neither is, across crashes and power loss. Earlier releases kept them in a
separate principals.db; it is migrated into ledger.db once, in a single transaction that
also appends an `auth.store.migrated` ledger entry, and then renamed to
principals.db.migrated (kept for the operator to inspect and delete).
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from collections import OrderedDict
from typing import Any, Callable, Iterator

if __package__:
    from . import rf_core
else:
    import rf_core

SCOPES = frozenset({
    'entries:write', 'ledger:read', 'anchor:create', 'evidence:export', 'admin:principals',
    'metrics:read', 'private:read', 'private:erase',
})
TOKEN_PREFIX = 'rfp1'
MAX_TOKEN_DAYS = 3650
MAX_OVERLAP_SECONDS = 7 * 86400
_ID = re.compile(r'^[a-z0-9][a-z0-9-]{2,39}\Z')
_PBKDF2_NAME = 'sha256'
_PBKDF2_ITERATIONS = 310_000
# Stored tokens of earlier releases name their own iteration count; one far above any
# this code wrote is refused rather than run (a damaged or planted row is not a way to
# make every request spin).
_PBKDF2_MAX_ITERATIONS = 10_000_000
_PBKDF2_SCHEME = 'pbkdf2_sha256'
_HASH_HEX = re.compile(r'^[0-9a-f]{64}\Z')


def _env_days(name: str, default: int) -> int:
    raw = os.environ.get(name, '').strip()
    if not raw:
        return default
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= 36500:
        raise ValueError(f'{name} must be a number of days, 1 to 36500')
    return int(raw)


# How long an Idempotency-Key is remembered.
IDEMPOTENCY_DAYS = _env_days('RF_IDEMPOTENCY_DAYS', 30)


def _token_hash(secret: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac(
        _PBKDF2_NAME, secret.encode('utf-8'), bytes.fromhex(salt_hex), _PBKDF2_ITERATIONS
    ).hex()


def _stored_token_hash(secret: str) -> str:
    salt_hex = secrets.token_hex(16)
    return f'{_PBKDF2_SCHEME}${_PBKDF2_ITERATIONS}${salt_hex}${_token_hash(secret, salt_hex)}'


def _token_matches(stored: str, secret: str) -> bool:
    """True when `secret` is the token whose hash is `stored`; constant time. A malformed
    row, or one naming an unknown scheme or an absurd iteration count, never matches."""
    parts = stored.split('$')
    try:
        if len(parts) != 4 or parts[0] != _PBKDF2_SCHEME:
            return False
        _, iterations_text, salt_hex, expected = parts
        iterations = int(iterations_text)
        if not 1 <= iterations <= _PBKDF2_MAX_ITERATIONS or not _HASH_HEX.match(expected):
            return False
        supplied = hashlib.pbkdf2_hmac(_PBKDF2_NAME, secret.encode('utf-8'),
                                       bytes.fromhex(salt_hex), iterations).hex()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(supplied, expected)


# Checked for a principal id that does not exist, so that path costs what a real one does.
_DUMMY_STORED = _stored_token_hash(secrets.token_urlsafe(32))

# PBKDF2 takes about 40 ms, which was nearly all of the time of a request. A stored hash that a
# secret matched once matches it again, so this process remembers which: a keyed digest of the
# secret, under a key that exists only in this process. A wrong secret always takes the 40 ms.
_KNOWN_KEY = secrets.token_bytes(32)
_KNOWN: OrderedDict[str, bytes] = OrderedDict()
_KNOWN_MAX = 10_000
_KNOWN_LOCK = threading.Lock()


def _is_token(stored: str, secret: str, only_known: bool = False) -> bool:
    """_token_matches(), at once for a secret that matched this stored hash before. With
    `only_known`, one that has not is refused without a look at the hash."""
    digest = hmac.new(_KNOWN_KEY, secret.encode('utf-8'), 'sha256').digest()
    with _KNOWN_LOCK:
        known = _KNOWN.get(stored)
        if known is not None:
            _KNOWN.move_to_end(stored)
    if known is not None and hmac.compare_digest(known, digest):
        return True
    if only_known or not _token_matches(stored, secret):
        return False
    with _KNOWN_LOCK:
        _KNOWN[stored] = digest
        while len(_KNOWN) > _KNOWN_MAX:
            _KNOWN.popitem(last=False)
    return True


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
    'CREATE INDEX IF NOT EXISTS idx_idempotency_created_at ON idempotency(created_at)',
    'CREATE TABLE IF NOT EXISTS rf_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
)
# Added in 0.9.0. A token that was replaced stays valid until `previous_until`.
_PRINCIPAL_COLUMNS = ('expires_at', 'previous_hash', 'previous_until')
LEGACY_DB_NAME = 'principals.db'
_MIGRATION_KEY = 'auth_store'


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute('BEGIN IMMEDIATE')
    try:
        for statement in _AUTH_SCHEMA:
            conn.execute(statement)
        present = {row[1] for row in conn.execute('PRAGMA table_info(principals)')}
        for column in _PRINCIPAL_COLUMNS:
            if column not in present:
                conn.execute(f'ALTER TABLE principals ADD COLUMN {column} TEXT')
        conn.execute('COMMIT')
    except Exception:
        _rollback(conn)
        raise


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


def _prepare() -> None:
    with contextlib.closing(rf_core._connect()) as conn:
        _ensure_schema(conn)
        _migrate_legacy_store(conn)


def prepare() -> None:
    """Make sure of the tables, once per process and database, before a write transaction."""
    rf_core.once_per_database('credentials', _prepare)
    if (rf_core.DATA_DIR / LEGACY_DB_NAME).exists():
        _prepare()


def _db() -> sqlite3.Connection:
    """Connection to ledger.db with the auth tables present (autocommit; reads only)."""
    prepare()
    return rf_core._connect()


@contextlib.contextmanager
def _write() -> Iterator[sqlite3.Connection]:
    """One IMMEDIATE transaction on ledger.db covering auth rows and ledger entries."""
    prepare()  # schema and one-time migration, before taking the write lock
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


def _end_of(days: int | None) -> str | None:
    """The time `days` from now, written as rf_core writes times, so that they compare as text."""
    if days is None:
        return None
    if type(days) is not int or not 1 <= days <= MAX_TOKEN_DAYS:
        raise ValueError(f'a token lasts 1 to {MAX_TOKEN_DAYS} days')
    return _from_now(dt.timedelta(days=days))


def _from_now(span: dt.timedelta) -> str:
    return (dt.datetime.now(dt.timezone.utc) + span).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def _new_token(principal_id: str) -> tuple[str, str]:
    """A new token and the hash to store. Only this return value ever holds the token."""
    random_part = secrets.token_urlsafe(32)
    return f'{TOKEN_PREFIX}.{principal_id}.{random_part}', _stored_token_hash(random_part)


def create_principal(principal_id: str, scopes: Any, label: str = '', actor: str = 'unknown',
                     expires_in_days: int | None = None) -> str:
    """Create a principal and return its token, which is stored nowhere."""
    if not valid_principal_id(principal_id):
        raise ValueError('invalid principal id')
    if not isinstance(label, str) or len(label) > 128:
        raise ValueError('invalid label')
    scope_list = validate_scopes(scopes)
    expires_at = _end_of(expires_in_days)
    token, stored_hash = _new_token(principal_id)
    with _write() as conn:
        try:
            conn.execute(
                'INSERT INTO principals (id, scopes, label, token_hash, created_at, revoked_at, expires_at) '
                'VALUES (?, ?, ?, ?, ?, NULL, ?)',
                (principal_id, json.dumps(scope_list), label, stored_hash, rf_core._utc_now(), expires_at),
            )
        except sqlite3.IntegrityError:
            raise Conflict('principal already exists') from None
        rf_core.append_entry_in(conn, 'auth.principal.created', {
            'principal': principal_id, 'scopes': scope_list, 'label': label, 'actor': actor,
            **({'expires_at': expires_at} if expires_at else {}),
        })
    return token


def rotate_token(principal_id: str, actor: str, overlap_seconds: int = 0,
                 expires_in_days: int | None = None) -> str:
    """Give a principal a new token and return it. The old one ends now, or `overlap_seconds`
    from now, so that whoever uses it can change over; never later than it would have ended."""
    if type(overlap_seconds) is not int or not 0 <= overlap_seconds <= MAX_OVERLAP_SECONDS:
        raise ValueError(f'the old token stays valid for 0 to {MAX_OVERLAP_SECONDS} seconds')
    expires_at = _end_of(expires_in_days)
    token, stored_hash = _new_token(principal_id)
    with _write() as conn:
        row = conn.execute('SELECT token_hash, revoked_at, expires_at FROM principals WHERE id = ?',
                           (principal_id,)).fetchone()
        if row is None:
            raise LookupError('principal not found')
        if row[1] is not None:
            raise Conflict('principal is revoked')
        now = rf_core._utc_now()
        if expires_at is None:
            expires_at = row[2]
            if expires_at is not None and expires_at <= now:
                raise Conflict('the token has expired: say how many days the new one is to last')
        old: tuple[str | None, str | None] = (None, None)
        if overlap_seconds:
            until = _from_now(dt.timedelta(seconds=overlap_seconds))
            old = (row[0], until if row[2] is None else min(until, row[2]))
        conn.execute('UPDATE principals SET token_hash = ?, expires_at = ?, previous_hash = ?, '
                     'previous_until = ? WHERE id = ?', (stored_hash, expires_at, *old, principal_id))
        rf_core.append_entry_in(conn, 'auth.principal.rotated', {
            'principal': principal_id, 'actor': actor, 'overlap_seconds': overlap_seconds,
            **({'expires_at': expires_at} if expires_at else {}),
        })
    return token


def authenticate(token: Any, only_known: bool = False) -> dict[str, Any] | None:
    """The principal whose token this is, or None. With `only_known`, None as well for a token
    that this process has not seen before: a check that costs a guesser's requests nothing."""
    if not isinstance(token, str) or len(token) > 256:
        return None
    parts = token.split('.')
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX or not valid_principal_id(parts[1]) or not parts[2]:
        return None
    prepare()
    row = rf_core.reading_connection().execute(
        'SELECT scopes, token_hash, revoked_at, expires_at, previous_hash, previous_until '
        'FROM principals WHERE id = ?', (parts[1],)).fetchone()
    now = rf_core._utc_now()
    current = row[1] if row is not None and isinstance(row[1], str) else _DUMMY_STORED
    if _is_token(current, parts[2], only_known):
        until = row[3] if row is not None else ''
    elif row is not None and isinstance(row[4], str) and str(row[5]) > now and _is_token(row[4], parts[2], only_known):
        until = row[5]
    else:
        return None
    if row is None or row[2] is not None or (until is not None and str(until) <= now):
        return None
    return {'id': parts[1], 'scopes': frozenset(json.loads(row[0]))}


_PRINCIPAL = 'SELECT id, scopes, label, created_at, revoked_at, expires_at, previous_until FROM principals'


def _described(row: Any) -> dict[str, Any]:
    described = {'id': row[0], 'scopes': json.loads(row[1]), 'label': row[2], 'created_at': row[3],
                 'revoked_at': row[4], 'expires_at': row[5]}
    if row[6] is not None and row[6] > rf_core._utc_now():
        described['previous_token_until'] = row[6]
    return described


def get_principal(principal_id: str) -> dict[str, Any] | None:
    with contextlib.closing(_db()) as conn:
        row = conn.execute(f'{_PRINCIPAL} WHERE id = ?', (principal_id,)).fetchone()
    return None if row is None else _described(row)


def list_principals() -> list[dict[str, Any]]:
    with contextlib.closing(_db()) as conn:
        return [_described(row) for row in conn.execute(f'{_PRINCIPAL} ORDER BY created_at, id')]


def revoke_principal(principal_id: str, actor: str) -> None:
    with _write() as conn:
        row = conn.execute(
            'SELECT scopes, revoked_at FROM principals WHERE id = ?', (principal_id,)
        ).fetchone()
        if row is None:
            raise LookupError('principal not found')
        if row[1] is not None:
            raise Conflict('principal already revoked')
        now = rf_core._utc_now()
        if 'admin:principals' in json.loads(row[0]):
            others = sum('admin:principals' in json.loads(scopes) for (scopes,) in conn.execute(
                'SELECT scopes FROM principals WHERE revoked_at IS NULL AND id != ? '
                'AND (expires_at IS NULL OR expires_at > ?)', (principal_id, now)))
            if not others:
                raise Conflict('cannot revoke the last active admin')
        conn.execute('UPDATE principals SET revoked_at = ?, previous_hash = NULL, previous_until = NULL '
                     'WHERE id = ?', (now, principal_id))
        rf_core.append_entry_in(conn, 'auth.principal.revoked',
                                {'principal': principal_id, 'actor': actor})


def _forget_old_keys(conn: sqlite3.Connection) -> None:
    """Drop some records older than IDEMPOTENCY_DAYS: each write takes a few along."""
    conn.execute('DELETE FROM idempotency WHERE rowid IN (SELECT rowid FROM idempotency '
                 'WHERE created_at < ? LIMIT 100)', (_from_now(dt.timedelta(days=-IDEMPOTENCY_DAYS)),))


def idempotent(conn: sqlite3.Connection, principal_id: str, key: str,
               request_hash: Callable[[sqlite3.Connection, dict[str, Any]], str | None],
               action: Callable[[sqlite3.Connection], dict[str, Any]],
               response: Callable[[sqlite3.Connection, dict[str, Any]], dict[str, Any]],
               ) -> tuple[dict[str, Any], bool]:
    """Run action(conn) at most once per (principal, key). Returns (result, replayed).

    `conn` is an open write transaction on ledger.db, in which action() writes its entries with
    rf_core.append_entry_in(conn, ...) and returns which they are. That is what is remembered,
    not the entries themselves, and response(conn, which) makes the answer from it, the first
    time as every other time. Entries and record commit together, so a crash at any point leaves
    either all of them or none: a retry after a crash can never append a second copy.

    request_hash(conn, which) tells this request from another one with the same key. It returns
    None if that cannot be told any more, because a private part was erased since: then the
    request counts as the same, so that nothing is written twice.
    """
    row = conn.execute(
        'SELECT request_hash, response FROM idempotency WHERE principal_id = ? AND key = ?',
        (principal_id, key),
    ).fetchone()
    if row is not None:
        which = json.loads(row[1])
        same = request_hash(conn, which)
        if same is not None and not hmac.compare_digest(row[0], same):
            raise IdempotencyConflict()
        # Releases before 0.9.0 stored the answer itself.
        return (which if 'entry_hash' in which else response(conn, which)), True
    _forget_old_keys(conn)
    which = action(conn)
    conn.execute(
        'INSERT INTO idempotency (principal_id, key, request_hash, response, created_at) '
        'VALUES (?, ?, ?, ?, ?)',
        (principal_id, key, request_hash(conn, which), json.dumps(which, sort_keys=True), rf_core._utc_now()),
    )
    return response(conn, which), False
