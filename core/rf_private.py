"""The private part of an entry: beside the ledger, so that it can be erased.

A ledger never forgets, and a law may demand that it does. So an entry can have a private part,
for personal data above all, of which the ledger holds only a salted digest (`private_sha256`
in the payload; docs/EVIDENCE-BUNDLE-SPEC.md, rf.disclosure.v1). The salt and the content are in
the table private_parts of ledger.db. They are written in one transaction with their entry, and
never go into a bundle, a receipt, a log or another entry.

disclosure() gives salt and content to whoever may see them: with a receipt they prove what the
entry said. erase() removes both, in one transaction with a `private.erased` entry that names
the entries. The ledger verifies as before, and the digest says nothing about the content any more:
the salt is twice as long as the digest, so that every content fits it with some salts.
docs/PERSONAL-DATA.md has the whole picture, with what this cannot do.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from collections.abc import Iterable, Iterator
from typing import Any, NamedTuple

try:  # imported as core.rf_private (package) or as rf_private (core/ on sys.path)
    from . import rf_core as _core
except ImportError:
    import rf_core as _core  # type: ignore[no-redef]

SCHEMA = 'rf.disclosure.v1'
FIELD = 'private_sha256'
CONTEXT = b'rf.private.v1\x00'
SALT_BYTES = 64
MAX_SUBJECT = 128
MAX_DAYS = 36500
# The most private parts that one erase() removes: their numbers fit into one entry, and nobody
# else waits long.
MAX_ERASED = 10_000
_REFERENCE = re.compile(r'^[A-Za-z0-9._-]{1,64}\Z')
_ROWS = ('SELECT e.id, e.entry_hash, e.payload, p.salt, p.content FROM ledger_entries e '
         'LEFT JOIN private_parts p ON p.entry_id = e.id ')


class NoPrivatePart(LookupError):
    """There is no such entry, or nothing private is kept for it (any more)."""


class DamagedPrivatePart(ValueError):
    """What is kept is not what the entry committed to."""


class Sealed(NamedTuple):
    salt: str
    content: str
    digest: str


def _digest(salt: str, content: str) -> str:
    return hashlib.sha256(CONTEXT + bytes.fromhex(salt) + content.encode('utf-8')).hexdigest()


def seal(private: dict[str, Any]) -> Sealed:
    """A private part with a new salt. ValueError if it is no object, or too large."""
    try:
        content = _core._payload_bytes(private).decode('utf-8')
    except ValueError as exc:
        raise ValueError(f'private part: {exc}') from exc
    salt = secrets.token_hex(SALT_BYTES)
    return Sealed(salt, content, _digest(salt, content))


def payload_with(payload: dict[str, Any], sealed: Sealed) -> dict[str, Any]:
    """The payload that commits to this private part."""
    if FIELD in payload:
        raise ValueError(f'the payload has a {FIELD} of its own; the node makes it from the private part')
    return {**payload, FIELD: sealed.digest}


def _time(days: int) -> str:
    when = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)
    return when.isoformat(timespec='microseconds').replace('+00:00', 'Z')


def keep(conn: sqlite3.Connection, entry_id: int, sealed: Sealed, subject: str | None = None,
         erase_after_days: int | None = None) -> None:
    """Keep the private part of an entry that this write transaction has just appended. `subject`
    says whom it is about, in the operator's own terms, to find or erase all of it later."""
    if subject is not None and not 1 <= len(subject) <= MAX_SUBJECT:
        raise ValueError(f'subject must have 1 to {MAX_SUBJECT} characters')
    if erase_after_days is not None and not 1 <= erase_after_days <= MAX_DAYS:
        raise ValueError(f'erase_after_days must be from 1 to {MAX_DAYS}')
    conn.execute('INSERT INTO private_parts (entry_id, salt, content, subject, erase_after) VALUES (?, ?, ?, ?, ?)',
                 (entry_id, sealed.salt, sealed.content, subject,
                  None if erase_after_days is None else _time(erase_after_days)))


def append(entry_type: str, payload: dict[str, Any], private: dict[str, Any], subject: str | None = None,
           erase_after_days: int | None = None) -> dict[str, Any]:
    """Append one entry with a private part; for programs that use the node without its API."""
    sealed = seal(private)
    write = _core.checked_entry(entry_type, payload_with(payload, sealed))
    with _core.write_transaction() as conn:
        entry = write(conn)
        keep(conn, entry['id'], sealed, subject, erase_after_days)
    return entry


def _disclosure(row: tuple[Any, ...]) -> dict[str, Any]:
    entry_id, entry_hash, payload, salt, content = row
    committed = json.loads(payload).get(FIELD)
    if salt is None:
        if isinstance(committed, str):
            raise NoPrivatePart(f'the private part of entry {entry_id} is not here: it was erased, or never sent')
        raise NoPrivatePart(f'entry {entry_id} has no private part')
    try:
        intact = isinstance(committed, str) and hmac.compare_digest(_digest(salt, content), committed)
    except (TypeError, ValueError):
        intact = False
    if not intact:
        raise DamagedPrivatePart(f'the private part kept for entry {entry_id} is not what the entry committed to')
    return {'schema': SCHEMA, 'entry_id': entry_id, 'entry_hash': entry_hash, 'salt': salt, 'content': content}


def disclosure(conn: sqlite3.Connection, entry_id: int) -> dict[str, Any]:
    """The private part of an entry as rf.disclosure.v1, checked against the entry."""
    row = conn.execute(_ROWS + 'WHERE e.id = ?', (entry_id,)).fetchone()
    if row is None:
        raise NoPrivatePart(f'entry {entry_id} does not exist')
    return _disclosure(row)


def about(conn: sqlite3.Connection, subject: str, after_id: int, limit: int, most_bytes: int,
          ) -> tuple[list[dict[str, Any]], int | None]:
    """A page of what is kept about somebody, in the order of the ledger, and after which entry
    the next page begins (None: this was the last). It ends at `limit` or before `most_bytes`,
    but has at least one."""
    found: list[dict[str, Any]] = []
    size = 0
    with contextlib.closing(conn.execute(
            _ROWS + 'WHERE p.subject = ? AND p.entry_id > ? ORDER BY p.entry_id LIMIT ?',
            (subject, after_id, limit + 1))) as rows:
        for row in rows:
            size += len(row[4])
            if found and (len(found) == limit or size > most_bytes):
                return found, found[-1]['entry_id']
            found.append(_disclosure(row))
    return found, None


def _chosen(entry_ids: Iterable[int] | None, subject: str | None, due: bool) -> tuple[str, list[Any]]:
    """The condition on private_parts for one of the three ways to say what to erase."""
    if (entry_ids is not None) + (subject is not None) + due != 1:
        raise ValueError('say what to erase in one way: entry_ids, subject or due')
    if entry_ids is not None:
        wanted = sorted(set(entry_ids))
        if len(wanted) > MAX_ERASED:
            raise ValueError(f'at most {MAX_ERASED} entries at once')
        return 'entry_id IN (SELECT value FROM json_each(?))', [json.dumps(wanted)]
    if subject is not None:
        return 'subject = ?', [subject]
    return 'erase_after <= ?', [_core._utc_now()]


def erase(conn: sqlite3.Connection, actor: str, *, entry_ids: Iterable[int] | None = None, subject: str | None = None,
          due: bool = False, reference: str | None = None) -> dict[str, Any]:
    """Erase the private parts of these entries, or all about a subject, or all whose time has
    come, in the caller's write transaction. At most MAX_ERASED at once; `more` says that there
    are others. What is not there is no error, so that this can be repeated.

    The `private.erased` entry names the entries and `reference`, a case number say, and never
    the subject. _core.empty_log() has to follow the commit: until then SQLite's log has the
    old pages.
    """
    if reference is not None and not _REFERENCE.match(reference):
        raise ValueError('reference may have up to 64 letters, digits, dots, underscores and hyphens')
    condition, values = _chosen(entry_ids, subject, due)
    rows = conn.execute(f'SELECT entry_id FROM private_parts WHERE {condition} '  # nosec B608 - one of the three above
                        'ORDER BY entry_id LIMIT ?', (*values, MAX_ERASED + 1)).fetchall()
    erased = [row[0] for row in rows[:MAX_ERASED]]
    if not erased:
        return {'erased': [], 'more': False, 'entry_id': None}
    # Deleted content is overwritten with zeros (_core._connect).
    conn.executemany('DELETE FROM private_parts WHERE entry_id = ?', [(entry_id,) for entry_id in erased])
    record = {'principal': actor, 'cause': 'due' if due else 'request', 'entries': erased,
              **({} if reference is None else {'reference': reference})}
    entry = _core.append_entry_in(conn, 'private.erased', record)
    return {'erased': erased, 'more': len(rows) > MAX_ERASED, 'entry_id': entry['id']}


def salts(conn: sqlite3.Connection, first: int, last: int) -> bytes:
    """The salts that are still kept for these entries, in their order, one after the other."""
    return b''.join(bytes.fromhex(row[0]) for row in conn.execute(
        'SELECT salt FROM private_parts WHERE entry_id BETWEEN ? AND ? ORDER BY entry_id', (first, last)))


def count(conn: sqlite3.Connection) -> tuple[int, int]:
    """How many private parts are kept, and how many of them should have been erased by now."""
    kept = conn.execute('SELECT COUNT(*) FROM private_parts').fetchone()[0]
    due = conn.execute('SELECT COUNT(*) FROM private_parts WHERE erase_after <= ?', (_core._utc_now(),)).fetchone()[0]
    return kept, due


def damaged(conn: sqlite3.Connection) -> Iterator[str]:
    """What is wrong with the private parts that are kept, one line for each."""
    for row in conn.execute('SELECT p.entry_id, e.entry_hash, e.payload, p.salt, p.content FROM private_parts p '
                            'LEFT JOIN ledger_entries e ON e.id = p.entry_id ORDER BY p.entry_id'):
        if row[1] is None:
            yield f'a private part is kept for entry {row[0]}, which does not exist'
            continue
        try:
            _disclosure(row)
        except DamagedPrivatePart as exc:
            yield str(exc)
