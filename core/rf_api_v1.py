"""RightsFrames API v1: per-principal credentials, scopes, audited privileged operations.

An entry and the `audit.api` entry that says who appended it (principal, action, request
digest) are committed together. An anchor or an export is recorded first, so that the
intent is in the ledger even if the operation fails, and so is whoever reads the private part
of an entry, before they get it. Other reads are scope-gated but not written to the ledger.
docs/API-V1.md describes the API, docs/openapi.json is its contract.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from functools import partial
from pathlib import Path
from typing import Annotated, Any, Awaitable, Callable, Literal

from anyio import CapacityLimiter, to_thread
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi import Path as PathParam
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, BeforeValidator, ConfigDict, Discriminator, Field, Tag

if __package__:
    from . import rf_api_models as models
    from . import rf_auth, rf_checker, rf_consistency, rf_core, rf_private, rf_receipt, rf_telemetry, rf_writer
    from .rf_version import VERSION
else:
    import rf_api_models as models
    import rf_auth
    import rf_checker
    import rf_consistency
    import rf_core
    import rf_private
    import rf_receipt
    import rf_telemetry
    import rf_writer
    from rf_version import VERSION

LOG = logging.getLogger('rightsframes.core')
METRICS = rf_telemetry.METRICS
answers = models.answers
router = APIRouter(prefix='/v1', responses=models.COMMON)
# Additions raise the second number. What v1 has is not changed or taken away.
API_VERSION = '1.1'

WRITER = rf_writer.Writer()
CHECKER = rf_checker.Checker(lambda: rf_checker.check_node())
# How long a request waits for a check that it wants made now.
VERIFY_SECONDS = 50.0
# A client that takes longer than this for 64 KB of a bundle does not get the rest.
SEND_SECONDS = 60.0
MAX_BATCH = 1000
NOT_KEPT = {'Cache-Control': 'no-store'}
MAX_ID = 2 ** 53 - 1  # the largest that every reader of JSON gets right (RFC 8259, section 6)
# A page of entries or anchors ends when it has this much, whatever `limit` allows: one anchor
# of suite v6 is 48 KB, and one entry can be 256 KB.
PAGE_BYTES = 4 * 1024 ** 2
FAIL_LIMIT = 10
FAIL_WINDOW = 60.0
# Clients whose failures are remembered at once. Past it, expired records go first and
# then the longest-quiet clients, so a flood of new addresses cannot wipe the record of
# a client that is still being throttled.
FAIL_TRACKED_MAX = 10000
_FAILURES: dict[str, list[float]] = {}
_FAIL_LOCK = threading.Lock()
_KEY = re.compile(r'^[A-Za-z0-9._-]{8,128}\Z')
_KEY_TOLD = {'pattern': r'^[A-Za-z0-9._-]{8,128}$'}
_exporter_module: Any = None


def client_key(host: str) -> str:
    """The throttling bucket of a client address.

    On the public internet one IPv6 host is normally handed a whole /64 and can use any
    address in it, so global IPv6 clients are counted per /64; counting per address would
    give a single host 2**64 fresh budgets. Private, unique-local and link-local addresses
    are counted one by one: there a /64 is shared by unrelated machines (every link-local
    peer, or a tailnet on Tailscale's former fd7a:115c:a1e0:ab12::/64), and one of them
    retrying a stale token must not lock the others out. IPv4-mapped IPv6 addresses count
    as the IPv4 address.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        if address.is_global:
            return str(ipaddress.IPv6Network((address, 64), strict=False))
    return str(address)


class Pool:
    """Worker threads for one kind of work, and a bound on how many requests wait for them, so
    that no kind can keep the others waiting. Beyond the bound a request is told to come back.

    Most kinds have a single thread. Python runs one at a time anyway, and every change from one
    to the next costs more than reading an entry does: measured with 16 clients, two threads
    made half as many receipts a second as one.
    """

    def __init__(self, threads: int, waiting: int) -> None:
        self._limiter, self._most, self._inside = CapacityLimiter(threads), threads + waiting, 0

    async def run(self, work: Callable[..., Any], *args: Any) -> Any:
        self.enter()
        try:
            return await self.thread(work, *args)
        finally:
            self.leave()

    async def thread(self, work: Callable[..., Any], *args: Any) -> Any:
        return await to_thread.run_sync(partial(work, *args), limiter=self._limiter)

    # Called in the event loop only, which runs one of these at a time.
    def enter(self) -> None:
        if self._inside >= self._most:
            METRICS.count(rf_telemetry.TURNED_AWAY)
            raise HTTPException(status_code=503, detail='too many requests of this kind at once; try again',
                                headers={'Retry-After': '2'})
        self._inside += 1

    def leave(self) -> None:
        self._inside -= 1


READS = Pool(1, 1000)   # one row or two
PAGES = Pool(1, 50)     # up to PAGE_BYTES
PROOFS = Pool(1, 50)
TOKENS = Pool(2, 200)   # a token seen for the first time: 40 ms, in which other threads can run
CHECKS = Pool(8, 0)     # they wait for the one check that runs
HEALTH = Pool(4, 100)   # as these do, but not for long
ANCHORS = Pool(1, 5)
EXPORTS = Pool(1, 3)


def _throttle_check(host: str) -> None:
    now = time.monotonic()
    key = client_key(host)
    with _FAIL_LOCK:
        recent = [t for t in _FAILURES.pop(key, []) if now - t < FAIL_WINDOW]
        if recent:
            # Re-inserted last: a client still knocking is not the one to forget first.
            _FAILURES[key] = recent
        if len(recent) >= FAIL_LIMIT:
            raise HTTPException(status_code=429, detail='too many failed authentications',
                                headers={'Retry-After': str(int(FAIL_WINDOW))})


def _throttle_fail(host: str) -> None:
    now = time.monotonic()
    key = client_key(host)
    with _FAIL_LOCK:
        history = _FAILURES.pop(key, [])
        history.append(now)
        _FAILURES[key] = history[-FAIL_LIMIT:]  # re-inserted: newest activity last
        if len(_FAILURES) > FAIL_TRACKED_MAX:
            for stale in [k for k, times in _FAILURES.items() if now - times[-1] >= FAIL_WINDOW]:
                del _FAILURES[stale]
        while len(_FAILURES) > FAIL_TRACKED_MAX:
            del _FAILURES[next(iter(_FAILURES))]  # the client quiet for longest


def credential(authorization: str | None, token_header: str | None) -> str:
    """The credential a request presents: X-API-Key, else an Authorization header with the
    Bearer scheme, whose name is case-insensitive (RFC 9110 section 11.1). '' if none."""
    if token_header and token_header.strip():
        return token_header.strip()
    if authorization:
        scheme, _, value = authorization.strip().partition(' ')
        if scheme.lower() == 'bearer':
            return value.strip()
    return ''


def require(scope: str) -> Callable[..., Awaitable[dict[str, Any]]]:
    async def dependency(request: Request,
                         authorization: str | None = Header(default=None),
                         token_header: str | None = Header(default=None, alias='x-api-key')) -> dict[str, Any]:
        host = request.client.host if request.client else 'unknown'
        token = credential(authorization, token_header)
        # A token that was right before takes one look at its row, and is let through even while
        # its address is throttled, so that nobody can lock out a neighbour.
        principal = rf_auth.authenticate(token, only_known=True) if token else None
        if principal is None:
            try:
                _throttle_check(host)
            except HTTPException:
                METRICS.count(rf_telemetry.AUTH_THROTTLED)
                raise
            principal = await TOKENS.run(rf_auth.authenticate, token) if token else None
        if principal is None:
            METRICS.count(rf_telemetry.AUTH_FAILED)
            _throttle_fail(host)
            raise HTTPException(status_code=401, detail='authentication required',
                                headers={'WWW-Authenticate': 'Bearer'})
        request.state.principal = principal['id']
        if scope not in principal['scopes']:
            raise HTTPException(status_code=403, detail=f'missing scope {scope}')
        return principal
    dependency.scope = scope  # type: ignore[attr-defined]  # for the API's description (tools/rf_openapi.py)
    return dependency


def _number(value: Any) -> Any:
    if isinstance(value, (bool, str)):
        raise ValueError('a number is wanted here')
    return value


def _true(value: Any) -> Any:
    if value is not True:
        raise ValueError('true is wanted here')
    return value


# As the contract says it. pydantic by itself also takes true for 1, 1 for true, and "5" for 5.
NUMBER, TRUE = BeforeValidator(_number), BeforeValidator(_true)
Days = Annotated[int, Field(ge=1, le=rf_auth.MAX_TOKEN_DAYS), NUMBER]


class PrivateBody(BaseModel):
    """What must be erasable. The ledger gets only the salted digest of `content`, as
    `private_sha256` in the payload."""
    model_config = ConfigDict(extra='forbid')
    content: dict[str, Any]
    subject: str | None = Field(default=None, min_length=1, max_length=rf_private.MAX_SUBJECT,
                                description='Whom it is about, in your own terms, to find or erase all of it. '
                                            'It is not in the ledger either.')
    erase_after_days: Annotated[int, Field(ge=1, le=rf_private.MAX_DAYS), NUMBER] | None = Field(
        default=None, description='When it is due to be erased.')


class EntryBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    entry_type: models.EntryType
    payload: dict[str, Any] = Field(default_factory=dict)
    private: PrivateBody | None = None


class BatchBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    entries: list[EntryBody] = Field(min_length=1, max_length=MAX_BATCH)


class SubjectBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    subject: str = Field(min_length=1, max_length=rf_private.MAX_SUBJECT)
    after_id: Annotated[int, Field(ge=0, le=MAX_ID), NUMBER] = 0
    limit: Annotated[int, Field(ge=1, le=1000), NUMBER] = 100


class _Erase(BaseModel):
    model_config = ConfigDict(extra='forbid')
    reference: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._-]{1,64}$',
                                  description='A case number, say. It goes into the ledger: nothing personal here.')


class EraseEntries(_Erase):
    """The private parts of these entries."""
    entry_ids: list[Annotated[int, Field(ge=1, le=MAX_ID), NUMBER]] = Field(
        min_length=1, max_length=rf_private.MAX_ERASED)


class EraseSubject(_Erase):
    """Everything about this subject."""
    subject: str = Field(min_length=1, max_length=rf_private.MAX_SUBJECT)


class EraseDue(_Erase):
    """Everything whose `erase_after_days` are over."""
    due: Annotated[Literal[True], TRUE]


def _way(body: Any) -> str | None:
    named = [way for way in ('entry_ids', 'subject', 'due') if isinstance(body, dict) and way in body]
    return named[0] if len(named) == 1 else None


EraseBody = Annotated[
    Annotated[EraseEntries, Tag('entry_ids')] | Annotated[EraseSubject, Tag('subject')] | Annotated[EraseDue, Tag('due')],
    Discriminator(_way, custom_error_type='one_way',
                  custom_error_message='say what to erase in one way: entry_ids, subject or due')]


class PrincipalBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(pattern=r'^[a-z0-9][a-z0-9-]{2,39}$')
    scopes: list[Annotated[str, Field(json_schema_extra={'enum': sorted(rf_auth.SCOPES)})]] = Field(
        min_length=1, max_length=16)
    label: str = Field(default='', max_length=128)
    expires_in_days: Days | None = None


class TokenBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    overlap_seconds: Annotated[int, Field(ge=0, le=rf_auth.MAX_OVERLAP_SECONDS), NUMBER] = 0
    expires_in_days: Days | None = None


def _digest(value: Any) -> str:
    return hashlib.sha256(rf_core._canonical_json(value).encode('utf-8')).hexdigest()


async def _write(work: rf_writer.Work) -> Any:
    return await asyncio.wrap_future(WRITER.submit(work))


async def _audit(principal: dict[str, Any], action: str, detail: dict[str, Any]) -> None:
    await _write(rf_core.checked_entry('audit.api', {'principal': principal['id'], 'action': action, **detail}))


_ENTRY = 'SELECT id, ts, entry_type, payload, prev_hash, entry_hash FROM ledger_entries '


def _stored(row: Any) -> dict[str, Any]:
    """An entry with its payload as the text that its hash was made from."""
    return {'id': row[0], 'ts': row[1], 'entry_type': row[2], 'payload': row[3],
            'prev_hash': row[4], 'entry_hash': row[5]}


def _head() -> tuple[int, str]:
    row = rf_core.reading_connection().execute(
        'SELECT id, entry_hash FROM ledger_entries ORDER BY id DESC LIMIT 1').fetchone()
    return (int(row[0]), str(row[1])) if row else (0, '0' * 64)


def _exporter() -> Any:
    global _exporter_module
    if _exporter_module is None:
        path = Path(__file__).resolve().parents[1] / 'tools' / 'rf_export_evidence.py'
        if not path.is_file():
            raise HTTPException(status_code=503, detail='exporter unavailable')
        spec = importlib.util.spec_from_file_location('rf_export_evidence_runtime', path)
        if spec is None or spec.loader is None:
            raise HTTPException(status_code=503, detail='exporter unavailable')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _exporter_module = module
    return _exporter_module


def _anchor_log() -> Any:
    try:
        return rf_core._anchorlog.shown(rf_core.ANCHOR_PATH)
    except (ValueError, OSError):
        raise HTTPException(status_code=500, detail='anchor log unreadable') from None


def _ledger_head() -> dict[str, Any]:
    count, head = _head()
    return {'ledger_count': count, 'ledger_head': head, 'anchor_count': len(_anchor_log())}


@router.get('/ledger/head', **answers(200, models.Head, 'Where the ledger ends now.'))
async def ledger_head(principal: dict = Depends(require('ledger:read'))):
    """How many entries there are, and the hash of the last one."""
    return JSONResponse(await READS.run(_ledger_head))


def _ledger_entries(after_id: int, limit: int) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    size, more = 0, False
    rows = rf_core.reading_connection().execute(_ENTRY + 'WHERE id > ? ORDER BY id ASC LIMIT ?',
                                                (min(after_id, MAX_ID), limit + 1))
    with contextlib.closing(rows):
        for row in rows:
            size += len(row[3])
            if entries and (len(entries) == limit or size > PAGE_BYTES):
                more = True
                break
            entries.append(_stored(row))
    return {'entries': entries, 'next_after_id': entries[-1]['id'] if more else None}


@router.get('/ledger/entries', **answers(200, models.EntryPage, 'A page, in the order of the ledger.'))
async def ledger_entries(after_id: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000),
                         principal: dict = Depends(require('ledger:read'))):
    """Entries after `after_id`. A page has fewer than `limit` when it would pass 4 MiB."""
    return JSONResponse(await PAGES.run(_ledger_entries, after_id, limit))


@router.get('/ledger/verify', **answers(200, models.Check, 'What the check found.'))
async def ledger_verify(max_age: int = Query(0, ge=0, le=86400),
                        principal: dict = Depends(require('ledger:read'))):
    """The full check of ledger and anchors: a new one, or one made in the last `max_age` seconds.
    503 if it takes longer than 50 seconds; it goes on, and a later call gets its result."""
    result = await CHECKS.run(CHECKER.since, time.monotonic() - max_age, VERIFY_SECONDS)
    if result is None:
        raise HTTPException(status_code=503, headers={'Retry-After': '30'},
                            detail='the check of this ledger is still running; ask again with max_age=600')
    chain, anchors = result.report['ledger'], result.report['anchors']
    return {
        'ok': chain['ok'] and anchors['ok'],
        'chain': {'ok': chain['ok'], 'detail': chain['reason'] if chain['ok'] else 'verification failed'},
        'anchors': {'ok': anchors['ok'], 'detail': anchors['reason'] if anchors['ok'] else 'verification failed'},
        'checked_at': result.at,
        'seconds': round(result.seconds, 3),
    }


def _anchors(after_seq: int, limit: int) -> dict[str, Any]:
    log = _anchor_log()
    end = log.fitting(after_seq, after_seq + limit, PAGE_BYTES)
    try:
        anchors = log[after_seq:end]
    except (ValueError, OSError):
        raise HTTPException(status_code=500, detail='anchor log unreadable') from None
    return {'anchors': anchors, 'total': len(log), 'next_after_seq': end if anchors and end < len(log) else None}


@router.get('/anchors', **answers(200, models.AnchorPage, 'A page, oldest first.'))
async def anchors_list(after_seq: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000),
                       principal: dict = Depends(require('ledger:read'))):
    """Anchors after `after_seq`. A page has fewer than `limit` when it would pass 4 MiB."""
    return JSONResponse(await PAGES.run(_anchors, after_seq, limit))


@router.post('/anchors', **answers(201, models.Anchor, 'The new anchor.',
                                   e409='The record is not sound, so that nothing is signed, or this '
                                        'server does not sign (RF_SIGNING=off).'))
async def anchors_create(principal: dict = Depends(require('anchor:create'))):
    """Check the whole record, then sign where it ends now."""
    try:
        rf_core.need_signing()
        await _audit(principal, 'anchor.create', {})
        return JSONResponse(await ANCHORS.run(rf_core.create_anchor), 201)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _as_sent(entry: EntryBody) -> dict[str, Any]:
    """What tells this entry from another one that is sent with the same Idempotency-Key."""
    sent = {'entry_type': entry.entry_type, 'payload': entry.payload}
    return sent if entry.private is None else {**sent, 'private': entry.private.model_dump()}


async def _append(principal: dict[str, Any], audit: Callable[[list[dict[str, Any]]], dict[str, Any]],
                  entries: list[EntryBody], request: Any,
                  answer: Callable[[sqlite3.Connection, dict[str, Any]], dict[str, Any]],
                  key: str | None) -> JSONResponse:
    """Append `entries`, and before them the entry audit(payloads), in one transaction. With an
    Idempotency-Key, this `request` is carried out once."""
    if key is not None and not _KEY.match(key):
        raise HTTPException(status_code=400, detail='invalid Idempotency-Key')
    try:
        # Checked before anybody waits for them, so a refused entry writes nothing at all.
        text = rf_core._canonical_json(request).encode('utf-8')
        sealed = [None if entry.private is None else rf_private.seal(entry.private.content) for entry in entries]
        payloads = [entry.payload if part is None else rf_private.payload_with(entry.payload, part)
                    for entry, part in zip(entries, sealed, strict=True)]
        record = rf_core.checked_entry('audit.api', {'principal': principal['id'], **audit(payloads)})
        appends = [rf_core.checked_entry(entry.entry_type, payload)
                   for entry, payload in zip(entries, payloads, strict=True)]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    private = sum(part is not None for part in sealed)

    def write(conn: sqlite3.Connection) -> dict[str, Any]:
        first = record(conn)['id'] + 1
        for entry_id, (entry, part, append) in enumerate(zip(entries, sealed, appends, strict=True), first):
            append(conn)
            if part is not None and entry.private is not None:
                rf_private.keep(conn, entry_id, part, entry.private.subject, entry.private.erase_after_days)
        return {'first': first, 'last': first + len(entries) - 1, **({'private': private} if private else {})}

    def request_hash(conn: sqlite3.Connection, which: dict[str, Any]) -> str | None:
        """Of a request with private parts, only a digest under their salts is remembered: when
        one of them is erased, it goes too, and nobody can test a guess against this either."""
        if not private:
            return hashlib.sha256(text).hexdigest()
        salts = rf_private.salts(conn, which.get('first', 1), which.get('last', 0))
        if len(salts) < which.get('private', 0) * rf_private.SALT_BYTES:
            return None
        return hmac.new(salts, text, 'sha256').hexdigest()

    if key is None:
        return JSONResponse(await _write(lambda conn: answer(conn, write(conn))), 201)
    try:
        result, replayed = await _write(lambda conn: rf_auth.idempotent(
            conn, principal['id'], key, request_hash, write, answer))
    except rf_auth.IdempotencyConflict:
        raise HTTPException(status_code=409,
                            detail='idempotency key reused with a different request') from None
    return JSONResponse(result, 200, {'Idempotent-Replay': 'true'}) if replayed else JSONResponse(result, 201)


def _one(conn: sqlite3.Connection, which: dict[str, Any]) -> dict[str, Any]:
    entry = _stored(conn.execute(_ENTRY + 'WHERE id = ?', (which['first'],)).fetchone())
    return {**entry, 'payload': json.loads(entry['payload'])}


def _several(conn: sqlite3.Connection, which: dict[str, Any]) -> dict[str, Any]:
    rows = conn.execute('SELECT id, ts, entry_hash FROM ledger_entries WHERE id BETWEEN ? AND ? ORDER BY id',
                        (which['first'], which['last'])).fetchall()
    return {'count': len(rows), 'first_id': rows[0][0], 'last_id': rows[-1][0],
            'entries': [{'id': row[0], 'ts': row[1], 'entry_hash': row[2]} for row in rows]}


def _writing(model: Any, description: str) -> dict[str, Any]:
    told = answers(201, model, description, e400='Not an entry that a ledger can hold. Nothing was written.',
                   e409='This Idempotency-Key came with a different request before.')
    told['responses'].update({**models.DISK_FULL, 200: {
        'model': model, 'description': 'The answer to the first request with this Idempotency-Key, again '
                                       '(header Idempotent-Replay: true). Nothing was written.'}})
    return told


@router.post('/entries', **_writing(models.NewEntry, 'The new entry. It is on the disk.'))
async def entries_create(body: EntryBody, principal: dict = Depends(require('entries:write')),
                         idempotency_key: str | None = Header(default=None, json_schema_extra=_KEY_TOLD)):
    """Append an entry, and before it an `audit.api` entry that says who did. With an
    `Idempotency-Key`, a request that is sent again writes nothing and gets the same answer."""
    def audit(payloads: list[dict[str, Any]]) -> dict[str, Any]:
        return {'action': 'entries.append', 'entry_type': body.entry_type, 'payload_sha256': _digest(payloads[0])}

    return await _append(principal, audit, [body], _as_sent(body), _one, idempotency_key)


@router.post('/entries/batch', **_writing(models.NewBatch, 'The new entries. They are on the disk.'))
async def entries_create_batch(body: BatchBody, principal: dict = Depends(require('entries:write')),
                               idempotency_key: str | None = Header(default=None, json_schema_extra=_KEY_TOLD)):
    """Append up to 1000 entries one after another in one transaction: all of them or none."""
    def audit(payloads: list[dict[str, Any]]) -> dict[str, Any]:
        entries = [{'entry_type': entry.entry_type, 'payload': payload}
                   for entry, payload in zip(body.entries, payloads, strict=True)]
        return {'action': 'entries.append_batch', 'entries': len(entries), 'request_sha256': _digest(entries)}

    return await _append(principal, audit, body.entries, [_as_sent(entry) for entry in body.entries], _several,
                         idempotency_key)


def _entry(entry_id: int) -> dict[str, Any]:
    row = rf_core.reading_connection().execute(_ENTRY + 'WHERE id = ?', (min(entry_id, MAX_ID),)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f'entry {entry_id} does not exist')
    return _stored(row)


@router.get('/entries/{entry_id}', **answers(200, models.StoredEntry, 'The entry.', e404='There is no such entry.'))
async def entry_get(entry_id: int = PathParam(ge=1), principal: dict = Depends(require('ledger:read'))):
    """One entry, as it is stored."""
    return JSONResponse(await READS.run(_entry, entry_id))


def _reading_private(find: Callable[..., Any], *args: Any) -> Any:
    try:
        return find(rf_core.reading_connection(), *args)
    except rf_private.NoPrivatePart as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except rf_private.DamagedPrivatePart as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.get('/entries/{entry_id}/private', **answers(
    200, models.Disclosure, 'The private part.',
    e404='There is no such entry, it has no private part, or that is erased. detail says which.'))
async def entry_private(entry_id: int = PathParam(ge=1), principal: dict = Depends(require('private:read'))):
    """The private part of an entry (rf.disclosure.v1). With a receipt it proves to anybody what
    the entry said. That you read it is an entry in the ledger before you get it."""
    found = await READS.run(_reading_private, rf_private.disclosure, min(entry_id, MAX_ID))
    await _audit(principal, 'private.read', {'entries': [entry_id]})
    return JSONResponse(found, headers=NOT_KEPT)


@router.post('/private/search', **answers(200, models.DisclosurePage, 'A page, in the order of the ledger.'))
async def private_search(body: SubjectBody, principal: dict = Depends(require('private:read'))):
    """The private parts about one subject. What you find is an entry in the ledger before you get
    it. A page has fewer than `limit` when it would pass 4 MiB."""
    found, after = await PAGES.run(_reading_private, rf_private.about, body.subject, body.after_id, body.limit,
                                   PAGE_BYTES)
    if found:
        await _audit(principal, 'private.search', {'entries': [item['entry_id'] for item in found]})
    return JSONResponse({'disclosures': found, 'next_after_id': after}, headers=NOT_KEPT)


@router.post('/private/erase', **answers(200, models.Erased, 'They are gone, if they were there.'))
async def private_erase(body: EraseBody, principal: dict = Depends(require('private:erase'))):
    """Erase private parts for good, with their salts: by entry, by subject, or all that are due.
    The entries stay, and verify as before. What was erased is an entry in the ledger. You can
    send this again without harm; at most 10,000 go at a time, and `more` says that others wait."""
    done = await _write(lambda conn: rf_private.erase(
        conn, principal['id'], entry_ids=getattr(body, 'entry_ids', None), subject=getattr(body, 'subject', None),
        due=isinstance(body, EraseDue), reference=body.reference))
    # Also if there was nothing to erase: perhaps an earlier call could not empty the log.
    return {**done, 'overwritten': await asyncio.wrap_future(WRITER.empty_log())}


@router.get('/entries/{entry_id}/receipt', **answers(
    200, models.Proof, 'The receipt.', e404='There is no such entry or anchor.',
    e409='No anchor covers the entry yet, or this one cannot prove it (before rf.anchor.v4).'))
async def entry_receipt(entry_id: int = PathParam(ge=1), anchor_seq: int | None = Query(None, ge=1),
                        principal: dict = Depends(require('ledger:read'))):
    """Single-entry inclusion receipt (rf.receipt.v1): proves one entry without the rest."""
    number = min(entry_id, MAX_ID)
    try:
        return JSONResponse(await PROOFS.run(rf_receipt.build_receipt, rf_core.DATA_DIR, number, anchor_seq))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except rf_receipt.ReceiptUnavailable as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, TypeError, OSError):
        LOG.exception('no receipt for entry %d', number)
        raise HTTPException(status_code=500,
                            detail='receipt self-check failed; verify ledger integrity') from None


@router.get('/anchors/{seq}/consistency', **answers(
    200, models.Proof, 'The proof.', e404='There is no such anchor.',
    e409='The second anchor is not later, or one of them cannot prove it (before rf.anchor.v4).'))
async def anchor_consistency(seq: int = PathParam(ge=1), to_seq: int | None = Query(None, ge=1),
                             principal: dict = Depends(require('ledger:read'))):
    """Append-only proof (rf.consistency.v1) from anchor `seq` to a later one; no entry disclosed."""
    first = min(seq, MAX_ID)
    try:
        return JSONResponse(await PROOFS.run(rf_consistency.build_consistency_proof, rf_core.DATA_DIR, first, to_seq))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except rf_consistency.ConsistencyUnavailable as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (ValueError, TypeError, OSError):
        LOG.exception('no consistency proof from anchor %d', first)
        raise HTTPException(status_code=500,
                            detail='consistency self-check failed; verify ledger integrity') from None


class _Bundle(FileResponse):
    """Sends a file from the disk, and removes its directory however the sending ends.

    Always the whole file: the next request makes another bundle, so that a part of this one
    would not fit a part of that.
    """

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        async def in_time(message: Any) -> None:
            async with asyncio.timeout(SEND_SECONDS):
                await send(message)

        try:
            self.headers['Accept-Ranges'] = 'none'
            whole = {**scope, 'headers': [header for header in scope['headers'] if header[0] != b'range']}
            await super().__call__(whole, receive, in_time)
        finally:
            shutil.rmtree(Path(self.path).parent, ignore_errors=True)
            EXPORTS.leave()


def _export_dir() -> Path:
    """Where bundles are written before they are sent: it needs room for them."""
    named = os.environ.get('RF_EXPORT_DIR', '').strip()
    if not named:
        return Path(tempfile.gettempdir())
    Path(named).mkdir(mode=0o700, parents=True, exist_ok=True)
    return Path(named)


def remove_old_exports() -> None:
    """Bundles of a server that ended in the middle of sending them, a day ago or more."""
    for left in _export_dir().glob('rf-export-*'):
        with contextlib.suppress(OSError):
            if time.time() - left.lstat().st_mtime > 86400:
                shutil.rmtree(left)


def _export(exporter: Any) -> tuple[Path, dict[str, Any]]:
    directory = Path(tempfile.mkdtemp(prefix='rf-export-', dir=_export_dir()))
    try:
        return directory / 'bundle.zip', exporter.export_bundle(rf_core.DATA_DIR, directory / 'bundle.zip')
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise


@router.get('/evidence/export', response_class=FileResponse, responses={
    200: {'content': {'application/zip': {'schema': {'type': 'string', 'format': 'binary'}}},
          'description': 'The bundle.'},
    409: {'model': models.Error, 'description': 'Nothing is signed yet.'},
    507: {'model': models.Error, 'description': 'The record is larger than a bundle can hold, or the disk is full.'}})
async def evidence_export(principal: dict = Depends(require('evidence:export'))):
    """The whole record as a bundle (rf.evidence.v1 to v4) that the independent verifier checks.
    The export is an entry in the ledger. The node writes the bundle to RF_EXPORT_DIR (the
    directory for temporary files) first."""
    exporter = _exporter()
    if not await READS.run(_anchor_log):
        raise HTTPException(status_code=409, detail='nothing is signed yet; create an anchor first')
    EXPORTS.enter()  # until the bundle is sent (_Bundle)
    try:
        count, head = await READS.run(_head)
        await _audit(principal, 'evidence.export', {'ledger_count': count, 'ledger_head': head})
        path, manifest = await EXPORTS.thread(_export, exporter)
    except exporter.BundleTooLarge as exc:
        EXPORTS.leave()
        raise HTTPException(status_code=507, detail=str(exc)) from exc
    except BaseException:
        EXPORTS.leave()
        raise
    name = f"rf-evidence-{manifest['ledger_count']}-{manifest['ledger_head'][:12]}.zip"
    return _Bundle(path, media_type='application/zip', filename=name, headers={
        'X-RF-Ledger-Head': manifest['ledger_head'],
        'X-RF-Anchor-Count': str(manifest['anchor_count']),
    })


def _state() -> list[tuple[str, str, str, float | int]]:
    """What /v1/metrics says of the record and of this process."""
    count, _ = _head()
    now: list[tuple[str, str, str, float | int]] = [
        (f'rightsframes_build_info{{version="{VERSION}"}}', 'gauge', 'The release that runs here.', 1),
        ('rightsframes_ledger_entries', 'gauge', 'Entries in the ledger.', count)]
    try:
        log = rf_core._anchorlog.shown(rf_core.ANCHOR_PATH)
        newest = log[-1] if log else {}
        now += [('rightsframes_anchors', 'gauge', 'Anchors in the anchor log.', len(log)),
                ('rightsframes_unanchored_entries', 'gauge', 'Entries after the newest anchor.',
                 max(0, count - int(newest.get('ledger_count', 0)))),
                ('rightsframes_newest_anchor_timestamp_seconds', 'gauge', 'When the newest anchor was signed.',
                 rf_telemetry.timestamp(newest.get('created_at')))]
    except (ValueError, OSError):
        LOG.warning('the anchor log cannot be read')
    kept, due = rf_private.count(rf_core.reading_connection())
    now += [('rightsframes_private_parts', 'gauge', 'Private parts of entries that are kept.', kept),
            ('rightsframes_private_parts_due', 'gauge', 'Those that should have been erased by now.', due)]
    result = CHECKER.current(60.0, 0.0)
    if result is not None:
        now += [('rightsframes_ledger_ok', 'gauge', '1 if the last full check found every entry intact.',
                 int(result.report['ledger']['ok'])),
                ('rightsframes_anchors_ok', 'gauge', '1 if the last full check found every anchor intact.',
                 int(result.report['anchors']['ok'])),
                ('rightsframes_check_timestamp_seconds', 'gauge', 'When the last full check began.',
                 rf_telemetry.timestamp(result.at)),
                ('rightsframes_check_duration_seconds', 'gauge', 'How long the last full check took.',
                 round(result.seconds, 3))]
    for name, text, path in (('rightsframes_database_bytes', 'Size of ledger.db.', rf_core.DB_PATH),
                             ('rightsframes_anchor_log_bytes', 'Size of anchors.jsonl.', rf_core.ANCHOR_PATH)):
        if path.exists():
            now.append((name, 'gauge', text, path.stat().st_size))
    now.append(('rightsframes_free_disk_bytes', 'gauge', 'Free space where the ledger is.',
                shutil.disk_usage(rf_core.DATA_DIR).free))
    now += rf_telemetry.operator_metrics(rf_core.DATA_DIR)
    if (memory := rf_telemetry.resident_bytes()) is not None:
        now.append(('process_resident_memory_bytes', 'gauge', 'Memory of this process.', memory))
    return now


@router.get('/metrics', response_class=PlainTextResponse, responses={200: {'description': 'The metrics.'}})
async def metrics(principal: dict = Depends(require('metrics:read'))):
    """What this process counted, and the state of the record, as text for Prometheus."""
    return PlainTextResponse(METRICS.text(await PAGES.run(_state)),
                             media_type='text/plain; version=0.0.4; charset=utf-8')


@router.get('/principals', **answers(200, models.PrincipalList, 'All of them, revoked ones too.'))
def principals_list(principal: dict = Depends(require('admin:principals'))):
    """Who may use this API. Nothing here is secret."""
    return {'principals': rf_auth.list_principals()}


@router.post('/principals', **answers(201, models.NewPrincipal, 'The new principal and its token.',
                                      e400='Unknown scopes.', e409='The name is taken, by a revoked one perhaps.'))
def principals_create(body: PrincipalBody, principal: dict = Depends(require('admin:principals'))):
    """Let somebody in. The node keeps only a salted hash of the token."""
    try:
        token = rf_auth.create_principal(body.id, body.scopes, body.label, actor=principal['id'],
                                         expires_in_days=body.expires_in_days)
    except rf_auth.Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {'principal': body.id, 'scopes': sorted(set(body.scopes)), 'token': token}


@router.post('/principals/{principal_id}/token', **answers(
    201, models.NewToken, 'The new token.', e404='There is no such principal.',
    e409='It is revoked, or its token has expired and the request does not say how long the new one lasts.'))
def principals_rotate(principal_id: str, body: TokenBody,
                      principal: dict = Depends(require('admin:principals'))):
    """A new token for a principal. The old one is valid for `overlap_seconds` more."""
    if not rf_auth.valid_principal_id(principal_id):
        raise HTTPException(status_code=404, detail='principal not found')
    try:
        token = rf_auth.rotate_token(principal_id, principal['id'], body.overlap_seconds, body.expires_in_days)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except rf_auth.Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {'principal': principal_id, 'token': token}


@router.delete('/principals/{principal_id}', **answers(
    200, models.Revoked, 'It is out, from its next request on.', e404='There is no such principal.',
    e409='It is revoked already, or it is the last one that can manage principals.'))
def principals_revoke(principal_id: str, principal: dict = Depends(require('admin:principals'))):
    """Shut somebody out for good. The name is never used again."""
    if not rf_auth.valid_principal_id(principal_id):
        raise HTTPException(status_code=404, detail='principal not found')
    try:
        rf_auth.revoke_principal(principal_id, actor=principal['id'])
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except rf_auth.Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {'revoked': principal_id}
