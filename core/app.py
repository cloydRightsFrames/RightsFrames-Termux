"""RightsFrames hardened API surface."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import os
import shutil
import sqlite3
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, ConfigDict, Field

if __package__:  # uvicorn core.app:app from the repository root
    from . import rf_api_models as _models
    from . import rf_api_v1 as _api_v1
    from . import rf_core as _rf_core
    from . import rf_telemetry as _telemetry
else:  # uvicorn app:app from core/
    import rf_api_models as _models
    import rf_api_v1 as _api_v1
    import rf_core as _rf_core
    import rf_telemetry as _telemetry

LOG = logging.getLogger('rightsframes.core')
MAX_ENTRY_TYPE = _rf_core.MAX_ENTRY_TYPE
create_anchor = _rf_core.create_anchor

MAX_REQUEST_BYTES = 393216
BODY_SECONDS = 60.0
API_KEY = os.environ.get('RF_API_KEY', '').strip()

# /health is unauthenticated and says what the last check of the whole ledger and every
# anchor signature found. All callers share a check for this many seconds, and longer when
# checks take long (core/rf_checker.py); 0 makes one for every call.
HEALTH_CACHE_MAX_SECONDS = 300.0
# How long a caller of /health waits for a new check before the last result has to do. The
# probes of containers and load balancers commonly give up after 3 to 5 seconds.
HEALTH_WAIT_SECONDS = 2.0
# With less free space than this the node says that it is not ready (/readyz).
MIN_FREE_BYTES = 64 * 1024 ** 2


def _health_cache_seconds() -> float:
    raw = os.environ.get('RF_HEALTH_CACHE_SECONDS', '5').strip() or '5'
    try:
        value = float(raw)
    except ValueError:
        raise ValueError('RF_HEALTH_CACHE_SECONDS must be a number of seconds') from None
    if not 0 <= value <= HEALTH_CACHE_MAX_SECONDS:
        raise ValueError(
            f'RF_HEALTH_CACHE_SECONDS must be between 0 and {HEALTH_CACHE_MAX_SECONDS:g}')
    return value


HEALTH_CACHE_SECONDS = _health_cache_seconds()


def _auto_repair_enabled() -> bool:
    value = os.environ.get('RF_ANCHOR_AUTO_REPAIR', 'on').strip().lower() or 'on'
    if value not in ('on', 'off'):
        raise ValueError('RF_ANCHOR_AUTO_REPAIR must be on or off')
    return value == 'on'


ANCHOR_AUTO_REPAIR = _auto_repair_enabled()


def _repair_torn_anchor_log() -> None:
    """Recover the anchor log if a crash or power loss cut an append short.

    Only a torn tail is ever touched (see rf_core.repair_anchor_log): the fragment is kept
    and the repair recorded in the ledger. The anchor lock is held, so an append in
    progress in another process is waited for, never mistaken for a torn one. A failure is
    logged and the service still starts: /health then reports it as degraded.
    """
    if not ANCHOR_AUTO_REPAIR or not _rf_core.signing():  # then the operator does it (core/operate.py)
        return
    try:
        # Look before taking the lock, so a clean start writes nothing at all.
        if not _rf_core.anchor_append_broke_off():
            return
        result = _rf_core.repair_anchor_log()
        if result['status'] == 'finished':
            LOG.warning('an anchor that a crash or a power loss interrupted is finished')
        if result['status'] == 'repaired':
            LOG.warning('anchor log was torn by an interrupted write: %s, %d byte fragment kept in %s, '
                        'recorded as ledger entry %s', result['action'], result['fragment_bytes'],
                        result['quarantine'], result['ledger_entry'])
    except Exception:
        LOG.exception('anchor log is torn and could not be repaired; run tools/rf_repair_anchor_log.py')


@contextlib.asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    _repair_torn_anchor_log()
    try:
        _api_v1.remove_old_exports()
    except OSError as exc:
        LOG.error('no directory for exports (RF_EXPORT_DIR): %s', exc)
    if _rf_core.DB_PATH.exists():
        _api_v1.WRITER.empty_log()  # in case the last server ended between erasing and this
    yield
    _api_v1.WRITER.close()


app = FastAPI(
    title='RightsFrames Core',
    lifespan=_lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# Production perimeter restrictions. Deployment may override the host list
# through RF_ALLOWED_HOSTS without changing application source.
ALLOWED_HOSTS = [
    host.strip()
    for host in os.environ.get(
        'RF_ALLOWED_HOSTS',
        '127.0.0.1,localhost',
    ).split(',')
    if host.strip()
]

app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=ALLOWED_HOSTS,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.environ.get('RF_ALLOWED_ORIGINS', '').split(',')
        if origin.strip()
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=['Authorization', 'Content-Type', 'X-API-Key', 'Idempotency-Key', 'X-Request-ID'],
    expose_headers=['X-Request-ID', 'Idempotent-Replay', 'Retry-After'],
)


class BodyLimitMiddleware:
    """Enforce MAX_REQUEST_BYTES on the bytes actually received.

    The Content-Length check of the perimeter (core/rf_telemetry.py) only covers requests that
    declare a length. A chunked request declares none, so without this its
    whole body would be buffered and parsed before any size or authentication
    check ran. The body is counted as it arrives and the request is refused
    with 413 as soon as it passes the limit, or with 408 if it is not complete
    in BODY_SECONDS: a client that sends a byte at a time cannot hold on for long.
    """

    def __init__(self, app: Any, max_bytes: int | None = None) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return

        limit = MAX_REQUEST_BYTES if self.max_bytes is None else self.max_bytes
        received = 0
        end: float | None = asyncio.get_running_loop().time() + BODY_SECONDS

        async def limited_receive() -> Any:
            nonlocal received, end
            try:
                async with asyncio.timeout_at(end):
                    message = await receive()
            except TimeoutError:
                raise HTTPException(status_code=408, detail='the request body did not arrive in time',
                                    headers={'Connection': 'close'}) from None
            if message['type'] == 'http.request':
                if not message.get('more_body', False):
                    end = None  # what is received from here on is only that the client has gone
                received += len(message.get('body', b''))
                if received > limit:
                    raise HTTPException(
                        status_code=413,
                        detail='request body exceeds maximum size',
                        headers={'Connection': 'close'},
                    )
            return message

        await self.app(scope, limited_receive, send)


app.add_middleware(BodyLimitMiddleware)
app.add_middleware(_telemetry.Perimeter, max_request_bytes=MAX_REQUEST_BYTES)  # added last: the outermost


@app.exception_handler(sqlite3.Error)
async def _storage_error(request: Request, exc: sqlite3.Error) -> JSONResponse:
    """The ledger could not be read or written; nothing of the request is in it."""
    name = getattr(exc, 'sqlite_errorname', '') or type(exc).__name__
    LOG.error('request %s: the ledger failed: %s: %s', request.state.request_id, name, exc)
    if name.startswith(('SQLITE_BUSY', 'SQLITE_LOCKED')):
        return JSONResponse({'detail': 'the ledger is busy; try again'}, 503, headers={'Retry-After': '1'})
    if name == 'SQLITE_FULL':
        return JSONResponse({'detail': 'the disk of the node is full'}, 507)
    return JSONResponse({'detail': 'the ledger cannot be used', 'request_id': request.state.request_id}, 500)


@app.exception_handler(RequestValidationError)
async def _not_understood(_request: Request, exc: RequestValidationError) -> Response:
    """422 with where and what is wrong, but without the input: that would repeat a secret which
    was sent in the wrong place, and can hold what no JSON text in UTF-8 can (half a surrogate pair)."""
    detail = [{key: error[key] for key in ('type', 'loc', 'msg')} for error in exc.errors()]
    return Response(json.dumps({'detail': detail}), 422, media_type='application/json')


class EntryRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    entry_type: _models.EntryType
    payload: dict[str, Any] = Field(default_factory=dict)


def _require_api_key(
    authorization: str | None,
    x_api_key: str | None,
) -> None:
    if not API_KEY:
        raise HTTPException(
            status_code=503,
            detail='write authentication is not configured',
        )

    supplied = _api_v1.credential(authorization, x_api_key)

    # Compared as bytes: hmac.compare_digest refuses str with non-ASCII characters
    # (TypeError), and a header value can hold any Latin-1 character, so comparing
    # str would turn a stray byte in a client's header into a 500 instead of a 401.
    if not supplied or not hmac.compare_digest(supplied.encode('utf-8'), API_KEY.encode('utf-8')):
        raise HTTPException(
            status_code=401,
            detail='authentication required',
            headers={'WWW-Authenticate': 'Bearer'},
        )


@app.get('/livez', **_models.answers(200, _models.Alive, 'It does.'))
async def live():
    """The process answers. Says nothing about the ledger."""
    return {'status': 'alive'}


@app.get('/readyz', status_code=200, responses={
    200: {'model': _models.Ready, 'description': 'It can.'},
    503: {'model': _models.NotReady, 'description': 'It cannot, and why.'}})
async def ready():
    """The node can take entries: its ledger opens, and its disk has room."""
    return await _api_v1.READS.run(_ready)


def _ready() -> dict[str, Any] | JSONResponse:
    try:
        _rf_core.reading_connection().execute('SELECT id FROM ledger_entries ORDER BY id DESC LIMIT 1').fetchone()
        free = shutil.disk_usage(_rf_core.DATA_DIR).free
    except (OSError, sqlite3.Error) as exc:
        LOG.error('not ready: the ledger cannot be opened: %s', exc)
        return JSONResponse({'status': 'not ready', 'reason': 'ledger'}, 503)
    if free < MIN_FREE_BYTES:
        LOG.error('not ready: %d bytes free where the ledger is', free)
        return JSONResponse({'status': 'not ready', 'reason': 'disk'}, 503)
    return {'status': 'ready'}


@app.get('/health', **_models.answers(200, _models.Health, 'The result, good or bad.'))
async def health_endpoint():
    """What the last full check found, and when. Always 200: the status is in the answer."""
    result = await _api_v1.HEALTH.run(_api_v1.CHECKER.current, HEALTH_CACHE_SECONDS, HEALTH_WAIT_SECONDS)
    if result is None:
        return {'service': 'rightsframes-core', 'status': 'checking', 'ledger_ok': None, 'anchors_ok': None,
                'checked_at': None}
    return {
        'service': 'rightsframes-core',
        'status': result.report['status'],
        'ledger_ok': result.report['ledger']['ok'],
        'anchors_ok': result.report['anchors']['ok'],
        'checked_at': result.at,
    }


_ONE_KEY = {'e401': 'Not the key in RF_API_KEY.', 'e503': 'RF_API_KEY is not set, or the ledger is busy.'}


@app.post('/entries', deprecated=True, **_models.answers(
    201, _models.NewEntry, 'The new entry.', e400='Not an entry that a ledger can hold.', **_ONE_KEY))
async def create_entry(
    body: EntryRequest,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
):
    """Append an entry with the one key of the node. POST /v1/entries also says who did."""
    _require_api_key(authorization, x_api_key)

    try:
        append = _rf_core.checked_entry(body.entry_type, body.payload)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail='bad entry',
        ) from exc
    return JSONResponse(await asyncio.wrap_future(_api_v1.WRITER.submit(append)), 201)


@app.post('/anchor', deprecated=True, **_models.answers(
    201, _models.Anchor, 'The new anchor.', e409='The record is not sound, so that nothing is signed, or this '
                                                 'server does not sign (RF_SIGNING=off).', **_ONE_KEY))
async def anchor(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
):
    """Sign where the record ends now, with the one key of the node. See POST /v1/anchors."""
    _require_api_key(authorization, x_api_key)

    try:
        return JSONResponse(await _api_v1.ANCHORS.run(create_anchor), 201)
    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail='anchor not created',
        ) from exc

# --- API v1: per-principal credentials, scopes, audited operations ---
app.include_router(_api_v1.router)
