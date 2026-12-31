"""What an operator sees of the API: a number for every request, a log line, and metrics.

Nothing here holds a token, a payload or a query: a log line names the route, the principal, the
client's address and the outcome. The metrics are text in the format that Prometheus reads.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
from bisect import bisect_left
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

LOG = logging.getLogger('rightsframes.core')
ACCESS = logging.getLogger('rightsframes.access')
_REQUEST_ID = re.compile(r'[A-Za-z0-9._-]{1,64}\Z')
SECONDS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

SECURITY_HEADERS = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
}


class Metrics:
    """Counts since this process started."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: dict[tuple[str, str, int], int] = {}
        self._seconds: dict[str, list[float]] = {}  # route -> a count per bucket, then the sum
        # Said from the start: Prometheus sees no increase in a counter that begins with its first event.
        self._counts = dict.fromkeys(COUNTED, 0)

    def request(self, method: str, route: str, status: int, seconds: float) -> None:
        with self._lock:
            key = (method, route, status)
            self._requests[key] = self._requests.get(key, 0) + 1
            buckets = self._seconds.setdefault(route, [0.0] * (len(SECONDS) + 2))
            buckets[bisect_left(SECONDS, seconds)] += 1
            buckets[-1] += seconds

    def count(self, name: str) -> None:
        with self._lock:
            self._counts[name] += 1

    def text(self, now: Iterable[tuple[str, str, str, float | int]] = ()) -> str:
        """Everything counted, and `now`: (name, type, help, value) of what is so at the moment. A name may
        have labels; those that differ only in them follow each other."""
        with self._lock:
            requests = sorted(self._requests.items())
            seconds = [(route, list(buckets)) for route, buckets in sorted(self._seconds.items())]
            counts = list(self._counts.items())
        lines = ['# HELP rightsframes_http_requests_total Requests answered.',
                 '# TYPE rightsframes_http_requests_total counter']
        lines += [f'rightsframes_http_requests_total{{method="{method}",route="{route}",status="{status}"}} {number}'
                  for (method, route, status), number in requests]
        lines += ['# HELP rightsframes_http_request_seconds How long requests took.',
                  '# TYPE rightsframes_http_request_seconds histogram']
        for route, buckets in seconds:
            total = 0
            for limit, number in zip((*(f'{edge:g}' for edge in SECONDS), '+Inf'), buckets):
                total += int(number)
                lines.append(f'rightsframes_http_request_seconds_bucket{{route="{route}",le="{limit}"}} {total}')
            lines += [f'rightsframes_http_request_seconds_sum{{route="{route}"}} {buckets[-1]:.6f}',
                      f'rightsframes_http_request_seconds_count{{route="{route}"}} {total}']
        for name, number in counts:
            lines += [f'# HELP {name} {COUNTED[name]}', f'# TYPE {name} counter', f'{name} {number}']
        last = ''
        for name, kind, text, value in now:
            family = name.partition('{')[0]
            if family != last:
                lines += [f'# HELP {family} {text}', f'# TYPE {family} {kind}']
            lines.append(f'{name} {value}')
            last = family
        return '\n'.join(lines) + '\n'


FAILED = 'rightsframes_errors_total'
AUTH_FAILED = 'rightsframes_authentication_failures_total'
AUTH_THROTTLED = 'rightsframes_authentication_throttled_total'
TURNED_AWAY = 'rightsframes_busy_total'
COUNTED = {
    FAILED: 'Requests that ended with an error of the server itself. The log has the reason of each.',
    AUTH_FAILED: 'Requests with a missing or wrong token.',
    AUTH_THROTTLED: 'Requests refused because their client had failed too often.',
    TURNED_AWAY: 'Requests answered 503 because too much of the same work was under way.',
}
METRICS = Metrics()


# --- the operator beside the API (core/operate.py) ---

def operator_state(data: Path) -> dict[str, Any]:
    """What it wrote down of its last round: {} if there was none."""
    try:
        state = json.loads((data / 'operator' / 'state.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) and state.get('schema') == 'rf.operator.v1' else {}


def timestamp(text: Any) -> float:
    try:
        return dt.datetime.fromisoformat(str(text).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return 0.0


def _labelled(name: str, label: str, value: str) -> str:
    value = value.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')
    return f'{name}{{{label}="{value}"}}'


def operator_metrics(data: Path) -> list[tuple[str, str, str, float | int]]:
    """What /v1/metrics says of the operator: nothing where none runs."""
    state = operator_state(data)
    if not state:
        return []
    problems = state.get('problems') or {}
    now: list[tuple[str, str, str, float | int]] = [
        ('rightsframes_operator_looked_timestamp_seconds', 'gauge', 'When the operator last looked after the node.',
         max(timestamp(state.get('looked_at')), timestamp(state.get('working_since')))),
        ('rightsframes_operator_problems', 'gauge', 'What is wrong at the moment: how many things.', len(problems))]
    now += [(_labelled('rightsframes_operator_problem_since_timestamp_seconds', 'problem', what), 'gauge',
             'Since when this is wrong. python -m core.operate status says more.', timestamp(item.get('since')))
            for what, item in sorted(problems.items())]
    if published := state.get('published'):
        now += [('rightsframes_published_anchor', 'gauge', 'The newest anchor that is published.', published['anchor']),
                ('rightsframes_published_timestamp_seconds', 'gauge', 'When it was published.', timestamp(published['at']))]
    held = sorted((state.get('backed_up') or {}).items())
    now += [(_labelled('rightsframes_backup_anchor', 'target', target), 'gauge',
             'The newest anchor that a proven backup there holds.', item['anchor']) for target, item in held]
    now += [(_labelled('rightsframes_backup_timestamp_seconds', 'target', target), 'gauge',
             'When that backup was proven.', timestamp(item['at'])) for target, item in held]
    if (drilled := state.get('drilled') or {}).get('at'):
        now += [('rightsframes_drill_timestamp_seconds', 'gauge', 'When the backups were last restored for practice.',
                 timestamp(drilled['at'])),
                ('rightsframes_drill_ok', 'gauge', '1 if that worked.', int(bool(drilled.get('ok'))))]
    return now


def request_id(headers: Headers) -> str:
    """The caller's X-Request-ID if it is a plain one, so that a trace can go on; else a new one."""
    given = headers.get('x-request-id', '')
    return given if _REQUEST_ID.match(given) else secrets.token_hex(8)


class Perimeter:
    """The outermost layer of the application: numbers, measures and logs every request, refuses
    one that declares too long a body, sets the security headers, and answers an unforeseen error
    without a word about its cause (the log has it, under the request's number)."""

    def __init__(self, app: Any, max_request_bytes: int) -> None:
        self.app = app
        self.max_request_bytes = max_request_bytes

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return
        began, headers = time.perf_counter(), Headers(scope=scope)
        number = request_id(headers)
        state = scope.setdefault('state', {})
        state['request_id'] = number
        status, failed = 0, False

        async def answer(message: Any) -> None:
            nonlocal status
            if message['type'] == 'http.response.start':
                status = message['status']
                outgoing = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    outgoing[name] = value
                outgoing['X-Request-ID'] = number
            await send(message)

        try:
            refusal = self._refusal(headers.get('content-length'))
            if refusal is not None:
                await refusal(scope, receive, answer)
            else:
                await self.app(scope, receive, answer)
        except Exception:
            failed = True
            LOG.exception('request %s failed', number)
            if status:  # part of an answer is out: the server cuts the connection
                raise
            await JSONResponse({'detail': 'internal error', 'request_id': number}, 500)(scope, receive, answer)
        finally:
            if failed or status == 500:
                METRICS.count(FAILED)
            self._done(scope, state, number, status, time.perf_counter() - began)

    def _refusal(self, declared: str | None) -> JSONResponse | None:
        if declared is None:
            return None
        if not declared.isascii() or not declared.isdigit():
            return JSONResponse({'detail': 'invalid content-length'}, 400)
        if int(declared[:20]) > self.max_request_bytes:
            return JSONResponse({'detail': 'request body exceeds maximum size'}, 413)
        return None

    @staticmethod
    def _done(scope: Any, state: dict[str, Any], number: str, status: int, seconds: float) -> None:
        # The route as it is declared, never the path as it was asked for: that could be anything.
        route = getattr(scope.get('route'), 'path', None) or 'none'
        METRICS.request(scope['method'] if route != 'none' else 'any', route, status, seconds)
        if ACCESS.isEnabledFor(logging.INFO):
            client = scope.get('client')
            ACCESS.info('request', extra={'fields': {
                'request_id': number, 'client': client[0] if client else None, 'method': scope['method'][:16],
                'route': route, 'status': status, 'ms': round(seconds * 1000, 1),
                'principal': state.get('principal')}})


class JsonLines(logging.Formatter):
    """One JSON object a line, with the time in UTC."""

    def format(self, record: logging.LogRecord) -> str:
        at = dt.datetime.fromtimestamp(record.created, dt.timezone.utc)
        line = {'time': at.isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
                'level': record.levelname.lower(), 'logger': record.name, 'message': record.getMessage(),
                **getattr(record, 'fields', {})}
        if record.exc_info:
            line['exception'] = self.formatException(record.exc_info)
        return json.dumps(line, ensure_ascii=False, default=str)


LOG_FORMS = ('text', 'json')


def set_up_logs(form: str) -> None:
    """`json`: every record of this process as a JSON line on standard output, one for each
    request among them. `text`: warnings and errors in words on standard error."""
    handler = logging.StreamHandler(sys.stdout if form == 'json' else sys.stderr)
    handler.setFormatter(JsonLines() if form == 'json' else logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO if form == 'json' else logging.WARNING)


def resident_bytes() -> int | None:
    """The memory this process has now, on systems that say so in /proc."""
    try:
        with open('/proc/self/statm', encoding='ascii') as handle:
            return int(handle.read().split()[1]) * os.sysconf('SC_PAGE_SIZE')
    except (OSError, ValueError, IndexError, AttributeError):
        return None
