"""The API as a server: batches, pages, renewed tokens, limits, metrics, and what it says when
something is wrong. Every answer is held against the contract in docs/openapi.json."""
import ast
import contextlib
import datetime as dt
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

import pytest

pytest.importorskip('httpx2')
from fastapi.testclient import TestClient  # noqa: E402

import core.app as appmod  # noqa: E402
from core import rf_api_models as models  # noqa: E402
from core import rf_api_v1, rf_auth, rf_core, rf_telemetry  # noqa: E402
from core.rf_version import VERSION  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCOPES = sorted(rf_auth.SCOPES)
CONTRACT = json.loads((ROOT / 'docs' / 'openapi.json').read_text(encoding='utf-8'))


def _operation(method, path):
    """The entry in the contract for a request, by its path with or without parameters."""
    for template, methods in CONTRACT['paths'].items():
        if re.fullmatch(re.sub(r'\{[^}]+\}', '[^/]+', template), path) and method in methods:
            if '{' not in template or path not in CONTRACT['paths']:
                return methods[method]
    raise AssertionError(f'{method} {path} is not in docs/openapi.json')


def _fits(response, method, path):
    told = _operation(method, path)['responses']
    assert str(response.status_code) in told, (method, path, response.status_code, response.text[:300])
    content = told[str(response.status_code)].get('content', {})
    assert re.fullmatch(r'[0-9a-f]{16}', response.headers['X-Request-ID'])
    if 'application/json' not in content or response.status_code == 422:
        return
    name = content['application/json']['schema']['$ref'].rpartition('/')[2]
    getattr(models, name).model_validate_json(response.content, strict=True)


class Client:
    """Sends requests with a token, and checks each answer against the contract."""

    def __init__(self, http, token):
        self.http, self.token = http, token

    def __call__(self, method, path, body=None, headers=None, **query):
        response = self.http.request(method, path, params=query, json=body,
                                     headers={'Authorization': f'Bearer {self.token}', **(headers or {})})
        _fits(response, method.lower(), path)
        return response


def _point(monkeypatch, base):
    base.mkdir(parents=True, exist_ok=True)
    for name, leaf in (('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'),
                       ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'), ('KEY_ID_PATH', 'signing_key.id'),
                       ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, base / leaf)
    monkeypatch.setattr(rf_core, 'DATA_DIR', base)


@pytest.fixture()
def api(tmp_path, monkeypatch):
    _point(monkeypatch, tmp_path / 'data')
    monkeypatch.setattr(rf_telemetry, 'METRICS', rf_telemetry.Metrics())
    monkeypatch.setattr(rf_api_v1, 'METRICS', rf_telemetry.METRICS)
    rf_api_v1._FAILURES.clear()
    token = rf_auth.create_principal('tester', SCOPES, 'test', 'test')
    with TestClient(appmod.app, base_url='http://localhost') as http:
        yield Client(http, token)


def _rows(query, *args):
    with contextlib.closing(rf_core._connect()) as conn:
        return conn.execute(query, args).fetchall()


def _entry(n, **more):
    return {'entry_type': 'evt', 'payload': {'n': n, **more}}


# --- entries ---

def test_an_entry_and_who_appended_it_are_one_commit(api):
    created = api('POST', '/v1/entries', _entry(1)).json()
    assert _rows('SELECT id, entry_type FROM ledger_entries ORDER BY id DESC LIMIT 2') == [
        (created['id'], 'evt'), (created['id'] - 1, 'audit.api')]
    stored = api('GET', f"/v1/entries/{created['id']}").json()
    assert stored == {**created, 'payload': '{"n":1}'}


@pytest.mark.parametrize('entry_type', [*sorted(rf_core.OWN_TYPES), 'audit.api ', ' audit.api', 'audit.\u200bapi', 'audit.api\n',
                                        '\u202eipa.tidua', 'a\x00b', 'a\x1b[2J', 'a\u00a0b', '\u3000', ''])
def test_nobody_can_write_what_looks_like_an_entry_of_the_node(api, monkeypatch, entry_type):
    """Such as an audit.api entry that says that somebody else did something."""
    monkeypatch.setattr(appmod, 'API_KEY', 'the-one-key-of-the-node')
    before = api('GET', '/v1/ledger/head').json()
    forged = {'entry_type': entry_type, 'payload': {'principal': 'somebody-else', 'action': 'entries.append'}}
    for path, body, key in (('/v1/entries', forged, {}), ('/v1/entries/batch', {'entries': [_entry(1), forged]}, {}),
                            ('/entries', forged, {'X-API-Key': 'the-one-key-of-the-node'})):
        answer = api('POST', path, body, key)
        assert answer.status_code == 422, (path, answer.text)
        assert answer.json()['detail'][0]['loc'][-1] == 'entry_type'
    assert api('GET', '/v1/ledger/head').json() == before


def test_every_entry_that_our_programs_write_is_among_them():
    """Each name that is given to a function which appends an entry, wherever the code does that."""
    found = set()
    for path in sorted([*(ROOT / 'core').rglob('*.py'), *(ROOT / 'tools').rglob('*.py')]):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        named = {target.id: node.value.value for node in ast.walk(tree)
                 if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                 for target in node.targets if isinstance(target, ast.Name)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Tuple) and isinstance(node.targets[0], ast.Tuple):
                named.update({name.id: value.value for name, value in zip(node.targets[0].elts, node.value.elts, strict=True)
                              if isinstance(name, ast.Name) and isinstance(value, ast.Constant)})
        for call in ast.walk(tree):
            name = getattr(getattr(call, 'func', None), 'attr', getattr(getattr(call, 'func', None), 'id', ''))
            if not isinstance(call, ast.Call) or name not in ('append_entry', 'append_entry_in', 'checked_entry', '_append', 'append'):
                continue
            for value in call.args[:2]:
                value = named.get(value.id) if isinstance(value, ast.Name) else getattr(value, 'value', None)
                if isinstance(value, str) and re.fullmatch(r'[a-z_]+(\.[a-z_]+)+', value):
                    found.add(value)
    assert found - {'demo.event'} == rf_core.OWN_TYPES  # tools/rf_demo.py plays a client
    page = (ROOT / 'docs' / 'API-V1.md').read_text(encoding='utf-8')
    assert all(f'`{entry_type}`' in page for entry_type in rf_core.OWN_TYPES)


def test_an_entry_that_is_not_there(api):
    for number in (999, 2 ** 63, 10 ** 40):
        assert api('GET', f'/v1/entries/{number}').status_code == 404
        assert api('GET', f'/v1/entries/{number}/receipt').status_code == 409  # no anchor covers it
    assert api('GET', '/v1/entries/0').status_code == 422


def test_a_batch_is_appended_in_order_with_one_audit_entry(api):
    before = api('GET', '/v1/ledger/head').json()['ledger_count']
    answer = api('POST', '/v1/entries/batch', {'entries': [_entry(n) for n in range(1000)]})
    batch = answer.json()
    assert answer.status_code == 201
    assert (batch['count'], batch['first_id'], batch['last_id']) == (1000, before + 2, before + 1001)
    assert [entry['id'] for entry in batch['entries']] == list(range(before + 2, before + 1002))
    rows = _rows('SELECT entry_type, payload, entry_hash FROM ledger_entries WHERE id > ? ORDER BY id', before)
    assert json.loads(rows[0][1])['entries'] == 1000 and rows[0][0] == 'audit.api'
    assert [json.loads(row[1])['n'] for row in rows[1:]] == list(range(1000))
    assert [row[2] for row in rows[1:]] == [entry['entry_hash'] for entry in batch['entries']]
    assert rf_core.verify_chain()[0]


def test_a_batch_with_one_bad_entry_writes_nothing(api):
    before = api('GET', '/v1/ledger/head').json()
    bad = {'entry_type': 'evt', 'payload': {'pad': 'x' * (rf_core.MAX_PAYLOAD_BYTES + 1)}}
    assert api('POST', '/v1/entries/batch', {'entries': [_entry(1), bad, _entry(2)]}).status_code == 400
    assert api('POST', '/v1/entries/batch', {'entries': []}).status_code == 422
    assert api('POST', '/v1/entries/batch', {'entries': [_entry(1)] * 1001}).status_code == 422
    assert api('GET', '/v1/ledger/head').json() == before


@pytest.mark.parametrize('path, body, other', [
    ('/v1/entries', _entry(1), _entry(2)),
    ('/v1/entries/batch', {'entries': [_entry(1), _entry(2)]}, {'entries': [_entry(2), _entry(1)]}),
])
def test_a_repeated_request_is_answered_again_and_writes_nothing(api, path, body, other):
    key = {'Idempotency-Key': 'order-4711-a'}
    first = api('POST', path, body, key)
    head = api('GET', '/v1/ledger/head').json()
    again = api('POST', path, body, key)
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json() == first.json() and again.headers['Idempotent-Replay'] == 'true'
    assert api('POST', path, other, key).status_code == 409
    assert api('POST', path, body, {'Idempotency-Key': 'short'}).status_code == 400
    assert api('GET', '/v1/ledger/head').json() == head


def test_the_same_request_at_the_same_time_is_written_once(api):
    answers, start = [], threading.Barrier(8)

    def send():
        start.wait(30)
        answers.append(api('POST', '/v1/entries', _entry('once'), {'Idempotency-Key': 'at-the-same-time'}))

    threads = [threading.Thread(target=send) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert sorted(answer.status_code for answer in answers) == [200] * 7 + [201]
    assert len({answer.content for answer in answers}) == 1
    assert _rows("SELECT count(*) FROM ledger_entries WHERE entry_type = 'evt'") == [(1,)]


@pytest.mark.parametrize('body', [
    b'{"entry_type":"evt","payload":{"n":NaN}}', b'{"entry_type":"evt","payload":{"n":"\\ud800"}}',
    b'{"entry_type":"evt","payload":' + b'{"a":' * 50_000 + b'1' + b'}' * 50_000 + b'}',
    b'{"entry_type":"evt","payload":{"n":' + b'9' * 10_000 + b'}}', b'\xff\xfe', b'', b'[]', b'null',
])
def test_a_body_that_is_no_entry_is_refused_and_not_a_failure_of_the_node(api, body):
    before = api('GET', '/v1/ledger/head').json()
    for path in ('/v1/entries', '/v1/entries/batch'):
        answer = api.http.post(path, content=body, headers={'Authorization': f'Bearer {api.token}',
                                                             'Content-Type': 'application/json'})
        assert answer.status_code in (400, 422), (path, answer.status_code, answer.text[:200])
    assert api('GET', '/v1/ledger/head').json() == before


def test_an_answer_never_repeats_what_was_sent(api):
    """A token in the wrong place of a request must not come back, or go into somebody's log."""
    body = {'entry_type': ['my-secret'], 'payload': {}, 'extra': 'my-secret'}
    answer = api.http.post('/v1/entries', content=json.dumps(body).encode(), headers={
        'Authorization': f'Bearer {api.token}', 'Content-Type': 'application/json'})
    assert answer.status_code == 422 and 'my-secret' not in answer.text
    assert [error['loc'][:2] for error in answer.json()['detail']] == [['body', 'entry_type'], ['body', 'extra']]


# --- pages ---

def test_a_page_of_entries_ends_at_its_size_and_nothing_is_lost_between_pages(api, monkeypatch):
    monkeypatch.setattr(rf_api_v1, 'PAGE_BYTES', 10_000)
    api('POST', '/v1/entries/batch', {'entries': [_entry(n, pad='x' * (n * 97 % 6000)) for n in range(60)]})
    api('POST', '/v1/entries', _entry('huge', pad='y' * 50_000))
    seen, after, pages = [], 0, 0
    while after is not None:
        page = api('GET', '/v1/ledger/entries', after_id=after, limit=1000).json()
        assert len(page['entries']) == 1 or sum(len(entry['payload']) for entry in page['entries']) <= 10_000
        seen += page['entries']
        after, pages = page['next_after_id'], pages + 1
    assert [entry['id'] for entry in seen] == list(range(1, len(seen) + 1))
    assert len(seen) == api('GET', '/v1/ledger/head').json()['ledger_count'] and pages > 10
    assert api('GET', '/v1/ledger/entries', after_id=2 ** 70).json() == {'entries': [], 'next_after_id': None}


def test_a_page_of_anchors_ends_at_its_size_and_nothing_is_lost_between_pages(api, monkeypatch):
    for _ in range(5):
        assert api('POST', '/v1/anchors').status_code == 201
    size = len(rf_core.ANCHOR_PATH.read_bytes())
    monkeypatch.setattr(rf_api_v1, 'PAGE_BYTES', size // 2)
    seen, after, pages = [], 0, 0
    while after is not None:
        page = api('GET', '/v1/anchors', after_seq=after, limit=1000).json()
        assert page['total'] == 5
        seen += page['anchors']
        after, pages = page['next_after_seq'], pages + 1
    assert [anchor['seq'] for anchor in seen] == [1, 2, 3, 4, 5] and pages == 3
    monkeypatch.setattr(rf_api_v1, 'PAGE_BYTES', 1)  # one always fits
    assert len(api('GET', '/v1/anchors').json()['anchors']) == 1
    assert api('GET', '/v1/anchors', after_seq=5).json()['next_after_seq'] is None


# --- tokens ---

def _as(api, token):
    return Client(api.http, token)


def test_a_token_is_renewed_while_the_old_one_still_works(api):
    old = _as(api, api('POST', '/v1/principals', {'id': 'agent-1', 'scopes': ['ledger:read']}).json()['token'])
    assert old('GET', '/v1/ledger/head').status_code == 200
    renewed = api('POST', '/v1/principals/agent-1/token', {'overlap_seconds': 3600, 'expires_in_days': 90})
    new = _as(api, renewed.json()['token'])
    assert renewed.status_code == 201
    assert old('GET', '/v1/ledger/head').status_code == new('GET', '/v1/ledger/head').status_code == 200
    listed = {item['id']: item for item in api('GET', '/v1/principals').json()['principals']}
    assert listed['agent-1']['previous_token_until'] and listed['agent-1']['expires_at']
    # Without an overlap, the one before is out at once; so is the one before that.
    newest = _as(api, api('POST', '/v1/principals/agent-1/token', {}).json()['token'])
    assert [client('GET', '/v1/ledger/head').status_code for client in (old, new, newest)] == [401, 401, 200]
    kinds = [row[0] for row in _rows("SELECT entry_type FROM ledger_entries WHERE entry_type LIKE 'auth.%'")]
    assert kinds[-3:] == ['auth.principal.created', 'auth.principal.rotated', 'auth.principal.rotated']


def test_the_overlap_ends(api, monkeypatch):
    old = _as(api, api('POST', '/v1/principals', {'id': 'agent-1', 'scopes': ['ledger:read']}).json()['token'])
    api('POST', '/v1/principals/agent-1/token', {'overlap_seconds': 60})
    assert old('GET', '/v1/ledger/head').status_code == 200
    later = rf_auth._from_now(rf_auth.dt.timedelta(seconds=61))
    monkeypatch.setattr(rf_core, '_utc_now', lambda: later)
    assert old('GET', '/v1/ledger/head').status_code == 401


def test_a_token_ends_on_its_day(api, monkeypatch):
    made = api('POST', '/v1/principals', {'id': 'agent-1', 'scopes': ['ledger:read'], 'expires_in_days': 1})
    client = _as(api, made.json()['token'])
    assert client('GET', '/v1/ledger/head').status_code == 200
    later = rf_auth._from_now(rf_auth.dt.timedelta(days=1, seconds=1))
    with monkeypatch.context() as patch:
        patch.setattr(rf_core, '_utc_now', lambda: later)
        assert client('GET', '/v1/ledger/head').status_code == 401
        # An expired one comes back only with a new end that somebody chose.
        assert api('POST', '/v1/principals/agent-1/token', {}).status_code == 409
        assert api('POST', '/v1/principals/agent-1/token', {'expires_in_days': 2}).status_code == 201


@pytest.mark.parametrize('path, body, status', [
    ('/v1/principals/nobody-here/token', {}, 404), ('/v1/principals/A%2F..%2Fb/token', {}, 404),
    ('/v1/principals/tester/token', {'overlap_seconds': -1}, 422),
    ('/v1/principals/tester/token', {'overlap_seconds': 7 * 86400 + 1}, 422),
    ('/v1/principals/tester/token', {'expires_in_days': 0}, 422),
    ('/v1/principals', {'id': 'agent-2', 'scopes': ['ledger:read'], 'expires_in_days': 3651}, 422),
    ('/v1/principals', {'id': 'agent-2', 'scopes': ['everything']}, 400),
])
def test_requests_about_tokens_that_are_refused(api, path, body, status):
    answer = api.http.post(path, json=body, headers={'Authorization': f'Bearer {api.token}'})
    assert answer.status_code == status


def test_the_last_admin_who_can_still_get_in_cannot_be_revoked(api, monkeypatch):
    api('POST', '/v1/principals', {'id': 'admin-2', 'scopes': ['admin:principals'], 'expires_in_days': 1})
    later = rf_auth._from_now(rf_auth.dt.timedelta(days=2))
    monkeypatch.setattr(rf_core, '_utc_now', lambda: later)
    assert api('DELETE', '/v1/principals/tester').status_code == 409  # the other one has expired
    assert api('GET', '/v1/ledger/head').status_code == 200


def test_a_client_with_its_token_gets_in_while_its_address_is_throttled(api):
    api('GET', '/v1/ledger/head')
    guesser = _as(api, 'rfp1.tester.' + 'x' * 43)
    assert [guesser('GET', '/v1/ledger/head').status_code for _ in range(12)] == [401] * 10 + [429] * 2
    assert api('GET', '/v1/ledger/head').status_code == 200
    assert guesser('GET', '/v1/ledger/head').headers['Retry-After'] == '60'


def test_a_wrong_token_is_never_taken_for_a_known_one(api, monkeypatch):
    checks = []
    real = rf_auth._token_matches
    monkeypatch.setattr(rf_auth, '_token_matches', lambda stored, secret: checks.append(secret) or real(stored, secret))
    monkeypatch.setattr(rf_auth, '_KNOWN', rf_auth.OrderedDict())
    for _ in range(3):
        assert api('GET', '/v1/ledger/head').status_code == 200
    assert len(checks) == 1  # the slow way once, and then known
    for wrong in (api.token[:-1], api.token + 'x', api.token.swapcase()):
        assert _as(api, wrong)('GET', '/v1/ledger/head').status_code == 401
    # What is remembered is no secret that would open anything elsewhere.
    secret = api.token.rpartition('.')[2].encode()
    assert all(secret not in known and known != rf_auth.hashlib.sha256(secret).digest()
               for known in rf_auth._KNOWN.values())


# --- checks ---

def test_live_ready_and_healthy(api, monkeypatch):
    assert api.http.get('/livez').json() == {'status': 'alive'}
    assert api.http.get('/readyz').json() == {'status': 'ready'}
    health = api.http.get('/health')
    _fits(health, 'get', '/health')
    assert (health.json()['status'], health.json()['ledger_ok'], health.json()['anchors_ok']) == ('ok', True, True)
    monkeypatch.setattr(appmod.shutil, 'disk_usage', lambda _: shutil._ntuple_diskusage(10 ** 12, 10 ** 12, 1000))
    full = api.http.get('/readyz')
    assert (full.status_code, full.json()) == (503, {'status': 'not ready', 'reason': 'disk'})


def test_a_node_whose_ledger_cannot_be_opened_is_alive_and_not_ready(api, tmp_path, monkeypatch):
    base = tmp_path / 'broken'
    _point(monkeypatch, base)
    (base / 'ledger.db').write_bytes(b'this is not a database' * 100)
    assert api.http.get('/livez').status_code == 200
    answer = api.http.get('/readyz')
    _fits(answer, 'get', '/readyz')
    assert (answer.status_code, answer.json()['reason']) == (503, 'ledger')
    assert api.http.get('/health').json()['status'] == 'degraded'


def test_health_says_checking_until_there_is_a_result(api, monkeypatch):
    go_on = threading.Event()
    monkeypatch.setattr(rf_api_v1, 'CHECKER', rf_api_v1.rf_checker.Checker(lambda: go_on.wait(30) and rf_core.health()))
    monkeypatch.setattr(appmod, 'HEALTH_WAIT_SECONDS', 0.01)
    first = api.http.get('/health')
    _fits(first, 'get', '/health')
    assert (first.status_code, first.json()['status'], first.json()['ledger_ok']) == (200, 'checking', None)
    go_on.set()
    monkeypatch.setattr(appmod, 'HEALTH_WAIT_SECONDS', 30)
    assert api.http.get('/health').json()['status'] == 'ok'


def test_verify_makes_a_check_or_takes_one_that_is_young_enough(api, monkeypatch):
    runs = []
    monkeypatch.setattr(rf_api_v1.rf_checker, 'check_node', lambda: runs.append(1) or rf_core.health())
    first = api('GET', '/v1/ledger/verify').json()
    assert first['ok'] and first['anchors']['ok'] and len(runs) == 1
    assert api('GET', '/v1/ledger/verify', max_age=600).json() == first and len(runs) == 1
    assert api('GET', '/v1/ledger/verify').json()['checked_at'] > first['checked_at'] and len(runs) == 2


def test_verify_says_so_when_the_check_takes_longer_than_a_request_may(api, monkeypatch):
    go_on = threading.Event()
    monkeypatch.setattr(rf_api_v1, 'CHECKER', rf_api_v1.rf_checker.Checker(lambda: go_on.wait(30) and rf_core.health()))
    monkeypatch.setattr(rf_api_v1, 'VERIFY_SECONDS', 0.01)
    slow = api('GET', '/v1/ledger/verify')
    assert slow.status_code == 503 and slow.headers['Retry-After'] == '30'
    go_on.set()
    monkeypatch.setattr(rf_api_v1, 'VERIFY_SECONDS', 30)
    assert api('GET', '/v1/ledger/verify', max_age=600).json()['ok'] is True


# --- failures of the disk ---

def test_a_ledger_that_another_program_holds_is_busy_and_nothing_is_written(api, monkeypatch):
    api('POST', '/v1/entries', _entry(1))
    head = api('GET', '/v1/ledger/head').json()
    real = rf_core.HeldConnection.get

    def impatient(self):
        conn = real(self)
        conn.execute('PRAGMA busy_timeout = 10')
        return conn

    monkeypatch.setattr(rf_core.HeldConnection, 'get', impatient)
    with contextlib.closing(sqlite3.connect(rf_core.DB_PATH, isolation_level=None)) as other:
        other.execute('BEGIN IMMEDIATE')
        busy = api('POST', '/v1/entries', _entry(2))
        assert busy.status_code == 503 and busy.headers['Retry-After'] == '1'
        assert api('GET', '/v1/ledger/head').json() == head  # reading goes on
        other.execute('ROLLBACK')
    assert api('POST', '/v1/entries', _entry(2)).status_code == 201


def test_a_full_disk_is_507_and_nothing_is_written(api, monkeypatch):
    api('POST', '/v1/entries', _entry(1))
    head = api('GET', '/v1/ledger/head').json()
    real = rf_core.HeldConnection.get

    def full(self):
        conn = real(self)
        conn.execute(f"PRAGMA max_page_count = {conn.execute('PRAGMA page_count').fetchone()[0]}")
        return conn

    with monkeypatch.context() as patch:
        patch.setattr(rf_core.HeldConnection, 'get', full)
        answer = api('POST', '/v1/entries', _entry(2, pad='x' * 100_000))
    assert answer.status_code == 507 and 'full' in answer.json()['detail']
    assert api('GET', '/v1/ledger/head').json() == head
    rf_api_v1.WRITER.close()  # the bound belongs to its connection
    assert api('POST', '/v1/entries', _entry(2, pad='x' * 100_000)).status_code == 201


def test_an_unforeseen_error_says_nothing_about_its_cause_but_where_to_look(api, monkeypatch, caplog):
    def broken(*_args):
        raise RuntimeError('/secret/path is gone')

    monkeypatch.setattr(rf_api_v1, '_head', broken)
    answer = api('GET', '/v1/ledger/head')
    assert answer.status_code == 500
    assert answer.json() == {'detail': 'internal error', 'request_id': answer.headers['X-Request-ID']}
    assert answer.headers['X-Content-Type-Options'] == 'nosniff'
    assert f"request {answer.headers['X-Request-ID']} failed" in caplog.text and '/secret/path' in caplog.text


# --- exports ---

def _exports_left():
    return sorted(path.name for path in Path(tempfile.gettempdir()).glob('rf-export-*'))


def test_an_export_leaves_nothing_behind_and_is_always_the_whole_bundle(api, tmp_path):
    api('POST', '/v1/entries', _entry(1))
    assert api('GET', '/v1/evidence/export').status_code == 409
    assert api('GET', '/v1/ledger/verify').json()['anchors'] == {'ok': True, 'detail': 'no anchors'}  # and now there are keys
    assert api('GET', '/v1/evidence/export').status_code == 409
    api('POST', '/v1/anchors')
    before = _exports_left()
    answer = api('GET', '/v1/evidence/export', headers={'Range': 'bytes=5-10'})
    assert answer.status_code == 200 and answer.headers['Accept-Ranges'] == 'none'
    (tmp_path / 'bundle.zip').write_bytes(answer.content)
    with zipfile.ZipFile(tmp_path / 'bundle.zip') as bundle:
        assert bundle.testzip() is None and 'manifest.json' in bundle.namelist()
    assert _exports_left() == before
    assert rf_api_v1.EXPORTS._inside == 0


def test_exports_go_where_there_is_room_and_old_leftovers_are_removed_at_the_start(api, tmp_path, monkeypatch):
    room = tmp_path / 'room' / 'exports'
    monkeypatch.setenv('RF_EXPORT_DIR', str(room))
    api('POST', '/v1/entries', _entry(1))
    api('POST', '/v1/anchors')
    seen = []
    exporter = rf_api_v1._exporter()
    real = exporter.export_bundle
    monkeypatch.setattr(exporter, 'export_bundle', lambda data, target: seen.append(target) or real(data, target))
    assert api('GET', '/v1/evidence/export').status_code == 200
    assert seen[0].parent.parent == room and list(room.iterdir()) == []
    for name, age in (('rf-export-old', 90_000), ('rf-export-young', 60), ('not-ours', 90_000)):
        (room / name).mkdir()
        (room / name / 'bundle.zip').write_bytes(b'left')
        os.utime(room / name, (time.time() - age,) * 2)
    with TestClient(appmod.app, base_url='http://localhost'):
        assert sorted(path.name for path in room.iterdir()) == ['not-ours', 'rf-export-young']


def test_an_export_that_fails_leaves_nothing_behind(api, monkeypatch):
    api('POST', '/v1/entries', _entry(1))
    api('POST', '/v1/anchors')
    before = _exports_left()

    def broken(_data, target):
        target.write_bytes(b'half')
        raise OSError('the disk is gone')

    monkeypatch.setattr(rf_api_v1._exporter(), 'export_bundle', broken)
    assert api('GET', '/v1/evidence/export').status_code == 500
    assert _exports_left() == before and rf_api_v1.EXPORTS._inside == 0


def test_beyond_its_bound_a_kind_of_request_is_told_to_come_back(api, monkeypatch):
    api('POST', '/v1/entries', _entry(1))
    api('POST', '/v1/anchors')
    for _ in range(4):
        rf_api_v1.EXPORTS.enter()
    try:
        full = api('GET', '/v1/evidence/export')
        assert full.status_code == 503 and full.headers['Retry-After'] == '2'
        assert api('GET', '/v1/ledger/head').status_code == 200  # other kinds do not notice
    finally:
        for _ in range(4):
            rf_api_v1.EXPORTS.leave()
    assert api('GET', '/v1/evidence/export').status_code == 200
    assert 'rightsframes_busy_total 1' in api('GET', '/v1/metrics').text


# --- what an operator sees ---

def test_metrics_say_what_was_asked_and_how_the_record_is(api):
    api('POST', '/v1/entries', _entry(1))
    api('POST', '/v1/anchors')
    api('POST', '/v1/entries', _entry(2))
    api('GET', '/v1/entries/1')
    api('GET', '/v1/entries/999')
    api.http.get('/no/such/path?token=abc')
    api.http.get('/health')
    text = api('GET', '/v1/metrics').text
    lines = dict(line.rsplit(' ', 1) for line in text.splitlines() if not line.startswith('#'))
    count = api('GET', '/v1/ledger/head').json()['ledger_count']
    assert lines['rightsframes_http_requests_total{method="POST",route="/v1/entries",status="201"}'] == '2'
    assert lines['rightsframes_http_requests_total{method="GET",route="/v1/entries/{entry_id}",status="200"}'] == '1'
    assert lines['rightsframes_http_requests_total{method="GET",route="/v1/entries/{entry_id}",status="404"}'] == '1'
    assert lines['rightsframes_http_requests_total{method="any",route="none",status="404"}'] == '1'
    assert 'abc' not in text and '/no/such' not in text
    assert lines['rightsframes_ledger_entries'] == str(count) and lines['rightsframes_anchors'] == '1'
    assert lines['rightsframes_unanchored_entries'] == '2'  # the last entry, and who appended it
    assert (lines['rightsframes_ledger_ok'], lines['rightsframes_anchors_ok']) == ('1', '1')
    assert float(lines['rightsframes_newest_anchor_timestamp_seconds']) > 1.7e9
    assert int(lines['rightsframes_free_disk_bytes']) > 0


def test_the_metrics_have_the_form_that_prometheus_reads(api):
    api('POST', '/v1/entries', _entry(1))
    text = api('GET', '/v1/metrics').text
    helped, typed, buckets = set(), {}, {}
    for line in text.splitlines():
        if line.startswith('# HELP '):
            name = line.split(' ', 3)[2]
            assert name not in helped, 'every metric is described once, with all of its lines after that'
            helped.add(name)
        elif line.startswith('# TYPE '):
            typed[line.split(' ')[2]] = line.split(' ')[3]
        else:
            matched = re.fullmatch(r'([a-z_]+)(?:\{((?:[a-z]+="[^"\\\n]*",?)+)\})? ([0-9.e+-]+)', line)
            assert matched, line
            family = matched[1]
            if family not in typed:
                family = re.sub(r'_(bucket|sum|count)$', '', family)
            assert family in typed and family in helped
            if matched[1].endswith('_bucket'):
                buckets.setdefault(re.sub(r',?le="[^"]*"', '', matched[2]), []).append(int(matched[3]))
    assert typed['rightsframes_http_request_seconds'] == 'histogram' and buckets
    assert all(counts == sorted(counts) and len(counts) == len(rf_telemetry.SECONDS) + 1 for counts in buckets.values())


def _an_operator(folder: Path, at: str) -> None:
    """What core/operate.py wrote down in a round that found something to report of every kind."""
    folder.mkdir()
    state = {'schema': 'rf.operator.v1', 'looked_at': at, 'working_since': '2026-12-30T12:05:00Z',
             'problems': {'publish': {'since': at, 'text': 'out of reach'}, 'backup': {'since': at, 'text': 'full'}},
             'published': {'anchor': 7, 'at': at, 'commit': 'c' * 40}, 'drilled': {'at': at, 'ok': False},
             'backed_up': {'s3:a"b\\c': {'anchor': 6, 'at': at}, '/mnt/nas': {'anchor': 7, 'at': at}}}
    (folder / 'state.json').write_text(json.dumps(state))


def test_every_alarm_watches_something_that_the_node_says(api):
    """An alarm about a metric that does not exist never goes off, and promtool cannot know that."""
    assert api('POST', '/v1/entries', _entry(1)).status_code == 201
    signed = api('POST', '/v1/anchors')
    assert signed.status_code == 201, signed.text
    api.http.get('/health')
    _an_operator(rf_core.DATA_DIR / 'operator', '2026-12-30T12:00:00Z')
    said: dict[str, set[str]] = {'up': set()}  # which Prometheus says itself
    for name, labels in re.findall(r'^([a-z_]+)(?:\{(.*)\})? ', api('GET', '/v1/metrics').text, re.M):
        said.setdefault(name, set()).update(re.findall(r'([a-z]+)="', labels))
    rules = (ROOT / 'deploy' / 'prometheus-rules.yml').read_text(encoding='utf-8')
    watched = set(re.findall(r'\brightsframes_[a-z_]+', rules))
    assert len(watched) > 15 and watched - set(said) == set()
    # What the alarms are tried with has to look like the real thing too.
    tried = re.findall(r"series: '([a-z_]+)\{(.*?)\}'", (ROOT / 'tests' / 'prometheus-rules.test.yml').read_text(encoding='utf-8'))
    assert watched <= {name for name, _ in tried}
    for name, labels in tried:
        assert name in said and set(re.findall(r'([a-z]+)="', labels)) - {'job', 'instance'} <= said[name], name


def test_the_first_error_is_an_increase(api, monkeypatch):
    def counted() -> list[str]:
        return re.findall(r'^rightsframes_errors_total (\d+)$', api('GET', '/v1/metrics').text, re.M)

    api('POST', '/v1/entries', _entry(1))
    api('GET', '/v1/entries/999')
    assert counted() == ['0'], 'said before there is one, or Prometheus sees no increase in it'
    with monkeypatch.context() as patch:
        patch.setattr(rf_api_v1, '_head', lambda *_: 1 / 0)
        assert api('GET', '/v1/ledger/head').status_code == 500
    assert counted() == ['1']
    with monkeypatch.context() as patch:  # one that the API foresaw is one of the server's own too
        patch.setattr(rf_core._anchorlog, 'shown', lambda *_: (_ for _ in ()).throw(ValueError('torn')))
        assert api('GET', '/v1/anchors').status_code == 500
    assert counted() == ['2']


def test_the_metrics_say_how_the_operator_beside_the_server_is_doing(api):
    def lines() -> dict[str, str]:
        text = api('GET', '/v1/metrics').text
        for family in re.findall('^# TYPE ([a-z_]+) ', text, re.M):  # its lines follow its description
            assert len(re.findall(f'(?:^{family}(?:_bucket|_sum|_count)?(?:{{.*}})? .*\n)+', text, re.M)) <= 1, family
        return dict(line.rsplit(' ', 1) for line in text.splitlines() if not line.startswith('#'))

    api('POST', '/v1/entries', _entry(1))
    before = lines()
    assert before[f'rightsframes_build_info{{version="{VERSION}"}}'] == '1'
    assert not [name for name in before if 'operator' in name or 'backup' in name or 'published' in name]
    folder = rf_core.DATA_DIR / 'operator'
    _an_operator(folder, '2026-12-30T12:00:00Z')
    now, noon = lines(), str(dt.datetime(2026, 12, 30, 12, tzinfo=dt.timezone.utc).timestamp())
    assert now['rightsframes_operator_problems'] == '2' and now['rightsframes_published_anchor'] == '7'
    assert float(now['rightsframes_operator_looked_timestamp_seconds']) == float(noon) + 300
    assert now['rightsframes_operator_problem_since_timestamp_seconds{problem="publish"}'] == noon
    assert now['rightsframes_backup_anchor{target="s3:a\\"b\\\\c"}'] == '6'
    assert now['rightsframes_backup_timestamp_seconds{target="/mnt/nas"}'] == noon and now['rightsframes_drill_ok'] == '0'
    for broken in ('', '[]', '{"schema": "another"}', '{'):
        (folder / 'state.json').write_text(broken)
        assert 'rightsframes_operator_problems' not in lines()


def test_a_scope_of_its_own_for_metrics(api):
    token = api('POST', '/v1/principals', {'id': 'prometheus', 'scopes': ['metrics:read']}).json()['token']
    assert _as(api, token)('GET', '/v1/metrics').status_code == 200
    assert _as(api, token)('GET', '/v1/ledger/head').status_code == 403


def test_a_request_keeps_the_number_that_its_caller_gave_it(api):
    def number(given):
        return api.http.get('/livez', headers={'X-Request-ID': given}).headers['X-Request-ID']

    assert number('trace-42.a_B') == 'trace-42.a_B'
    for refused in ('', 'x' * 65, 'a b', 'a\tb', '"quoted"', '<script>'):
        assert re.fullmatch(r'[0-9a-f]{16}', number(refused)), refused


def test_a_log_line_names_the_request_and_nothing_secret(api, caplog):
    caplog.set_level(logging.INFO, 'rightsframes.access')
    api('POST', '/v1/entries', _entry('private-payload'), {'X-Request-ID': 'a' * 16})
    api.http.get('/v1/ledger/entries?after_id=private-query')
    first, second = [json.loads(rf_telemetry.JsonLines().format(record)) for record in caplog.records[-2:]]
    assert {key: first[key] for key in ('request_id', 'method', 'route', 'status', 'principal', 'client')} == {
        'request_id': 'a' * 16, 'method': 'POST', 'route': '/v1/entries', 'status': 201, 'principal': 'tester',
        'client': 'testclient'}
    assert re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', first['time']) and first['ms'] > 0
    assert (second['route'], second['status'], second['principal']) == ('/v1/ledger/entries', 401, None)
    written = json.dumps([first, second])
    assert not any(secret in written for secret in ('private-payload', 'private-query', api.token.rpartition('.')[2]))


# --- the contract ---

def test_the_contract_is_what_the_code_says():
    done = subprocess.run([sys.executable, str(ROOT / 'tools' / 'rf_openapi.py'), 'check'],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_every_endpoint_of_v1_needs_a_token_and_the_scope_that_the_contract_names(api):
    alone = {scope: _as(api, api('POST', '/v1/principals', {
        'id': 'only-' + scope.replace(':', '-'), 'scopes': [scope]}).json()['token']) for scope in SCOPES}
    seen = set()
    for path, methods in CONTRACT['paths'].items():
        for method, operation in methods.items():
            if not path.startswith('/v1/'):
                continue
            real = path.format(entry_id=1, seq=1, principal_id='nobody-here')
            assert api.http.request(method, real).status_code == 401
            scope = operation['x-scope']
            seen.add(scope)
            for name, client in alone.items():
                refused = client.http.request(method, real, headers={'Authorization': f'Bearer {client.token}'})
                assert (refused.status_code == 403) == (name != scope), (method, path, name, refused.status_code)
            rf_api_v1._FAILURES.clear()
    assert seen == set(SCOPES)


def test_the_guide_names_every_endpoint_and_scope():
    guide = (ROOT / 'docs' / 'API-V1.md').read_text(encoding='utf-8')
    for path, methods in CONTRACT['paths'].items():
        assert re.sub(r'\{[^}]+\}', '{…}', path) in re.sub(r'\{[^}]+\}', '{…}', guide), path
    assert all(f'`{scope}`' in guide for scope in SCOPES)
