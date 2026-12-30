"""The private part of an entry: who gets it, what proves it, and that erasing leaves nothing.

The disclosures are checked with the independent verifier, and what is left after erasing is
looked for in the bytes of the node's files.
"""
import contextlib
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('httpx2')
from fastapi.testclient import TestClient  # noqa: E402

import core.app as appmod  # noqa: E402
from core import rf_api_v1, rf_auth, rf_core, rf_private, rf_telemetry, rf_writer  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from test_api_server import Client, _point, _rows  # noqa: E402

NAME, SUBJECT = 'Ada Lovelace, born 1815', 'customer-4711-ada'
TOOL = ROOT / 'tools' / 'rf_private.py'


@pytest.fixture()
def api(tmp_path, monkeypatch):
    _point(monkeypatch, tmp_path / 'data')
    monkeypatch.setattr(rf_telemetry, 'METRICS', rf_telemetry.Metrics())
    monkeypatch.setattr(rf_api_v1, 'METRICS', rf_telemetry.METRICS)
    rf_api_v1._FAILURES.clear()
    token = rf_auth.create_principal('tester', sorted(rf_auth.SCOPES), 'test', 'test')
    with TestClient(appmod.app, base_url='http://localhost') as http:
        yield Client(http, token)


def _loan(private=None, payload=None, **more):
    """An entry with a private part. What else is named goes into that part."""
    return {'entry_type': 'loan.decided', 'payload': payload or {'approved': True},
            'private': {'content': private or {'name': NAME}, **more}}


def _write(api, **more):
    answer = api('POST', '/v1/entries', _loan(**more))
    assert answer.status_code == 201, answer.text
    return answer.json()


def _files():
    """Every byte of the node's data directory, but for SQLite's index of its log, which holds page
    numbers alone and which Windows lets nobody read while the ledger is open."""
    return b''.join(path.read_bytes() for path in sorted(rf_core.DATA_DIR.rglob('*'))
                    if path.is_file() and not path.name.endswith('-shm'))


def _verify(*args):
    done = subprocess.run([sys.executable, str(ROOT / 'verifier' / 'rf_verify.py'), *map(str, args), '--json'],
                          capture_output=True, text=True, timeout=60)
    return done.returncode, json.loads(done.stdout)


# --- write, read, prove ---

def test_the_ledger_gets_a_digest_and_the_verifier_confirms_what_it_stands_for(api, tmp_path):
    entry = _write(api, subject=SUBJECT)
    assert set(entry['payload']) == {'approved', 'private_sha256'}
    anchor = api('POST', '/v1/anchors').json()
    found = api('GET', f"/v1/entries/{entry['id']}/private")
    assert found.headers['Cache-Control'] == 'no-store'
    disclosure = found.json()
    assert json.loads(disclosure['content']) == {'name': NAME}
    assert hashlib.sha256(b'rf.private.v1\x00' + bytes.fromhex(disclosure['salt']) + disclosure['content'].encode()
                          ).hexdigest() == entry['payload']['private_sha256']
    (tmp_path / 'd.json').write_text(json.dumps(disclosure))
    (tmp_path / 'r.json').write_text(api('GET', f"/v1/entries/{entry['id']}/receipt").text)
    (tmp_path / 'b.zip').write_bytes(api('GET', '/v1/evidence/export').content)
    pin = ('--pin-anchor', f"{anchor['seq']}:{anchor['anchor_hash']}")
    for args in ((tmp_path / 'r.json', '--receipt'), (tmp_path / 'b.zip',)):
        code, report = _verify(*args, *pin, '--disclosure', tmp_path / 'd.json')
        assert (code, report['trust_level'], report['disclosed_entries']) == (0, 'anchor_pinned', [entry['id']])
    disclosure['content'] = disclosure['content'].replace('1815', '1816')
    (tmp_path / 'd.json').write_text(json.dumps(disclosure))
    code, report = _verify(tmp_path / 'r.json', '--receipt', *pin, '--disclosure', tmp_path / 'd.json')
    assert code == 1 and 'is not what entry' in report['error']


def test_nothing_but_the_private_endpoints_shows_the_private_part(api, caplog):
    caplog.set_level(logging.DEBUG)
    entry = _write(api, subject=SUBJECT)
    batch = api('POST', '/v1/entries/batch', {'entries': [_loan(subject=SUBJECT), {'entry_type': 'evt'}]})
    api('POST', '/v1/anchors')
    disclosure = api('GET', f"/v1/entries/{entry['id']}/private").json()
    secrets = [NAME, SUBJECT, disclosure['salt'], hashlib.sha256(disclosure['content'].encode()).hexdigest(),
               hashlib.sha256(rf_core._canonical_json({'name': NAME}).encode()).hexdigest()]
    shown = [json.dumps(entry), batch.text, api('GET', '/v1/ledger/entries', limit=1000).text,
             api('GET', f"/v1/entries/{entry['id']}").text, api('GET', f"/v1/entries/{entry['id']}/receipt").text,
             api('GET', '/v1/metrics').text, api('GET', '/v1/principals').text, caplog.text,
             (rf_core.DATA_DIR / 'anchors.jsonl').read_text()]
    bundle = api('GET', '/v1/evidence/export').content
    with contextlib.closing(rf_core._connect()) as conn:
        shown.append(json.dumps(conn.execute('SELECT * FROM ledger_entries').fetchall(), ensure_ascii=False))
    for secret in secrets:
        assert not any(secret in text for text in shown), secret
        assert secret.encode() not in bundle


def test_who_reads_it_is_in_the_ledger_before_they_get_it(api, monkeypatch):
    entry = _write(api)
    api('GET', f"/v1/entries/{entry['id']}/private")
    kind, payload = _rows('SELECT entry_type, payload FROM ledger_entries ORDER BY id DESC LIMIT 1')[0]
    assert kind == 'audit.api'
    assert json.loads(payload) == {'action': 'private.read', 'entries': [entry['id']], 'principal': 'tester'}

    async def full(_work):
        raise sqlite3.OperationalError('database or disk is full')
    monkeypatch.setattr(rf_api_v1, '_write', full)
    refused = api('GET', f"/v1/entries/{entry['id']}/private")
    assert refused.status_code >= 500 and NAME not in refused.text


def test_reading_the_ledger_is_not_enough_to_read_or_erase_a_private_part(api):
    entry = _write(api)
    other = Client(api.http, rf_auth.create_principal('auditor', ['ledger:read', 'entries:write'], 't', 't'))
    assert other('GET', f"/v1/entries/{entry['id']}/private").status_code == 403
    assert other('POST', '/v1/private/search', {'subject': SUBJECT}).status_code == 403
    assert other('POST', '/v1/private/erase', {'entry_ids': [entry['id']]}).status_code == 403


def test_everything_about_a_subject_page_by_page(api, monkeypatch):
    mine = [_write(api, private={'name': NAME, 'n': n}, subject=SUBJECT)['id'] for n in range(5)]
    _write(api, subject='somebody else')
    _write(api)
    seen, after = [], 0
    while after is not None:
        page = api('POST', '/v1/private/search', {'subject': SUBJECT, 'after_id': after, 'limit': 2}).json()
        assert len(page['disclosures']) <= 2
        seen += page['disclosures']
        after = page['next_after_id']
    assert [item['entry_id'] for item in seen] == mine
    assert [json.loads(item['content'])['n'] for item in seen] == list(range(5))
    monkeypatch.setattr(rf_api_v1, 'PAGE_BYTES', 10)
    page = api('POST', '/v1/private/search', {'subject': SUBJECT}).json()
    assert [item['entry_id'] for item in page['disclosures']] == mine[:1] and page['next_after_id'] == mine[0]
    before = _rows('SELECT COUNT(*) FROM ledger_entries')
    assert api('POST', '/v1/private/search', {'subject': 'nobody'}).json() == {'disclosures': [], 'next_after_id': None}
    assert _rows('SELECT COUNT(*) FROM ledger_entries') == before


def test_a_private_part_that_the_client_keeps_for_itself(api, tmp_path):
    """The node needs never to see it: the client makes the digest, and the disclosure later."""
    sealed = rf_private.seal({'name': NAME})
    entry = api('POST', '/v1/entries', {'entry_type': 'e', 'payload': {'private_sha256': sealed.digest}}).json()
    api('POST', '/v1/anchors')
    answer = api('GET', f"/v1/entries/{entry['id']}/private")
    assert answer.status_code == 404 and 'erased, or never sent' in answer.json()['detail']
    (tmp_path / 'r.json').write_text(api('GET', f"/v1/entries/{entry['id']}/receipt").text)
    (tmp_path / 'd.json').write_text(json.dumps({
        'schema': 'rf.disclosure.v1', 'entry_id': entry['id'], 'entry_hash': entry['entry_hash'],
        'salt': sealed.salt, 'content': sealed.content}))
    code, report = _verify(tmp_path / 'r.json', '--receipt', '--disclosure', tmp_path / 'd.json')
    assert code == 10 and report['disclosed_entries'] == [entry['id']]


def test_requests_that_make_no_sense_write_nothing(api):
    before = _rows('SELECT COUNT(*) FROM ledger_entries')
    for body, status in (
            ({'entry_type': 'e', 'subject': 'x'}, 422), ({'entry_type': 'e', 'private': {'subject': 'x'}}, 422),
            ({'entry_type': 'e', 'private': {'name': NAME}}, 422), (_loan(name=NAME), 422),
            (_loan(private=[1]), 422), (_loan(subject=''), 422), (_loan(subject='x' * 129), 422),
            (_loan(erase_after_days=0), 422), (_loan(erase_after_days='3'), 422), (_loan(erase_after_days=True), 422),
            (_loan(erase_after_days=3.5), 422), (_loan(payload={'private_sha256': 'a' * 64}), 400),
            (_loan(private={'x': 'y' * rf_core.MAX_PAYLOAD_BYTES}), 400)):
        answer = api('POST', '/v1/entries', body)
        assert answer.status_code == status, (body, answer.text[:300])
        assert api('POST', '/v1/entries/batch', {'entries': [{'entry_type': 'ok'}, body]}).status_code == status
    for body in ({}, {'entry_ids': [1], 'due': True}, {'subject': 's', 'due': True}, {'subject': 's', 'due': None}, [], None):
        assert api('POST', '/v1/private/erase', body).status_code == 422, body
    assert 'in one way' in api('POST', '/v1/private/erase', {'subject': 's', 'due': True}).text
    for body in ({'due': False}, {'due': 1}, {'due': 'true'}, {'entry_ids': []}, {'entry_ids': [0]}, {'entry_ids': [True]},
                 {'entry_ids': ['1']}, {'due': True, 'reference': 'Ada Lovelace'}, {'due': True, 'reference': 'x' * 65}):
        assert api('POST', '/v1/private/erase', body).status_code == 422, body
    assert _rows('SELECT COUNT(*) FROM ledger_entries') == before
    assert _rows('SELECT COUNT(*) FROM private_parts') == [(0,)]


def test_an_entry_is_not_written_without_its_private_part(api, monkeypatch):
    def fails(*_args):
        full = sqlite3.OperationalError('database or disk is full')
        full.sqlite_errorname = 'SQLITE_FULL'
        raise full
    before = _rows('SELECT COUNT(*) FROM ledger_entries')
    monkeypatch.setattr(rf_private, 'keep', fails)
    assert api('POST', '/v1/entries', _loan()).status_code == 507
    assert _rows('SELECT COUNT(*) FROM ledger_entries') == before


# --- erase ---

def _sizes():
    """Private parts that share a page, that fill one, and that need several."""
    return [{'name': f'{NAME} #{n}', 'pad': f'pad-of-{n}-' * size} for n, size in enumerate(
        [0, 1, 2, 5, 30, 100, 300, 340, 341, 342, 400, 700, 900, 1500, 5000, 12000] * 4)]


def test_erasing_leaves_nothing_in_any_file_and_the_record_verifies(api, tmp_path):
    kept = _write(api, private={'name': 'Grace Hopper'}, subject='another')
    erased = [_write(api, private=private, subject=SUBJECT)['id'] for private in _sizes()]
    api('POST', '/v1/anchors')
    salts = [row[0] for row in _rows('SELECT salt FROM private_parts WHERE subject = ?', SUBJECT)]
    before = _files()
    assert all(text.encode() in before for text in (NAME, SUBJECT, 'pad-of-15-', *salts))
    answer = api('POST', '/v1/private/erase', {'subject': SUBJECT, 'reference': 'case-7'}).json()
    assert (answer['erased'], answer['more'], answer['overwritten']) == (erased, False, True)
    left = _files()
    assert (rf_core.DATA_DIR / 'ledger.db-wal').stat().st_size == 0
    assert [text for text in (NAME, SUBJECT, 'pad-of-', *salts) if text.encode() in left] == []
    row = _rows('SELECT entry_type, payload FROM ledger_entries WHERE id = ?', answer['entry_id'])[0]
    assert row[0] == 'private.erased' and json.loads(row[1]) == {
        'principal': 'tester', 'cause': 'request', 'entries': erased, 'reference': 'case-7'}
    gone = api('GET', f'/v1/entries/{erased[0]}/private')
    assert gone.status_code == 404 and 'was erased' in gone.json()['detail']
    assert api('GET', f"/v1/entries/{kept['id']}/private").status_code == 200
    assert api('GET', '/v1/ledger/verify').json()['ok'] is True
    api('POST', '/v1/anchors')
    (tmp_path / 'b.zip').write_bytes(api('GET', '/v1/evidence/export').content)
    assert _verify(tmp_path / 'b.zip')[1]['status'] == 'VERIFIED'


def test_erasing_twice_or_what_is_not_there_changes_nothing(api):
    entry = _write(api)
    first = api('POST', '/v1/private/erase', {'entry_ids': [entry['id'], 1, 999, entry['id']]}).json()
    assert first['erased'] == [entry['id']]
    before = _rows('SELECT COUNT(*) FROM ledger_entries')
    for body in ({'entry_ids': [entry['id']]}, {'subject': 'nobody'}, {'due': True}):
        assert api('POST', '/v1/private/erase', body).json() == {
            'erased': [], 'more': False, 'entry_id': None, 'overwritten': True}
    assert _rows('SELECT COUNT(*) FROM ledger_entries') == before


def test_what_is_due(api, monkeypatch):
    soon, late = _write(api, erase_after_days=30)['id'], _write(api, erase_after_days=40)['id']
    _write(api)
    assert api('POST', '/v1/private/erase', {'due': True}).json()['erased'] == []
    now = rf_private._time(35)
    monkeypatch.setattr(rf_core, '_utc_now', lambda: now)
    assert 'rightsframes_private_parts 3\n' in api('GET', '/v1/metrics').text
    assert 'rightsframes_private_parts_due 1\n' in api('GET', '/v1/metrics').text
    answer = api('POST', '/v1/private/erase', {'due': True}).json()
    assert answer['erased'] == [soon]
    assert json.loads(_rows('SELECT payload FROM ledger_entries WHERE id = ?', answer['entry_id'])[0][0])['cause'] == 'due'
    assert [row[0] for row in _rows('SELECT entry_id FROM private_parts ORDER BY entry_id')] == [late, late + 2]


def test_more_than_goes_into_one_request(api, monkeypatch):
    monkeypatch.setattr(rf_private, 'MAX_ERASED', 3)
    written = [_write(api, subject=SUBJECT)['id'] for _ in range(7)]
    answers = [api('POST', '/v1/private/erase', {'subject': SUBJECT}).json() for _ in range(3)]
    assert [answer['more'] for answer in answers] == [True, True, False]
    assert sum((answer['erased'] for answer in answers), []) == written


def test_while_somebody_reads_the_record_the_log_waits_and_is_emptied_afterwards(api, monkeypatch):
    monkeypatch.setattr(rf_writer.Writer, 'LOG_WAIT_MS', 20)
    monkeypatch.setattr(rf_writer.Writer, 'LOG_AGAIN_SECONDS', 0.1)
    entry = _write(api)
    with rf_core._ledger_snapshot() as reader:
        reader.fetchone()
        answer = api('POST', '/v1/private/erase', {'entry_ids': [entry['id']]}).json()
        assert answer['erased'] == [entry['id']] and answer['overwritten'] is False
        assert api('GET', f"/v1/entries/{entry['id']}/private").status_code == 404
        assert NAME.encode() in _files()
        assert api('POST', '/v1/entries', _loan(private={'name': 'other'})).status_code == 201  # writes go on
    deadline = time.monotonic() + 20
    while NAME.encode() in _files():
        assert time.monotonic() < deadline
        time.sleep(0.05)


def test_a_server_that_ended_too_early_empties_the_log_at_its_next_start(api, tmp_path, monkeypatch):
    entry = _write(api)
    rf_api_v1.WRITER.close()
    with contextlib.closing(rf_core._connect()) as conn:  # this process ends before the log is emptied
        conn.execute('BEGIN IMMEDIATE')
        rf_private.erase(conn, 'test', entry_ids=[entry['id']])
        conn.execute('COMMIT')
        copy = tmp_path / 'copy'
        copy.mkdir()
        for path in rf_core.DATA_DIR.glob('ledger.db*'):
            shutil.copy(path, copy)
    _point(monkeypatch, copy)
    assert NAME.encode() in _files()
    with TestClient(appmod.app, base_url='http://localhost'):
        rf_api_v1.WRITER.run(lambda _conn: None)
        assert NAME.encode() not in _files()


# --- requests that are sent again ---

def test_a_request_sent_again_is_known_by_its_private_part_too(api):
    key = {'Idempotency-Key': 'key-00000001'}
    first = api('POST', '/v1/entries', _loan(subject=SUBJECT), key)
    again = api('POST', '/v1/entries', _loan(subject=SUBJECT), key)
    assert (first.status_code, again.status_code, again.json()) == (201, 200, first.json())
    for other in (_loan(subject=SUBJECT, private={'name': 'x'}), _loan(subject='y'), _loan(erase_after_days=1),
                  {'entry_type': 'loan.decided', 'payload': {'approved': True}}):
        assert api('POST', '/v1/entries', other, key).status_code == 409
    assert _rows('SELECT COUNT(*) FROM private_parts') == [(1,)]
    # And a request without one is not taken for the same with one.
    plain = {'Idempotency-Key': 'key-00000002'}
    assert api('POST', '/v1/entries', {'entry_type': 'loan.decided', 'payload': {'approved': True}}, plain).status_code == 201
    assert api('POST', '/v1/entries', _loan(), plain).status_code == 409


def test_after_erasing_nothing_is_written_twice_and_no_guess_can_be_tested(api):
    key = {'Idempotency-Key': 'key-00000003'}
    body = {'entries': [_loan(), _loan(private={'name': 'second'}), {'entry_type': 'plain'}]}
    first = api('POST', '/v1/entries/batch', body, key).json()
    assert api('POST', '/v1/entries/batch', body, key).status_code == 200
    stored = _rows('SELECT request_hash FROM idempotency')[0][0]
    sent = [rf_api_v1._as_sent(rf_api_v1.EntryBody(**entry)) for entry in body['entries']]
    assert stored != hashlib.sha256(rf_core._canonical_json(sent).encode()).hexdigest()
    api('POST', '/v1/private/erase', {'entry_ids': [first['first_id'] + 1]})
    count = _rows('SELECT COUNT(*) FROM ledger_entries')
    again = api('POST', '/v1/entries/batch', body, key)
    assert (again.status_code, again.json(), again.headers['Idempotent-Replay']) == (200, first, 'true')
    assert _rows('SELECT COUNT(*) FROM ledger_entries') == count


# --- damage, and the command line ---

def test_a_damaged_private_part_is_not_handed_out(api):
    entry = _write(api)
    with rf_core.write_transaction() as conn:
        conn.execute("UPDATE private_parts SET content = replace(content, '1815', '1816')")
    answer = api('GET', f"/v1/entries/{entry['id']}/private")
    assert answer.status_code == 500 and 'is not what the entry committed to' in answer.json()['detail']
    assert '1816' not in answer.text


@pytest.fixture()
def tool(tmp_path, monkeypatch):
    _point(monkeypatch, tmp_path / 'data')

    def call(*args, code=0):
        done = subprocess.run([sys.executable, str(TOOL), *args], cwd=tmp_path, capture_output=True, text=True,
                              env={**os.environ, 'RF_DATA_DIR': str(rf_core.DATA_DIR)}, timeout=60)
        assert done.returncode == code, (done.stdout, done.stderr)
        return done.stdout + done.stderr
    return call


def test_the_command_discloses_erases_and_checks(tool, tmp_path):
    ids = [rf_private.append('loan.decided', {'n': n}, {'name': NAME}, SUBJECT, erase_after_days=n)['id'] for n in (1, 2, 3)]
    rf_core.create_anchor()
    assert 'DISCLOSURE=d.json' in tool('disclose', '--entry', str(ids[0]), '--output', 'd.json')
    assert json.loads(json.loads((tmp_path / 'd.json').read_text())['content']) == {'name': NAME}
    if os.name == 'posix':
        assert (tmp_path / 'd.json').stat().st_mode & 0o777 == 0o600
    assert 'File exists' in tool('disclose', '--entry', str(ids[0]), '--output', 'd.json', code=1)
    assert 'does not exist' in tool('disclose', '--entry', '99', '--output', 'e.json', code=1)
    assert not (tmp_path / 'e.json').exists()
    assert json.loads(_rows("SELECT payload FROM ledger_entries WHERE entry_type = 'audit.cli'")[0][0])['entries'] == [ids[0]]

    assert tool('erase', '--subject', SUBJECT, '--dry-run').split() == [f'WOULD_ERASE={n}' for n in ids]
    assert tool('erase', '--due').split() == ['PRIVATE_PARTS_ERASED=0']
    assert 'PRIVATE_PARTS=3' in tool('check') and len(_rows('SELECT * FROM private_parts')) == 3
    assert tool('erase', '--entry', str(ids[1]), '--reference', 'case-1').split() == [
        f'ERASED={ids[1]}', 'PRIVATE_PARTS_ERASED=1']
    with rf_core.write_transaction() as conn:
        conn.execute('UPDATE private_parts SET salt = ? WHERE entry_id = ?', ('zz', ids[2]))
    assert f'DAMAGED: the private part kept for entry {ids[2]}' in tool('check', code=1)
    with rf_core._ledger_snapshot() as reader:
        reader.fetchone()
        assert 'run this again' in tool('erase', '--subject', SUBJECT, code=3)
    assert tool('erase', '--subject', SUBJECT).split() == ['PRIVATE_PARTS_ERASED=0']
    assert NAME.encode() not in _files() and SUBJECT.encode() not in _files()
    assert rf_core.verify_chain()[0] and rf_core.verify_anchors()[0]


def test_the_command_does_not_make_a_node(tool):
    assert 'there is no ledger' in tool('check', code=1)
    assert not (rf_core.DATA_DIR / 'ledger.db').exists()
