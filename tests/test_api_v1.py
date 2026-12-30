import importlib.util
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

pytest.importorskip('httpx2')
from fastapi.testclient import TestClient  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'core'))
import rf_api_v1  # noqa: E402
import rf_auth  # noqa: E402
import rf_core  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load('rf_verify_apitest', 'verifier/rf_verify.py')
ALL = ['admin:principals', 'ledger:read', 'entries:write', 'anchor:create', 'evidence:export']


@pytest.mark.parametrize(('directory', 'target'), [(ROOT, 'core.app:app'), (ROOT / 'core', 'app:app')])
def test_uvicorn_targets_work_in_a_fresh_interpreter(directory, target, tmp_path):
    env = {**os.environ, 'RF_DATA_DIR': str(tmp_path), 'RF_ALLOWED_HOSTS': 'localhost'}
    env.pop('PYTHONPATH', None)
    code = (
        'import sys\n'
        'from uvicorn.importer import import_from_string\n'
        'from fastapi.testclient import TestClient\n'
        'with TestClient(import_from_string(sys.argv[1]), base_url="http://localhost") as client:\n'
        '    assert client.get("/v1/ledger/head").status_code == 401\n'
    )
    subprocess.run([sys.executable, '-c', code, target], cwd=directory, env=env, check=True, timeout=30)


def _point(mp, base):
    base.mkdir(parents=True, exist_ok=True)
    for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                        ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                        ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'),
                        ('KEY_ID_PATH', base / 'signing_key.id'),
                        ('ANCHOR_PATH', base / 'anchors.jsonl'),
                        ('LOCK_PATH', base / 'anchors.lock')):
        mp.setattr(rf_core, name, value)


def _h(token):
    return {'Authorization': f'Bearer {token}'}


@pytest.fixture
def env(tmp_path, monkeypatch):
    _point(monkeypatch, tmp_path / 'data')
    monkeypatch.setenv('RF_API_KEY', '')
    rf_api_v1._FAILURES.clear()
    spec = importlib.util.spec_from_file_location('rf_app_under_test', ROOT / 'core' / 'app.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules['rf_app_under_test'] = module
    spec.loader.exec_module(module)
    client = TestClient(module.app, base_url='http://localhost')
    admin = rf_auth.create_principal('admin-1', ALL, 'test', 'test')
    return types.SimpleNamespace(client=client, admin=admin, tmp=tmp_path)


def _mk(env, pid, scopes):
    r = env.client.post('/v1/principals', headers=_h(env.admin), json={'id': pid, 'scopes': scopes, 'label': 't'})
    assert r.status_code == 201, r.text
    return r.json()['token']


def _entries(env, after=0, limit=1000):
    r = env.client.get('/v1/ledger/entries', headers=_h(env.admin), params={'after_id': after, 'limit': limit})
    assert r.status_code == 200, r.text
    return r.json()


def _count(env):
    return env.client.get('/v1/ledger/head', headers=_h(env.admin)).json()['ledger_count']


def test_requires_authentication(env):
    r = env.client.get('/v1/ledger/head')
    assert r.status_code == 401 and 'Bearer' in r.headers['www-authenticate']


def test_wrong_and_malformed_tokens_rejected(env):
    for token in ('x', 'rfp1.admin-1.bad', 'rfp1..', 'rfp1.nobody.' + 'a' * 43):
        assert env.client.get('/v1/ledger/head', headers=_h(token)).status_code == 401


def test_scope_enforcement(env):
    reader = _mk(env, 'reader-1', ['ledger:read'])
    assert env.client.get('/v1/ledger/head', headers=_h(reader)).status_code == 200
    assert env.client.post('/v1/entries', headers=_h(reader), json={'entry_type': 'x'}).status_code == 403
    assert env.client.post('/v1/anchors', headers=_h(reader)).status_code == 403
    assert env.client.get('/v1/evidence/export', headers=_h(reader)).status_code == 403
    assert env.client.get('/v1/principals', headers=_h(reader)).status_code == 403


def test_append_is_attributed_and_audited(env):
    writer = _mk(env, 'writer-1', ['entries:write'])
    before = _count(env)
    r = env.client.post('/v1/entries', headers=_h(writer), json={'entry_type': 'evt', 'payload': {'n': 1}})
    assert r.status_code == 201
    new = _entries(env, after=before)['entries']
    assert [e['entry_type'] for e in new] == ['audit.api', 'evt']
    import json
    audit = json.loads(new[0]['payload'])
    assert audit['principal'] == 'writer-1' and audit['action'] == 'entries.append'


def test_principal_creation_is_audited(env):
    _mk(env, 'reader-2', ['ledger:read'])
    import json
    created = [json.loads(e['payload']) for e in _entries(env)['entries']
               if e['entry_type'] == 'auth.principal.created']
    assert {'principal': 'reader-2', 'scopes': ['ledger:read'], 'label': 't', 'actor': 'admin-1'} in created


def test_idempotency(env):
    h = {**_h(env.admin), 'Idempotency-Key': 'key-0001-abcd'}
    first = env.client.post('/v1/entries', headers=h, json={'entry_type': 'evt', 'payload': {'n': 1}})
    assert first.status_code == 201
    count = _count(env)
    replay = env.client.post('/v1/entries', headers=h, json={'entry_type': 'evt', 'payload': {'n': 1}})
    assert replay.status_code == 200 and replay.json()['id'] == first.json()['id']
    assert _count(env) == count
    clash = env.client.post('/v1/entries', headers=h, json={'entry_type': 'evt', 'payload': {'n': 2}})
    assert clash.status_code == 409
    bad = env.client.post('/v1/entries', headers={**_h(env.admin), 'Idempotency-Key': 'short'},
                          json={'entry_type': 'evt'})
    assert bad.status_code == 400


def test_revocation_and_last_admin(env):
    token = _mk(env, 'reader-3', ['ledger:read'])
    assert env.client.get('/v1/ledger/head', headers=_h(token)).status_code == 200
    assert env.client.delete('/v1/principals/reader-3', headers=_h(env.admin)).status_code == 200
    assert env.client.get('/v1/ledger/head', headers=_h(token)).status_code == 401
    assert env.client.delete('/v1/principals/reader-3', headers=_h(env.admin)).status_code == 409
    assert env.client.delete('/v1/principals/admin-1', headers=_h(env.admin)).status_code == 409
    assert env.client.delete('/v1/principals/ghost-1', headers=_h(env.admin)).status_code == 404


def test_unknown_scope_rejected(env):
    r = env.client.post('/v1/principals', headers=_h(env.admin), json={'id': 'bad-1', 'scopes': ['root']})
    assert r.status_code == 400


def test_failed_auth_throttle(env):
    for _ in range(10):
        assert env.client.get('/v1/ledger/head', headers=_h('rfp1.admin-1.wrong')).status_code == 401
    assert env.client.get('/v1/ledger/head', headers=_h('rfp1.admin-1.wrong')).status_code == 429
    assert env.client.get('/v1/ledger/head', headers=_h(env.admin)).status_code == 429


def test_secret_never_stored(env):
    secret = env.admin.split('.')[2].encode()
    for path in (rf_core.DATA_DIR).glob('*.db*'):
        assert secret not in path.read_bytes()


def test_pagination(env):
    for n in range(3):
        env.client.post('/v1/entries', headers=_h(env.admin), json={'entry_type': 'evt', 'payload': {'n': n}})
    page = _entries(env, after=0, limit=2)
    assert len(page['entries']) == 2 and page['next_after_id'] == page['entries'][-1]['id']


def test_verify_endpoint(env):
    env.client.post('/v1/anchors', headers=_h(env.admin))
    r = env.client.get('/v1/ledger/verify', headers=_h(env.admin))
    assert r.status_code == 200 and r.json()['ok'] is True


def test_anchor_and_export_verify_independently(env):
    a = env.client.post('/v1/anchors', headers=_h(env.admin))
    assert a.status_code == 201
    anchor = a.json()
    r = env.client.get('/v1/evidence/export', headers=_h(env.admin))
    assert r.status_code == 200 and r.headers['content-type'] == 'application/zip'
    path = env.tmp / 'export.zip'
    path.write_bytes(r.content)
    report = verifier.verify_bundle(str(path), pin_anchors=[(anchor['seq'], anchor['anchor_hash'])])
    assert report['trust_level'] == 'anchor_pinned'


def test_an_export_that_nobody_could_check_says_what_to_do_instead(env, monkeypatch):
    r = env.client.get('/v1/evidence/export', headers=_h(env.admin))
    assert r.status_code == 409 and 'create an anchor first' in r.json()['detail']
    assert env.client.post('/v1/anchors', headers=_h(env.admin)).status_code == 201
    monkeypatch.setattr(rf_api_v1._exporter(), 'MAX_MEMBER_BYTES', 100)
    r = env.client.get('/v1/evidence/export', headers=_h(env.admin))
    assert r.status_code == 507 and 'the most that the independent verifier reads' in r.json()['detail']


@pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA-65')
def test_entry_receipt_endpoint(env, tmp_path):
    reader = _mk(env, 'receipt-reader', ['ledger:read'])
    for n in range(3):
        assert env.client.post('/v1/entries', headers=_h(env.admin),
                               json={'entry_type': 'evt', 'payload': {'n': n}}).status_code == 201
    early = env.client.get('/v1/entries/2/receipt', headers=_h(reader))
    assert early.status_code == 409 and 'create an anchor first' in early.json()['detail']
    anchor = env.client.post('/v1/anchors', headers=_h(env.admin)).json()
    assert anchor['schema'] == 'rf.anchor.v4'
    r = env.client.get('/v1/entries/2/receipt', headers=_h(reader))
    assert r.status_code == 200, r.text
    receipt = r.json()
    assert receipt['schema'] == 'rf.receipt.v1' and receipt['anchor']['seq'] == anchor['seq']
    path = tmp_path / 'api-receipt.json'
    path.write_text(json.dumps(receipt), encoding='utf-8')
    report = verifier.verify_receipt(str(path), pin_anchors=[(anchor['seq'], anchor['anchor_hash'])])
    assert report['trust_level'] == 'anchor_pinned' and report['entry_id'] == 2
    assert env.client.get('/v1/entries/2/receipt', headers=_h(_mk(env, 'no-read', ['entries:write']))
                          ).status_code == 403
    assert env.client.get('/v1/entries/2/receipt').status_code == 401
    assert env.client.get('/v1/entries/0/receipt', headers=_h(reader)).status_code == 422
    assert env.client.get('/v1/entries/2/receipt', headers=_h(reader),
                          params={'anchor_seq': 99}).status_code == 404
    assert env.client.get('/v1/entries/999/receipt', headers=_h(reader)).status_code == 409


def test_anchor_consistency_endpoint(env, tmp_path):
    reader = _mk(env, 'consistency-reader', ['ledger:read'])
    url = '/v1/anchors/1/consistency'
    assert env.client.get(url, headers=_h(reader)).status_code == 404
    anchors = []
    for batch in range(3):
        for n in range(3):
            assert env.client.post('/v1/entries', headers=_h(env.admin), json={
                'entry_type': 'evt', 'payload': {'batch': batch, 'n': n}}).status_code == 201
        anchors.append(env.client.post('/v1/anchors', headers=_h(env.admin)).json())
    assert anchors[0]['schema'] == 'rf.anchor.v4'
    r = env.client.get(url, headers=_h(reader))
    assert r.status_code == 200, r.text
    proof = r.json()
    assert proof['schema'] == 'rf.consistency.v1'
    assert proof['first_anchor'] == anchors[0] and proof['second_anchor'] == anchors[2]
    assert 'batch' not in r.text
    path = tmp_path / 'api-consistency.json'
    path.write_text(json.dumps(proof), encoding='utf-8')
    report = verifier.verify_consistency(
        str(path), pin_anchors=[(anchors[0]['seq'], anchors[0]['anchor_hash'])])
    assert report['trust_level'] == 'anchor_pinned'
    assert report['next_pin'] == f"3:{anchors[2]['anchor_hash']}"
    middle = env.client.get(url, headers=_h(reader), params={'to_seq': 2})
    assert middle.status_code == 200 and middle.json()['second_anchor'] == anchors[1]
    assert env.client.get(url, headers=_h(_mk(env, 'no-read-c', ['entries:write']))).status_code == 403
    assert env.client.get(url).status_code == 401
    assert env.client.get('/v1/anchors/0/consistency', headers=_h(reader)).status_code == 422
    assert env.client.get(url, headers=_h(reader), params={'to_seq': 0}).status_code == 422
    assert env.client.get(url, headers=_h(reader), params={'to_seq': 99}).status_code == 404
    assert env.client.get('/v1/anchors/99/consistency', headers=_h(reader)).status_code == 404
    late = env.client.get('/v1/anchors/3/consistency', headers=_h(reader))
    assert late.status_code == 409 and 'not later' in late.json()['detail']
    (rf_core.DATA_DIR / 'signing_key.pub.pem').write_bytes(
        (rf_core.DATA_DIR / 'signing_key_mldsa65.pub.pem').read_bytes())
    broken = env.client.get(url, headers=_h(reader))
    assert broken.status_code == 500 and 'self-check failed' in broken.json()['detail']


# --- credentials: header parsing, token storage, throttling buckets -------------------

def test_bearer_scheme_is_case_insensitive(env):
    for scheme in ('Bearer', 'bearer', 'BEARER', 'bEaReR'):
        headers = {'Authorization': f'{scheme} {env.admin}'}
        assert env.client.get('/v1/ledger/head', headers=headers).status_code == 200, scheme
    assert env.client.get('/v1/ledger/head', headers={'Authorization': f'Basic {env.admin}'}).status_code == 401
    assert env.client.get('/v1/ledger/head', headers={'Authorization': f'Bearer{env.admin}'}).status_code == 401


def test_credential_parsing():
    assert rf_api_v1.credential(None, ' key ') == 'key'
    assert rf_api_v1.credential('Bearer tok', 'key') == 'key'      # X-API-Key wins
    assert rf_api_v1.credential('Bearer tok', '   ') == 'tok'      # blank X-API-Key is absent
    assert rf_api_v1.credential('  bearer   tok  ', None) == 'tok'
    assert rf_api_v1.credential('Bearer', None) == ''
    assert rf_api_v1.credential('Token tok', None) == ''
    assert rf_api_v1.credential(None, None) == ''


def test_non_ascii_credentials_are_refused_not_crashed(env):
    # Header values are Latin-1 text: one stray byte must give 401, never a 500.
    for raw in (b'Bearer rfp1.admin-1.caf\xe9', b'Bearer \xff\xfe'):
        r = env.client.get('/v1/ledger/head', headers=[(b'Authorization', raw)])
        assert r.status_code == 401, raw


def test_tokens_are_stored_as_salted_pbkdf2(env):
    token = _mk(env, 'stored-1', ['ledger:read'])
    conn = rf_core._connect()
    try:
        stored = conn.execute("SELECT token_hash FROM principals WHERE id = 'stored-1'").fetchone()[0]
    finally:
        conn.close()
    scheme, iterations, salt, digest = stored.split('$')
    assert scheme == 'pbkdf2_sha256' and int(iterations) == rf_auth._PBKDF2_ITERATIONS
    assert len(salt) == 32 and len(digest) == 64 and token.split('.')[2] not in stored
    assert rf_auth.authenticate(token) == {'id': 'stored-1', 'scopes': frozenset({'ledger:read'})}
    assert rf_auth.authenticate(token[:-1] + ('A' if token[-1] != 'A' else 'B')) is None


def test_a_row_is_checked_with_the_iteration_count_it_names(env):
    import hashlib
    import secrets as random_source
    issued = random_source.token_urlsafe(32)  # made at test time: no credential-like literal
    salt = random_source.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', issued.encode(), bytes.fromhex(salt), 1000).hex()
    stored = f'pbkdf2_sha256$1000${salt}${digest}'
    conn = rf_core._connect()
    try:
        conn.execute('INSERT INTO principals (id, scopes, label, token_hash, created_at, revoked_at) '
                     "VALUES ('old-1', ?, '', ?, '2026-01-01T00:00:00.000000Z', NULL)",
                     (json.dumps(['ledger:read']), stored))
    finally:
        conn.close()
    assert rf_auth.authenticate(f'rfp1.old-1.{issued}') == {'id': 'old-1', 'scopes': frozenset({'ledger:read'})}
    assert rf_auth.authenticate(f'rfp1.old-1.{issued[::-1]}') is None


@pytest.mark.parametrize('stored', [
    '', 'sha256', 'sha256$$', 'sha256$zz$' + '0' * 64, 'sha256$' + '0' * 32 + '$short',
    'pbkdf2_sha256$x$' + '00' * 16 + '$' + '0' * 64,
    'pbkdf2_sha256$0$' + '00' * 16 + '$' + '0' * 64,
    'pbkdf2_sha256$99999999999$' + '00' * 16 + '$' + '0' * 64,  # would spin for minutes
    'md5$' + '0' * 32 + '$' + '0' * 64,
])
def test_damaged_stored_hashes_never_match(stored):
    assert rf_auth._token_matches(stored, 'anything') is False


def test_global_ipv6_clients_are_throttled_per_slash_64():
    assert rf_api_v1.client_key('2606:4700:1:2:3:4:5:6') == rf_api_v1.client_key('2606:4700:1:2:ffff::1')
    assert rf_api_v1.client_key('2606:4700:1:2::1') == '2606:4700:1:2::/64'
    assert rf_api_v1.client_key('2606:4700:1:2::1') != rf_api_v1.client_key('2606:4700:1:3::1')
    assert rf_api_v1.client_key('::ffff:192.0.2.7') == '192.0.2.7'
    assert rf_api_v1.client_key('192.0.2.7') == '192.0.2.7'
    assert rf_api_v1.client_key('testclient') == 'testclient'


@pytest.mark.parametrize(('one', 'other'), [
    ('fd7a:115c:a1e0:ab12::1', 'fd7a:115c:a1e0:ab12::2'),   # tailnet peers on Tailscale's former /64
    ('fe80::1', 'fe80::2'),                                 # link-local peers
    ('fd00:1:2:3::1', 'fd00:1:2:3::2'),                     # unique-local
])
def test_local_ipv6_clients_sharing_a_slash_64_are_throttled_one_by_one(one, other):
    assert rf_api_v1.client_key(one) != rf_api_v1.client_key(other)


def test_a_flood_of_new_addresses_does_not_reset_a_throttled_client(monkeypatch):
    monkeypatch.setattr(rf_api_v1, '_FAILURES', {})
    monkeypatch.setattr(rf_api_v1, 'FAIL_TRACKED_MAX', 50)
    for _ in range(rf_api_v1.FAIL_LIMIT):
        rf_api_v1._throttle_fail('198.51.100.1')
    # The throttled client keeps trying (and keeps being refused, so it records no new
    # failure) while failures from 200 fresh addresses overflow the table. Before, the
    # whole table was cleared at that point, and every throttled client started over.
    for n in range(200):
        rf_api_v1._throttle_fail(f'203.0.{n // 250}.{n % 250}')
        if n % 20 == 0:
            with pytest.raises(rf_api_v1.HTTPException):
                rf_api_v1._throttle_check('198.51.100.1')
    assert len(rf_api_v1._FAILURES) <= 50
    with pytest.raises(rf_api_v1.HTTPException) as caught:
        rf_api_v1._throttle_check('198.51.100.1')
    assert caught.value.status_code == 429


def test_throttle_forgets_clients_once_their_window_passes(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(rf_api_v1.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(rf_api_v1, '_FAILURES', {})
    for _ in range(rf_api_v1.FAIL_LIMIT):
        rf_api_v1._throttle_fail('192.0.2.1')
    with pytest.raises(rf_api_v1.HTTPException):
        rf_api_v1._throttle_check('192.0.2.1')
    clock[0] += rf_api_v1.FAIL_WINDOW
    rf_api_v1._throttle_check('192.0.2.1')
    assert '192.0.2.1' not in rf_api_v1._FAILURES
