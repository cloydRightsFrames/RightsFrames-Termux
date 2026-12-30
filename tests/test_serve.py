"""core/serve.py: the server program itself, over real connections."""
import contextlib
import datetime as dt
import http.client
import ipaddress
import json
import logging
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip('uvicorn')
import uvicorn  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import core.app as appmod  # noqa: E402
from core import ready, rf_api_v1, rf_auth, rf_core, serve  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def node(tmp_path, monkeypatch):
    base = tmp_path / 'data'
    base.mkdir()
    for name, leaf in (('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'),
                       ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'), ('KEY_ID_PATH', 'signing_key.id'),
                       ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, base / leaf)
    monkeypatch.setattr(rf_core, 'DATA_DIR', base)
    rf_api_v1._FAILURES.clear()
    # The settings of the logs belong to the whole process.
    root = logging.getLogger()
    before = root.handlers[:], root.level
    yield base
    root.handlers[:], level = before
    root.setLevel(level)


@contextlib.contextmanager
def _serving(**settings):
    """The server with these settings, on a free port of this machine."""
    with contextlib.closing(socket.create_server(('127.0.0.1', 0))) as free:
        port = free.getsockname()[1]
    server = uvicorn.Server(serve.configuration({'RF_PORT': str(port), **settings}))
    thread = threading.Thread(target=server.run)
    thread.start()
    try:
        deadline = time.monotonic() + 30
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.01)
        yield port
    finally:
        server.should_exit = True
        thread.join(30)
        assert not thread.is_alive()


def _get(port, path, headers=None, context=None, source=None):
    kind = http.client.HTTPConnection if context is None else http.client.HTTPSConnection
    more = {} if context is None else {'context': context}
    with contextlib.closing(kind('127.0.0.1', port, timeout=30, source_address=source, **more)) as connection:
        connection.request('GET', path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read()


def _answer(connection):
    """One answer of /livez, however the network cuts it up."""
    connection.settimeout(30)
    received = b''
    while not received.endswith(b'}'):
        received += connection.recv(65536)
    return received


def _until_closed(connection, seconds):
    """How long it takes until the server closes a connection; None if it does not in that time."""
    began = time.monotonic()
    connection.settimeout(seconds)
    try:
        while connection.recv(65536):
            pass
    except TimeoutError:
        return None
    except ConnectionError:
        pass
    return time.monotonic() - began


# --- slow and silent clients ---

@pytest.fixture()
def patience(monkeypatch):
    monkeypatch.setattr(serve.Patience, 'HEAD_SECONDS', 0.3)


@pytest.mark.parametrize('begun', [b'', b'GET /livez HTTP/1.1\r\nHost: localhost\r\nX-Slow: '])
def test_a_client_that_never_finishes_its_question_is_cut_off(patience, begun):
    with _serving() as port, contextlib.closing(socket.create_connection(('127.0.0.1', port))) as connection:
        connection.sendall(begun)
        assert _until_closed(connection, 10) is not None
        assert _get(port, '/livez', {'Host': 'localhost'})[0] == 200


def test_drops_do_not_buy_more_time(patience):
    """One byte now and then keeps a plain idle timeout from ever running out."""
    with _serving() as port, contextlib.closing(socket.create_connection(('127.0.0.1', port))) as connection:
        connection.sendall(b'GET /livez HTTP/1.1\r\nX-Slow: ')
        began = time.monotonic()
        with pytest.raises(ConnectionError):
            while time.monotonic() < began + 10:
                connection.sendall(b'a')
                time.sleep(0.05)
        assert time.monotonic() - began < 5


def test_an_idle_connection_that_asked_before_stays_open_and_half_a_question_after_it_does_not(patience):
    ask = b'GET /livez HTTP/1.1\r\nHost: localhost\r\n\r\n'
    with _serving() as port, contextlib.closing(socket.create_connection(('127.0.0.1', port))) as connection:
        for _ in range(2):
            connection.sendall(ask)
            assert _answer(connection).startswith(b'HTTP/1.1 200')
            time.sleep(1.0)  # longer than HEAD_SECONDS, much shorter than KEEP_ALIVE_SECONDS
        connection.sendall(ask[:20])
        assert _until_closed(connection, 10) is not None


def test_an_answer_that_takes_long_is_not_cut_off(patience, monkeypatch):
    checker = rf_api_v1.rf_checker.Checker(lambda: time.sleep(1.2) or rf_core.health())
    monkeypatch.setattr(rf_api_v1, 'CHECKER', checker)
    monkeypatch.setattr(appmod, 'HEALTH_WAIT_SECONDS', 30)
    with _serving() as port:
        status, _, body = _get(port, '/health', {'Host': 'localhost'})
    assert (status, json.loads(body)['status']) == (200, 'ok')


def test_a_body_that_does_not_arrive_is_408_and_the_connection_ends(monkeypatch):
    monkeypatch.setattr(appmod, 'BODY_SECONDS', 0.3)
    token = rf_auth.create_principal('writer', ['entries:write'], 't', 't')
    with _serving() as port, contextlib.closing(socket.create_connection(('127.0.0.1', port))) as connection:
        connection.sendall(b'POST /v1/entries HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n'
                           b'Content-Length: 1000\r\nAuthorization: Bearer ' + token.encode() + b'\r\n\r\n{"entry')
        connection.settimeout(10)
        answer = connection.recv(65536)
        assert answer.startswith(b'HTTP/1.1 408') and b'did not arrive in time' in answer + connection.recv(65536)
        assert _until_closed(connection, 10) is not None


def test_a_client_that_does_not_read_its_bundle_is_let_go(monkeypatch):
    """It would otherwise keep one of the few places for exports for ever."""
    monkeypatch.setattr(rf_api_v1, 'SEND_SECONDS', 0.3)
    token = rf_auth.create_principal('auditor', ['evidence:export'], 't', 't')
    noise = [rf_core.checked_entry('evt', {'pad': os.urandom(120_000).hex()}) for _ in range(60)]
    with rf_core.write_transaction() as conn:
        for append in noise:
            append(conn)
    rf_core.create_anchor()
    with _serving() as port, contextlib.closing(socket.socket()) as connection:
        connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        connection.connect(('127.0.0.1', port))
        connection.sendall(b'GET /v1/evidence/export HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer '
                           + token.encode() + b'\r\n\r\n')
        assert connection.recv(1000).startswith(b'HTTP/1.1 200')
        deadline = time.monotonic() + 20
        while rf_api_v1.EXPORTS._inside and time.monotonic() < deadline:
            time.sleep(0.05)
        assert rf_api_v1.EXPORTS._inside == 0


def test_more_connections_than_allowed_get_503():
    with _serving(RF_MAX_CONNECTIONS='3') as port, contextlib.ExitStack() as stack:
        for _ in range(3):
            stack.enter_context(contextlib.closing(socket.create_connection(('127.0.0.1', port))))
        deadline = time.monotonic() + 10
        while _get(port, '/livez', {'Host': 'localhost'})[0] != 503:
            assert time.monotonic() < deadline


# --- TLS ---

def _authority(tmp_path):
    """An authority, and a function that has it sign a certificate for a name."""
    now = dt.datetime.now(dt.timezone.utc)

    def certificate(name, issuer_name, signer, key, is_ca, addresses=()):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name or subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False))
        if is_ca:
            builder = builder.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                                            critical=True)
        if addresses:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(address)) for address in addresses]), critical=False)
        return builder.sign(signer, hashes.SHA256())

    def pem(path, *things):
        path.write_bytes(b''.join(
            thing.public_bytes(serialization.Encoding.PEM) if isinstance(thing, x509.Certificate) else
            thing.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()) for thing in things))
        return str(path)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = certificate('test authority', None, ca_key, ca_key, True)

    def issue(name, *addresses):
        key = ec.generate_private_key(ec.SECP256R1())
        signed = certificate(name, ca.subject, ca_key, key, False, addresses)
        return pem(tmp_path / f'{name}.crt', signed), pem(tmp_path / f'{name}.key', key)

    return pem(tmp_path / 'ca.crt', ca), issue


def test_https_with_tls_12_or_later(tmp_path):
    ca, issue = _authority(tmp_path)
    certificate, key = issue('server', '127.0.0.1')
    with _serving(RF_TLS_CERT_FILE=certificate, RF_TLS_KEY_FILE=key) as port:
        context = ssl.create_default_context(cafile=ca)
        assert _get(port, '/livez', {'Host': 'localhost'}, context)[0] == 200
        with pytest.raises(ssl.SSLCertVerificationError):
            _get(port, '/livez', {'Host': 'localhost'}, ssl.create_default_context())
        with contextlib.closing(http.client.HTTPConnection('127.0.0.1', port, timeout=30)) as plain:
            plain.request('GET', '/livez')
            with pytest.raises((ConnectionError, http.client.HTTPException)):
                plain.getresponse()
    config = serve.configuration({'RF_TLS_CERT_FILE': certificate, 'RF_TLS_KEY_FILE': key})
    config.load()
    assert config.ssl.minimum_version == ssl.TLSVersion.TLSv1_2


def test_only_clients_with_a_certificate_of_the_named_authority(tmp_path):
    ca, issue = _authority(tmp_path)
    certificate, key = issue('server', '127.0.0.1')
    settings = {'RF_TLS_CERT_FILE': certificate, 'RF_TLS_KEY_FILE': key, 'RF_TLS_CLIENT_CA_FILE': ca}
    with _serving(**settings) as port:
        known = ssl.create_default_context(cafile=ca)
        known.load_cert_chain(*issue('client'))
        assert _get(port, '/livez', {'Host': 'localhost'}, known)[0] == 200
        with pytest.raises((ssl.SSLError, ConnectionError, http.client.HTTPException)):
            _get(port, '/livez', {'Host': 'localhost'}, ssl.create_default_context(cafile=ca))


# --- the health check of a container ---

def test_ready_finds_the_server_by_its_settings(tmp_path):
    ca, issue = _authority(tmp_path)
    certificate, key = issue('server')
    tls = {'RF_TLS_CERT_FILE': certificate, 'RF_TLS_KEY_FILE': key}
    for settings in ({}, {'RF_HOST': '0.0.0.0'}, tls, {**tls, 'RF_TLS_CLIENT_CA_FILE': ca}):
        with _serving(**settings) as port:
            asked = {'RF_PORT': str(port), **settings}
            assert ready.problem(asked) is None, settings
            if settings is tls:
                other = issue('impostor')[0]
                assert 'CERTIFICATE_VERIFY_FAILED' in ready.problem({**asked, 'RF_TLS_CERT_FILE': other})
        assert 'refused' in ready.problem(asked), settings


@pytest.mark.parametrize('allowed, name', [
    ('', 'localhost'), ('api.example.com, localhost', 'api.example.com'), ('*.example.com', 'probe.example.com'),
    ('*', 'localhost')])
def test_ready_asks_under_a_name_that_is_let_in(allowed, name):
    """With RF_ALLOWED_HOSTS set to a domain alone, a probe for 127.0.0.1 would get 400 for ever."""
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    from starlette.responses import PlainTextResponse
    from starlette.testclient import TestClient

    assert ready._name(allowed) == name
    hosts = [host.strip() for host in (allowed or '127.0.0.1,localhost').split(',')]
    client = TestClient(TrustedHostMiddleware(PlainTextResponse('in'), allowed_hosts=hosts))
    assert client.get('/', headers={'Host': name}).status_code == 200


def test_ready_as_a_program(monkeypatch):
    def run(port):
        return subprocess.run([sys.executable, '-m', 'core.ready'], cwd=ROOT, capture_output=True, text=True,
                              env={**os.environ, 'RF_PORT': str(port)}, timeout=60)

    with _serving() as port:
        done = run(port)
        assert (done.returncode, done.stdout, done.stderr) == (0, '', '')
        monkeypatch.setattr(appmod, 'MIN_FREE_BYTES', 2 ** 80)
        done = run(port)
        assert done.returncode == 1 and 'not ready: 503' in done.stderr and 'disk' in done.stderr


# --- proxies ---

def _failures(port, forwarded):
    headers = {'Host': 'localhost', 'Authorization': 'Bearer wrong', 'X-Forwarded-For': forwarded}
    return _get(port, '/v1/ledger/head', headers)[0]


def test_a_client_cannot_choose_its_own_address():
    """Otherwise every guess could come from a new address, and none would ever be throttled."""
    with _serving() as port:
        assert [_failures(port, f'198.51.100.{n}') for n in range(11)] == [401] * 10 + [429]


def test_behind_a_named_proxy_each_client_is_throttled_for_itself():
    with _serving(RF_TRUSTED_PROXIES='127.0.0.0/8, ::1') as port:
        assert [_failures(port, '198.51.100.1') for _ in range(11)] == [401] * 10 + [429]
        assert _failures(port, '198.51.100.2') == 401
        # What a client itself wrote into the header before the proxy added to it does not count.
        assert _failures(port, '198.51.100.3, 198.51.100.1') == 429


# --- the log ---

def test_the_json_log_has_one_line_for_each_request(capsys):
    with _serving(RF_LOG='json') as port:
        _get(port, '/livez', {'Host': 'localhost', 'X-Request-ID': 'number-1'})
        _get(port, '/nothing-here?secret=1', {'Host': 'localhost', 'X-Request-ID': 'number-2'})
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    asked = [line for line in lines if line['logger'] == 'rightsframes.access']
    assert [(line['request_id'], line['route'], line['status'], line['client']) for line in asked] == [
        ('number-1', '/livez', 200, '127.0.0.1'), ('number-2', 'none', 404, '127.0.0.1')]
    assert all('secret' not in json.dumps(line) for line in lines)


def test_the_plain_log_is_silent_about_what_works(capfd):
    with _serving() as port:
        _get(port, '/livez', {'Host': 'localhost'})
    assert capfd.readouterr() == ('', '')


# --- settings ---

@pytest.mark.parametrize('settings, name', [
    ({'RF_PORT': '0'}, 'RF_PORT'), ({'RF_PORT': '65536'}, 'RF_PORT'), ({'RF_PORT': 'http'}, 'RF_PORT'),
    ({'RF_MAX_CONNECTIONS': '-1'}, 'RF_MAX_CONNECTIONS'), ({'RF_LOG': 'xml'}, 'RF_LOG'),
    ({'RF_TRUSTED_PROXIES': '10.0.0.1, proxy.example'}, 'RF_TRUSTED_PROXIES'),
    ({'RF_TRUSTED_PROXIES': '10.0.0.1/8'}, 'RF_TRUSTED_PROXIES'), ({'RF_TRUSTED_PROXIES': '*'}, 'RF_TRUSTED_PROXIES'),
    ({'RF_TLS_CERT_FILE': '/not/there'}, 'RF_TLS_CERT_FILE'),
    ({'RF_TLS_CERT_FILE': __file__}, 'RF_TLS_KEY_FILE'), ({'RF_TLS_KEY_FILE': __file__}, 'RF_TLS_CERT_FILE'),
    ({'RF_TLS_CLIENT_CA_FILE': __file__}, 'RF_TLS_CLIENT_CA_FILE'),
])
def test_a_setting_that_cannot_be_used_is_named_and_nothing_starts(settings, name, monkeypatch, capsys):
    with pytest.raises(serve.SettingError, match=name):
        serve.configuration(settings)
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(serve.uvicorn, 'Server', lambda _config: pytest.fail('started'))
    assert serve.main() == 2
    assert name in capsys.readouterr().err


@pytest.mark.parametrize('settings, warned', [
    ({}, False), ({'RF_HOST': '::1'}, False), ({'RF_HOST': 'localhost'}, False), ({'RF_HOST': '0.0.0.0'}, True),
    ({'RF_HOST': '0.0.0.0', 'RF_TRUSTED_PROXIES': '10.0.0.1'}, False),
])
def test_plain_http_for_everybody_is_warned_about(settings, warned, capfd):
    serve.configuration(settings)
    assert ('serving plain HTTP' in capfd.readouterr().err) == warned


@pytest.mark.parametrize('directory, module', [(ROOT, 'core.serve'), (ROOT / 'core', 'serve')])
def test_the_program_says_what_it_is_and_refuses_a_bad_setting(directory, module):
    done = subprocess.run([sys.executable, '-m', module], cwd=directory, env={**os.environ, 'RF_PORT': 'x'},
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 2 and done.stderr == 'core.serve: RF_PORT must be a number from 1 to 65535\n'


def test_a_port_that_is_taken_is_a_failure_that_the_caller_sees():
    with contextlib.closing(socket.create_server(('127.0.0.1', 0))) as taken:
        env = {**os.environ, 'RF_PORT': str(taken.getsockname()[1]), 'RF_DATA_DIR': str(rf_core.DATA_DIR)}
        done = subprocess.run([sys.executable, '-m', 'core.serve'], cwd=ROOT, env=env, capture_output=True,
                              text=True, timeout=60)
    assert done.returncode != 0 and 'address' in done.stderr.lower()
