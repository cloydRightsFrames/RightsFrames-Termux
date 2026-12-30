"""core/operate.py against the servers of others that a company has: git, SFTP and S3.

tests/test_operate.py publishes to a repository in a folder. Here the record goes to git's own server
program behind TLS and a token, and to OpenSSH, and the copies and backups go with the real rclone to
OpenSSH and to versitygw, an S3 server.
"""
from __future__ import annotations

import base64
import http.server
import ipaddress
import os
import shutil
import ssl
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'core'), str(Path(__file__).resolve().parent)]
import operate  # noqa: E402
import tsa_stub  # noqa: E402
from outside_programs import find, needs  # noqa: E402
from test_operate import DAY, HOUR, git, server  # noqa: E402, F401
from test_outside_backups import S3, SFTP, OpenSSH, Versity  # noqa: E402

pytestmark = needs('git')
TOKEN = 'a-token-that-nobody-may-see'


class GitOverHttps:
    """git http-backend, git's own server program, behind TLS and a user name with a password."""

    def __init__(self, tmp: Path) -> None:
        self.root, self.logins = tmp / 'repositories', []
        self.bare = self.root / 'record.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(self.bare)], check=True)
        authority, key = tsa_stub.new_key('ec'), tsa_stub.new_key('ec')
        root = tsa_stub.certificate('A company', authority, None, None, ca=True)
        address = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))])
        own = tsa_stub.certificate('git server', key, root, authority, ca=False, extra=[(address, False)],
                                   eku=[ExtendedKeyUsageOID.SERVER_AUTH], eku_critical=False)
        self.trusted = tmp / 'root.pem'
        self.trusted.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        both = tmp / 'server.pem'
        both.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()) + own.public_bytes(serialization.Encoding.PEM))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(both)

    @contextmanager
    def running(self):
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def _body(self) -> bytes:
                if self.headers.get('Transfer-Encoding') != 'chunked':
                    return self.rfile.read(int(self.headers.get('Content-Length') or 0))
                body = b''
                while size := int(self.rfile.readline(), 16):
                    body += self.rfile.read(size)
                    self.rfile.readline()
                self.rfile.readline()
                return body

            def _answer(self) -> None:
                body = self._body()
                login = self.headers.get('Authorization', '')
                outer.logins.append(login)
                if login.partition(' ')[2] != base64.b64encode(f'git:{TOKEN}'.encode()).decode():
                    self.send_response(401)
                    self.send_header('WWW-Authenticate', 'Basic realm="git"')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                path, _, query = self.path.partition('?')
                done = subprocess.run(['git', 'http-backend'], input=body, capture_output=True, check=True, env={
                    **os.environ, 'GIT_PROJECT_ROOT': str(outer.root), 'GIT_HTTP_EXPORT_ALL': '1', 'PATH_INFO': path,
                    'QUERY_STRING': query, 'REQUEST_METHOD': self.command, 'REMOTE_USER': 'git',
                    'CONTENT_TYPE': self.headers.get('Content-Type', ''), 'CONTENT_LENGTH': str(len(body)),
                    'HTTP_CONTENT_ENCODING': self.headers.get('Content-Encoding', ''),
                    'GIT_PROTOCOL': self.headers.get('Git-Protocol', '')})
                head, _, reply = done.stdout.partition(b'\r\n\r\n')
                fields = [line.split(': ', 1) for line in head.decode().split('\r\n')]
                self.send_response(next((int(value.split()[0]) for name, value in fields if name == 'Status'), 200))
                for name, value in fields:
                    if name != 'Status':
                        self.send_header(name, value)
                self.send_header('Content-Length', str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            do_GET = do_POST = _answer  # noqa: N815 (http.server naming)

            def log_message(self, *args) -> None:
                pass

        served = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        served.socket = self.context.wrap_socket(served.socket, server_side=True)
        threading.Thread(target=served.serve_forever, daemon=True).start()
        self.url = f'https://127.0.0.1:{served.server_address[1]}/record.git'
        try:
            yield
        finally:
            served.shutdown()
            served.server_close()


def test_the_record_goes_to_a_git_server_with_https_and_a_token(server, monkeypatch):  # noqa: F811
    there = GitOverHttps(server.tmp)
    server.bare = there.bare
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    monkeypatch.setenv('GIT_SSL_CAINFO', str(there.trusted))
    token = server.tmp / 'token'
    token.write_text(TOKEN + '\n')
    with there.running():
        server.write()
        assert server.round(RF_PUBLISH_TO=there.url, RF_PUBLISH_TOKEN_FILE=str(token)) == 0, server.said
        server.write()
        assert server.round(DAY) == 0 and server.pins() == [1, 2], server.said
        assert server.buyer_check()[0] == 0

        token.write_text('expired')
        server.write()
        assert server.round(DAY) == 5 and server.pins() == [1, 2]
        assert 'Authentication failed' in server.problems['publish'], server.problems
        token.write_text(TOKEN)
        stranger = server.tmp / 'stranger.pem'
        stranger.write_bytes(tsa_stub.StubTSA(name='Somebody else').roots_pem())
        monkeypatch.setenv('GIT_SSL_CAINFO', str(stranger))
        assert server.round(HOUR) == 5 and 'certificate' in server.problems['publish'], server.problems
        monkeypatch.setenv('GIT_SSL_CAINFO', str(there.trusted))
        assert server.round(HOUR) == 0 and server.pins() == [1, 2, 3], server.said
    # The token went to that server alone, and the node keeps it nowhere.
    assert server.said and not any(TOKEN.encode() in path.read_bytes() for path in server.data.rglob('*') if path.is_file())


@needs('ssh', 'sshd')
def test_the_record_goes_to_a_git_server_with_ssh(server):  # noqa: F811
    there = OpenSSH(server.tmp)
    subprocess.run(['git', 'init', '-q', '--bare', str(server.bare)], check=True)
    known, key = there.remote['known_hosts_file'], there.remote['key_file']
    stranger = there.refused['key_file']
    with there.running():
        server.write()
        url = f'ssh://{there.remote["user"]}@127.0.0.1:{there.port}{server.bare}'
        assert server.round(RF_PUBLISH_TO=url, RF_PUBLISH_KEY_FILE=str(key), RF_PUBLISH_KNOWN_HOSTS=str(known)) == 0, server.said
        assert server.pins() == [1]
        server.write()
        assert server.round(DAY, RF_PUBLISH_KEY_FILE=str(stranger)) == 5
        assert 'Permission denied' in server.problems['publish'], server.problems
        # Somebody else in the place of the server gets nothing.
        other = server.tmp / 'other_hosts'
        other.write_text(f'[127.0.0.1]:{there.port} ' + there.key('other')[1] + '\n')
        assert server.round(HOUR, RF_PUBLISH_KEY_FILE=str(key), RF_PUBLISH_KNOWN_HOSTS=str(other)) == 5
        assert 'Host key verification failed' in server.problems['publish'], server.problems
        assert server.pins() == [1]
        assert server.round(HOUR, RF_PUBLISH_KNOWN_HOSTS=str(known)) == 0 and server.pins() == [1, 2], server.said


@pytest.mark.parametrize('kind', [pytest.param(OpenSSH, marks=SFTP), pytest.param(Versity, marks=S3)])
def test_copies_and_backups_go_to_storage_of_others_and_the_node_comes_back_from_there(server, kind, monkeypatch,  # noqa: F811
                                                                                       capsys):
    there = kind(server.tmp)
    tools = server.tmp / 'tools'
    tools.mkdir()
    (tools / 'rclone').symlink_to(find('rclone'))
    monkeypatch.setenv('PATH', f'{tools}:{os.environ["PATH"]}')
    conf = server.tmp / 'rclone.conf'
    conf.write_text(f'[{there.target.partition(":")[0]}]\n' + ''.join(f'{k} = {v}\n' for k, v in there.remote.items()))
    monkeypatch.setenv('RCLONE_CONFIG', str(conf))
    record, backups = f'{there.target}/record', f'{there.target}/node'
    with there.running():
        for _ in range(2):
            server.write()
            assert server.round(DAY, RF_PUBLISH_COPIES=record, RF_BACKUP_TO=backups) == 0, server.said
        kept = {path.relative_to(there.folder / 'record').as_posix(): path.read_bytes()
                for path in (there.folder / 'record').rglob('*') if path.is_file()}
        assert set(kept) == server.published() and len(kept) == 3
        assert all(data.decode().strip() == git(server.bare, 'show', f'rf-node-pins:{name}') for name, data in kept.items())
        assert len(list((there.folder / 'node').glob('*.rfb'))) == 2
        types = server.types()
        shutil.rmtree(server.data)
        assert operate.restore(server.settings(), backups) == 0, capsys.readouterr().out
        assert server.types() == types[:len(server.types())] and server.anchors() == 2
        server.write()
        assert server.round(DAY) == 0 and server.pins() == [1, 2, 3], server.said
