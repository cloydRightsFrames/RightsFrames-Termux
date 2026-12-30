"""A git server for tests: git's own server program behind TLS and a user name with a token.

It belongs to nobody in RightsFrames' world: a company authority of its own signed its certificate,
and a node that does not trust that one, or has another token, gets nothing.
"""
from __future__ import annotations

import base64
import http.server
import ipaddress
import os
import ssl
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import tsa_stub
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

TOKEN = 'a-token-that-nobody-may-see'


class GitOverHttps:
    """git http-backend at one address of this machine."""

    def __init__(self, tmp: Path, address: str = '127.0.0.1') -> None:
        self.root, self.address = tmp / 'repositories', address
        self.logins: list[str] = []
        self.bare = self.root / 'record.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(self.bare)], check=True)
        authority, key = tsa_stub.new_key('ec'), tsa_stub.new_key('ec')
        root = tsa_stub.certificate('A company', authority, None, None, ca=True)
        name = x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))])
        own = tsa_stub.certificate('git server', key, root, authority, ca=False, extra=[(name, False)],
                                   eku=[ExtendedKeyUsageOID.SERVER_AUTH], eku_critical=False)
        self.trusted = tmp / 'root.pem'
        self.trusted.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        both = tmp / 'server.pem'
        both.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()) + own.public_bytes(serialization.Encoding.PEM))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(both)

    @contextmanager
    def running(self) -> Iterator[None]:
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

        served = http.server.ThreadingHTTPServer((self.address, 0), Handler)
        served.socket = self.context.wrap_socket(served.socket, server_side=True)
        threading.Thread(target=served.serve_forever, daemon=True).start()
        self.url = f'https://{self.address}:{served.server_address[1]}/record.git'
        try:
            yield
        finally:
            served.shutdown()
            served.server_close()
