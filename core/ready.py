"""Asks the server on this machine whether it is ready: python -m core.ready

Exit 0 if it is, else 1 and why. For the health check of a container or a service manager. It
reads the settings of core/serve.py, so that it finds the server on its own port, over TLS and
under a name that RF_ALLOWED_HOSTS lets in. Nothing but the standard library, to be quick.
"""
from __future__ import annotations

import http.client
import os
import ssl
import sys
from collections.abc import Mapping

SECONDS = 4.0


def _address(host: str) -> str:
    """Where to reach on this machine a server that listens on `host`."""
    return {'': '127.0.0.1', '0.0.0.0': '127.0.0.1', '::': '::1'}.get(host, host)  # nosec B104


def _name(allowed: str) -> str:
    """A name that the server answers to."""
    first = next((name.strip() for name in allowed.split(',') if name.strip()), 'localhost')
    return 'localhost' if first == '*' else first.replace('*', 'probe', 1)


def _tls(certificate: str) -> ssl.SSLContext:
    """Trusts the certificate that the server is to have, whoever signed it, and no other. Its
    name is that of the server in the network, not 127.0.0.1, and does not matter here."""
    context = ssl.create_default_context(cafile=certificate)
    context.check_hostname = False
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return context


def problem(env: Mapping[str, str]) -> str | None:
    """Why the server is not ready, or None if it is."""
    address = _address(env.get('RF_HOST', '').strip())
    port = int(env.get('RF_PORT', '').strip() or 8000)
    certificate = env.get('RF_TLS_CERT_FILE', '').strip()
    if certificate:
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            address, port, timeout=SECONDS, context=_tls(certificate))
    else:
        connection = http.client.HTTPConnection(address, port, timeout=SECONDS)
    try:
        connection.connect()
        if certificate and env.get('RF_TLS_CLIENT_CA_FILE', '').strip():
            return None  # it has shown its certificate; the rest is for clients that have one too
        connection.request('GET', '/readyz', headers={'Host': _name(env.get('RF_ALLOWED_HOSTS', ''))})
        response = connection.getresponse()
        answer = response.read(1000).decode('utf-8', 'replace')
        return None if response.status == 200 else f'{response.status} {answer}'
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return f'{type(exc).__name__}: {exc}'
    finally:
        connection.close()


if __name__ == '__main__':
    found = problem(os.environ)
    if found is not None:
        print(f'not ready: {found}', file=sys.stderr)
        raise SystemExit(1)
