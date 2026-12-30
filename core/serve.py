"""Starts the API with limits that suit a server: python -m core.serve

Settings are environment variables, checked before anything starts:

  RF_HOST, RF_PORT        where to listen (127.0.0.1 and 8000)
  RF_TLS_CERT_FILE, RF_TLS_KEY_FILE
                          serve HTTPS (TLS 1.2 or later) with this certificate chain and key (PEM)
  RF_TLS_CLIENT_CA_FILE   accept only clients with a certificate from this authority
  RF_TRUSTED_PROXIES      addresses or networks, by comma, whose X-Forwarded-For is believed.
                          Behind a proxy that is not named here, all clients look like one, and
                          the failures of one throttle all
  RF_MAX_CONNECTIONS      connections at a time (512); the next ones get 503
  RF_SIGNING              off: never open a signing key. For a server beside an operator
                          (core/operate.py), which alone has the passphrase and makes the anchors
  RF_LOG                  text: warnings and errors in words (the default). json: one JSON object
                          a line, one for each request among them

core/app.py, core/rf_core.py and docs/OPERATIONS.md name the others. One process serves one data
directory: a second one beside it would throttle and count for itself.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import ssl
import sys
from collections.abc import Mapping
from typing import Any

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

if __package__:
    from . import rf_telemetry
else:
    import rf_telemetry

LOG = logging.getLogger('rightsframes.core')
# Longer than the 60 seconds for which nginx and the load balancers of the large clouds keep an
# idle connection, so that they never send a request into one that this side is closing.
KEEP_ALIVE_SECONDS = 75
# `docker stop` and systemd ask first and end the process after 10 seconds or more.
SHUTDOWN_SECONDS = 8


class SettingError(ValueError):
    """A setting that cannot be used. Its text names the variable."""


class Patience(H11Protocol):
    """Closes a connection on which a client keeps the server waiting for the head of a request
    (never sent, or in drops). The body has a limit of its own (core/app.py)."""

    HEAD_SECONDS = 20.0  # and at most twice that

    def connection_made(self, transport: Any) -> None:
        super().connection_made(transport)
        self._timer = self.loop.call_later(self.HEAD_SECONDS, self._look, None)

    def connection_lost(self, exc: Exception | None) -> None:
        self._timer.cancel()
        super().connection_lost(exc)

    def _look(self, seen: Any) -> None:
        between = self.cycle is None or self.cycle.response_complete
        begun = self.cycle is None or bool(self.conn.trailing_data[0])
        if between and begun and self.cycle is seen:
            self.transport.close()
        else:
            self._timer = self.loop.call_later(self.HEAD_SECONDS, self._look, self.cycle)


def _number(env: Mapping[str, str], name: str, default: int, most: int) -> int:
    raw = env.get(name, '').strip()
    if not raw:
        return default
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= most:
        raise SettingError(f'{name} must be a number from 1 to {most}')
    return int(raw)


def _file(env: Mapping[str, str], name: str) -> str | None:
    path = env.get(name, '').strip()
    if not path:
        return None
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        raise SettingError(f'{name}: {path} is not a file that this user can read')
    return path


def _proxies(env: Mapping[str, str]) -> list[str]:
    proxies = [part.strip() for part in env.get('RF_TRUSTED_PROXIES', '').split(',') if part.strip()]
    for proxy in proxies:
        try:
            ipaddress.ip_network(proxy)
        except ValueError:
            raise SettingError(f'RF_TRUSTED_PROXIES: {proxy} is not an address or a network') from None
    return proxies


def configuration(env: Mapping[str, str]) -> uvicorn.Config:
    """The server that these settings describe. Raises SettingError if one cannot be used."""
    host = env.get('RF_HOST', '').strip() or '127.0.0.1'
    certificate, key = _file(env, 'RF_TLS_CERT_FILE'), _file(env, 'RF_TLS_KEY_FILE')
    clients, proxies = _file(env, 'RF_TLS_CLIENT_CA_FILE'), _proxies(env)
    if (certificate is None) != (key is None):
        raise SettingError('RF_TLS_CERT_FILE and RF_TLS_KEY_FILE belong together')
    if clients and not certificate:
        raise SettingError('RF_TLS_CLIENT_CA_FILE needs RF_TLS_CERT_FILE and RF_TLS_KEY_FILE')
    if env.get('RF_SIGNING', '').strip().lower() not in ('', 'on', 'off'):
        raise SettingError('RF_SIGNING must be on or off')
    log = env.get('RF_LOG', '').strip().lower() or 'text'
    if log not in rf_telemetry.LOG_FORMS:
        raise SettingError(f'RF_LOG must be {" or ".join(rf_telemetry.LOG_FORMS)}')
    config = uvicorn.Config(
        'core.app:app' if __package__ else 'app:app',
        host=host,
        port=_number(env, 'RF_PORT', 8000, 65535),
        http=Patience,
        ws='none',
        lifespan='on',
        log_config=None,
        access_log=False,
        server_header=False,
        proxy_headers=bool(proxies),
        forwarded_allow_ips=proxies,
        limit_concurrency=_number(env, 'RF_MAX_CONNECTIONS', 512, 100_000),
        timeout_keep_alive=KEEP_ALIVE_SECONDS,
        timeout_graceful_shutdown=SHUTDOWN_SECONDS,
        ssl_certfile=certificate,
        ssl_keyfile=key,
        ssl_ca_certs=clients,
        ssl_cert_reqs=ssl.CERT_REQUIRED if clients else ssl.CERT_NONE,
        ssl_context_factory=_tls if certificate else None,
    )
    rf_telemetry.set_up_logs(log)
    if not certificate and not proxies and not _is_loopback(host):
        LOG.warning('serving plain HTTP on %s: tokens cross the network readable unless a TLS proxy is in '
                    'front (name it in RF_TRUSTED_PROXIES), or set RF_TLS_CERT_FILE and RF_TLS_KEY_FILE', host)
    return config


def _tls(_config: uvicorn.Config, default: Any) -> ssl.SSLContext:
    context = default()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == 'localhost'


def main() -> int:
    try:
        config = configuration(os.environ)
    except SettingError as exc:
        print(f'core.serve: {exc}', file=sys.stderr)
        return 2
    server = uvicorn.Server(config)
    server.run()
    return 0 if server.started else 3


if __name__ == '__main__':
    raise SystemExit(main())
