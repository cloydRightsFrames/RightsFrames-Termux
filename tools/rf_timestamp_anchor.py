#!/usr/bin/env python3
"""Get independent RFC 3161 time-stamps for pinned anchors.

For each pin that has no published time-stamp yet, asks every configured
time-stamping authority (TSA) to time-stamp the pin's anchor hash, verifies each
answer with the independent verifier (verifier/rf_timestamp.py: pinned TSA roots,
the exact anchor hash, this request's nonce), and writes the good ones as
<out-dir>/<seq>-<tsa host>.tst (seq zero-padded to eight digits). A token shows,
without trusting the node's clock, that the anchor existed no later than the time
the TSA signed. Only the anchor hash leaves the phone: no ledger entry, no key.

    python tools/rf_timestamp_anchor.py --pins node-pins.jsonl --out-dir timestamps \\
        [--have-file NAMES] [--tsa URL ...] [--roots tsa-roots.pem] [--max-pins N]

--have-file lists token file names already published, one per line; a pin with any
published token is skipped, so published tokens are never redone or replaced. TSA
URLs default to RF_TSA_URLS (space-separated), else DigiCert and Sectigo; an empty
RF_TSA_URLS turns time-stamping off. Plain http:// is normal for TSAs: the token is
signed, and it is verified here before it is kept. Refuses to overwrite a file.

Prints `key: value` lines. Exit status: 0 every pin asked about got at least one
verified token (or there was nothing to do); 1 some pin got none; 2 usage error.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import re
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TSA_URLS = 'http://timestamp.digicert.com https://timestamp.sectigo.com'
TSA_URL = re.compile(r'^(https?)://([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)'
                     r'(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?\Z')
TOKEN_NAME = re.compile(r'^(\d{8})-([a-z0-9.-]+)\.tst\Z')
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
MAX_PINS = 30
TIMEOUT = 20


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def token_name(seq: int, host: str) -> str:
    return f'{seq:08d}-{host}.tst'


def tsa_host(url: str) -> str:
    match = TSA_URL.match(url)
    if not match:
        raise ValueError(f'not an http(s) TSA URL: {url!r}')
    return match.group(2)


def tsa_hosts(urls) -> list[str]:
    """The host of each TSA URL; tokens are named by host, so hosts must differ."""
    hosts = [tsa_host(url) for url in urls]
    if len(set(hosts)) != len(hosts):
        raise ValueError('two TSA URLs have the same host')
    return hosts


# ------------------------------------------------------- TimeStampReq DER ---
def _tlv(tag: int, body: bytes) -> bytes:
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(size)]) + size + body


def _oid(dotted: str) -> bytes:
    arcs = [int(arc) for arc in dotted.split('.')]
    body = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, bytes(body))


def _integer(value: int) -> bytes:
    return _tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, 'big', signed=True))


def time_stamp_request(digest: bytes, nonce: int) -> bytes:
    """RFC 3161 TimeStampReq: v1, SHA-256 imprint, nonce, certReq TRUE (the TSA
    includes its certificate, which the verifier needs)."""
    imprint = _tlv(0x30, _tlv(0x30, _oid(OID_SHA256) + b'\x05\x00') + _tlv(0x04, digest))
    return _tlv(0x30, _integer(1) + imprint + _integer(nonce) + b'\x01\x01\xff')


def tsa_opener() -> urllib.request.OpenerDirector:
    """An opener for http:// and https:// only (never file://, ftp:// or data:), through
    the system proxy when one is configured. Redirects are not followed."""
    opener = urllib.request.OpenerDirector()
    for handler in (urllib.request.ProxyHandler(), urllib.request.HTTPHandler(),
                    urllib.request.HTTPSHandler(),
                    urllib.request.UnknownHandler(),  # any other scheme: URLError
                    urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def fetch_token(url: str, digest: bytes, roots, verifier, opener=None,
                timeout: float = TIMEOUT) -> tuple[bytes, dict]:
    """Ask one TSA to time-stamp `digest`; return (token, verification) or raise."""
    tsa_host(url)  # only a validated http(s) URL is ever opened
    nonce = secrets.randbits(63) | 1
    request = urllib.request.Request(url, data=time_stamp_request(digest, nonce), method='POST',
                                     headers={'Content-Type': 'application/timestamp-query',
                                              'Accept': 'application/timestamp-reply',
                                              'User-Agent': 'rf-timestamp-anchor'})
    try:
        with (opener or tsa_opener()).open(request, timeout=timeout) as response:
            data = response.read(verifier.MAX_TOKEN_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f'HTTP {exc.code}') from None
    except (urllib.error.URLError, OSError) as exc:
        raise ValueError(f'unreachable ({getattr(exc, "reason", exc)})') from None
    token = verifier.token_from_response(data)
    result = verifier.verify_token(token, digest, roots)
    if result['nonce'] != nonce:
        raise ValueError('the token does not answer this request (nonce mismatch)')
    return token, result


def timestamp_pins(pins_path, out_dir, urls, roots_path=None, have=(), max_pins=MAX_PINS,
                   opener=None, timeout: float = TIMEOUT) -> dict:
    pins_tool = _load('rf_pin_anchor_timestamps', 'tools/rf_pin_anchor.py')
    verifier = _load('rf_timestamp_verifier', 'verifier/rf_timestamp.py')
    roots = verifier.load_roots(roots_path)
    hosts = tsa_hosts(urls)
    out_dir = Path(out_dir)
    pins = sorted(pins_tool.read_pins(pins_path), key=lambda p: p['seq'])
    covered = {int(m.group(1)) for m in map(TOKEN_NAME.match, have) if m}
    todo = [p for p in pins if p['seq'] not in covered]
    # The newest pins matter most; older gaps are filled a few at a time.
    todo = sorted(todo, key=lambda p: p['seq'], reverse=True)[:max_pins]
    result = {'pins': len(pins), 'published': len(covered & {p['seq'] for p in pins}),
              'asked': len(todo), 'tokens': [], 'failures': [], 'missing': [],
              'newest': pins[-1]['seq'] if pins else None, 'newest_ok': False}
    for pin in todo:
        seq, digest = pin['seq'], bytes.fromhex(pin['anchor_hash'])
        got = False
        for url, host in zip(urls, hosts):
            name = token_name(seq, host)
            out = out_dir / name
            try:
                if out.exists():
                    raise ValueError('refusing to overwrite an existing file')
                token, verified = fetch_token(url, digest, roots, verifier, opener, timeout)
            except (ValueError, verifier.TimestampError) as exc:
                result['failures'].append((name, str(exc) or type(exc).__name__))
                continue
            out_dir.mkdir(parents=True, exist_ok=True)
            with open(out, 'xb') as handle:
                handle.write(token)
            result['tokens'].append((name, verified['gen_time']))
            got = True
        if got:
            covered.add(seq)
        else:
            result['missing'].append(seq)
    result['newest_ok'] = result['newest'] in covered
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Get RFC 3161 time-stamps for pinned anchors.')
    parser.add_argument('--pins', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--have-file', help='token file names already published, one per line')
    parser.add_argument('--tsa', action='append', help='TSA URL (repeatable; default RF_TSA_URLS)')
    parser.add_argument('--roots', help='pinned TSA roots, PEM (default verifier/tsa-roots.pem)')
    parser.add_argument('--max-pins', type=int, default=MAX_PINS)
    parser.add_argument('--timeout', type=float, default=TIMEOUT)
    args = parser.parse_args(argv)
    urls = args.tsa if args.tsa is not None else os.environ.get('RF_TSA_URLS', DEFAULT_TSA_URLS).split()
    try:
        tsa_hosts(urls)
    except ValueError as exc:
        parser.error(str(exc))
    if args.max_pins < 1 or args.timeout <= 0:
        parser.error('--max-pins and --timeout must be positive')
    if not urls:
        print('tsas: 0')
        print('disabled: yes')
        return 0
    have: list[str] = []
    if args.have_file:
        have = [line.strip() for line in Path(args.have_file).read_text(encoding='utf-8').splitlines()
                if line.strip()]
    try:
        result = timestamp_pins(args.pins, args.out_dir, urls, args.roots or os.environ.get('RF_TSA_ROOTS'),
                                have, args.max_pins, timeout=args.timeout)
    except Exception as exc:  # unreadable pins or roots: nothing was requested
        print(f'FAILED: {exc}')
        return 1
    for name, gen_time in result['tokens']:
        print(f'token: {name} {gen_time}')
    for name, why in result['failures']:
        print(f'FAILED: {name}: {why}')
    print(f'tsas: {len(urls)}')
    print(f"pins: {result['pins']}")
    print(f"published: {result['published']}")
    print(f"asked: {result['asked']}")
    print(f"new: {len(result['tokens'])}")
    print(f"tsa_failures: {len(result['failures'])}")
    print(f"missing: {' '.join(str(s) for s in result['missing'])}")
    print(f"newest: {result['newest'] if result['newest'] is not None else ''}")
    print(f"newest_ok: {'yes' if result['newest_ok'] else 'no'}")
    return 1 if result['missing'] else 0


if __name__ == '__main__':
    sys.exit(main())
