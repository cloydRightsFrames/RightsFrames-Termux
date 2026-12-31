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

Revocation evidence (--evidence-dir, docs/DESIGN-TSA-REVOCATION.md): right after a
token verifies, the TSA certificate's own OCSP responder (from its Authority
Information Access) is asked about it, with a SHA-256 CertID as RFC 9919 has clients
send, by POST and then GET; when the certificate names no responder or none answers
with evidence that verifies, its CRL distribution point is fetched instead. Evidence is
kept only once the independent verifier accepts it for that token, as
<evidence-dir>/<seq>-<tsa host>.ocsp or .crl. Its status must date from after the token's time
and within 7 days of it, and a responder that pre-generates answers may hand out one
older than a token just made, so --published-dir (published tokens) and
--have-evidence-file (published evidence names) let later runs fill in evidence for
recent tokens that have none. A later run asks each address once, however many tokens
wait for the answer. Missing evidence never fails a run: the token is kept.
A token whose evidence shows its certificate was revoked at or before the token's time
is not written at all, and is reported as REVOKED (a published one cannot be withdrawn,
so it is reported for the owner to act on).

Prints `key: value` lines. Exit status: 0 every pin asked about got at least one
verified token (or there was nothing to do); 1 some pin got none; 2 usage error.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import http.client
import importlib.util
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TSA_URLS = 'http://timestamp.digicert.com https://timestamp.sectigo.com'
TSA_URL = re.compile(r'^(https?)://([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*)'
                     r'(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?\Z')
TOKEN_NAME = re.compile(r'^(\d{8})-([a-z0-9.-]+)\.tst\Z')
EVIDENCE_NAME = re.compile(r'^(\d{8})-([a-z0-9.-]+)\.(ocsp|crl)\Z')
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
MAX_PINS = 30
TIMEOUT = 20
# How far back a run looks for published tokens without evidence. Evidence dates from at
# most 7 days after its token, but may be fetched later than that: DigiCert's CRL comes out
# once a week, so the one that covers a token of last Thursday can be six days old by now.
LOOK_BACK = dt.timedelta(days=14)


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    if spec is None or spec.loader is None:
        raise ImportError(f'{rel} is not a Python module')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def token_name(seq: int, host: str) -> str:
    return f'{seq:08d}-{host}.tst'


def evidence_names(token: str) -> tuple[str, str]:
    """The two names a token's revocation evidence can have: <stem>.ocsp and <stem>.crl."""
    stem = token[:-len('.tst')]
    return f'{stem}.ocsp', f'{stem}.crl'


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
    except http.client.HTTPException as exc:  # a garbled status line or headers: not an OSError
        raise ValueError(f'not an HTTP answer ({type(exc).__name__})') from None
    token = verifier.token_from_response(data)
    result = verifier.verify_token(token, digest, roots)
    if result['nonce'] != nonce:
        raise ValueError('the token does not answer this request (nonce mismatch)')
    return token, result


def _get(url: str, opener, timeout: float, limit: int, *, data: bytes | None = None,
         content_type: str | None = None, accept: str, suffix: str = '') -> bytes:
    """One plain HTTP(S) request (no redirects, http/https only); the body, or ValueError.
    `url` is validated as is; `suffix` (an RFC 6960 GET request, percent-encoded) is
    appended to its path afterwards."""
    tsa_host(url)  # a validated http(s) URL with a plain host name, nothing else
    if suffix:
        url = url.rstrip('/') + '/' + urllib.parse.quote(suffix, safe='')
    headers = {'Accept': accept, 'User-Agent': 'rf-timestamp-anchor'}
    if content_type:
        headers['Content-Type'] = content_type
    request = urllib.request.Request(url, data=data, method='POST' if data is not None else 'GET',
                                     headers=headers)
    try:
        with (opener or tsa_opener()).open(request, timeout=timeout) as response:
            body = response.read(limit + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f'HTTP {exc.code}') from None
    except (urllib.error.URLError, OSError) as exc:
        raise ValueError(f'unreachable ({getattr(exc, "reason", exc)})') from None
    except http.client.HTTPException as exc:  # a garbled status line or headers: not an OSError
        raise ValueError(f'not an HTTP answer ({type(exc).__name__})') from None
    if len(body) > limit:
        raise ValueError('answer exceeds size limit')
    return body


def _locations(leaf) -> tuple[list[str], list[str]]:
    """The TSA certificate's OCSP responder URLs and CRL distribution point URLs."""
    from cryptography import x509
    from cryptography.x509.oid import AuthorityInformationAccessOID

    ocsp_urls, crl_urls = [], []
    try:
        aia = leaf.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        ocsp_urls = [d.access_location.value for d in aia
                     if d.access_method == AuthorityInformationAccessOID.OCSP
                     and isinstance(d.access_location, x509.UniformResourceIdentifier)]
    except x509.ExtensionNotFound:
        pass  # no Authority Information Access: no OCSP responder to ask
    try:
        points = leaf.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        crl_urls = [name.value for point in points for name in point.full_name or ()
                    if isinstance(name, x509.UniformResourceIdentifier)]
    except x509.ExtensionNotFound:
        pass  # no CRL distribution points: no CRL to fetch
    plain = [url for url in ocsp_urls + crl_urls if TSA_URL.match(url)]
    return [u for u in ocsp_urls if u in plain], [u for u in crl_urls if u in plain]


def fetch_revocation(token: bytes, digest: bytes, roots, verifier, opener=None,
                     timeout: float = TIMEOUT, answers: dict | None = None) -> tuple[str, bytes, dict]:
    """Fetch revocation evidence for a verified token's TSA certificate and verify it with
    the independent verifier. Returns (kind 'ocsp' or 'crl', DER, verification) or raises
    ValueError naming every attempt that failed. An answer is about the certificate, not
    the token, so `answers` lets one serve every token made before it was fetched."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509 import ocsp

    leaf, issuer = verifier.signer_certificates(token, digest, roots)
    ocsp_urls, crl_urls = _locations(leaf)
    tried: list[str] = []
    answers = {} if answers is None else answers

    def get(url: str, limit: int, **how) -> bytes:
        key = (url, *sorted(how.items()))
        if key not in answers:
            try:
                answers[key] = _get(url, opener, timeout, limit, **how)
            except ValueError as exc:
                answers[key] = str(exc)
        if isinstance(answers[key], str):
            raise ValueError(answers[key])
        return answers[key]

    # RFC 9919 (July 2026, obsoleting RFC 5019) has clients hash the CertID with SHA-256.
    # No SHA-1 fallback: a responder that cannot answer it leaves the CRL, which is
    # evidence of the same standing.
    request = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, hashes.SHA256()).build() \
        .public_bytes(serialization.Encoding.DER)
    encoded = base64.b64encode(request).decode('ascii')
    for url in ocsp_urls:
        for how in ('POST', 'GET'):
            try:
                if how == 'POST':
                    answer = get(url, verifier.MAX_OCSP_BYTES, data=request,
                                 content_type='application/ocsp-request', accept='application/ocsp-response')
                else:
                    answer = get(url, verifier.MAX_OCSP_BYTES, accept='application/ocsp-response',
                                 suffix=encoded)
                return 'ocsp', answer, verifier.verify_token(token, digest, roots, ocsp=answer)
            except verifier.RevokedError:
                raise  # signed evidence that the token is worthless: nothing to retry
            except (ValueError, verifier.TimestampError) as exc:
                tried.append(f'OCSP {how} {tsa_host(url)}: {exc}')
    for url in crl_urls:
        try:
            answer = get(url, verifier.MAX_CRL_BYTES, accept='application/pkix-crl')
            return 'crl', answer, verifier.verify_token(token, digest, roots, crl=answer)
        except verifier.RevokedError:
            raise
        except (ValueError, verifier.TimestampError) as exc:
            tried.append(f'CRL {tsa_host(url)}: {exc}')
    if not tried:
        raise ValueError('the TSA certificate names no OCSP responder or CRL')
    raise ValueError('; '.join(tried))


def _keep_evidence(name: str, token: bytes, digest: bytes, roots, verifier, evidence_dir: Path,
                   result: dict, opener, timeout: float, answers: dict | None = None) -> bool:
    """Fetch, verify and write one token's revocation evidence; record what happened.

    Returns False only when signed evidence shows the token's certificate was revoked at
    or before the token's time (the token is worthless); missing evidence, whatever the
    reason, returns True and never stops the run."""
    try:
        kind, data, verified = fetch_revocation(token, digest, roots, verifier, opener, timeout, answers)
    except verifier.RevokedError as exc:
        result['revoked'].append((name, str(exc)))
        return False
    except Exception as exc:  # noqa: BLE001 - missing evidence must never fail a run
        result['evidence_missing'].append((name, str(exc) or type(exc).__name__))
        return True
    out = evidence_dir / f'{name[:-len(".tst")]}.{kind}'
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        with open(out, 'xb') as handle:
            handle.write(data)
    except FileExistsError:
        result['evidence_missing'].append((name, 'refusing to overwrite an existing file'))
        return True
    except OSError as exc:
        result['evidence_missing'].append((name, f'cannot write evidence: {exc}'))
        return True
    revocation = verified['revocation']
    status = revocation['status']
    if status == 'revoked-after':  # still a valid token, but the owner must hear of it
        status = f"revoked-after ({revocation['reason']}, {revocation['revoked_at']})"
    result['evidence'].append((out.name, status, revocation['produced_at']))
    return True


def timestamp_pins(pins_path, out_dir, urls, roots_path=None, have=(), max_pins=MAX_PINS,
                   opener=None, timeout: float = TIMEOUT, evidence_dir=None, published_dir=None,
                   have_evidence=(), now: dt.datetime | None = None) -> dict:
    pins_tool = _load('rf_pin_anchor_timestamps', 'tools/rf_pin_anchor.py')
    verifier = _load('rf_timestamp_verifier', 'verifier/rf_timestamp.py')
    roots = verifier.load_roots(roots_path)
    hosts = tsa_hosts(urls)
    out_dir = Path(out_dir)
    evidence_dir = Path(evidence_dir) if evidence_dir else None
    pins = sorted(pins_tool.read_pins(pins_path), key=lambda p: p['seq'])
    covered = {int(m.group(1)) for m in map(TOKEN_NAME.match, have) if m}
    todo = [p for p in pins if p['seq'] not in covered]
    # The newest pins matter most; older gaps are filled a few at a time.
    todo = sorted(todo, key=lambda p: p['seq'], reverse=True)[:max_pins]
    result: dict[str, Any] = {
        'pins': len(pins), 'published': len(covered & {p['seq'] for p in pins}),
        'asked': len(todo), 'tokens': [], 'failures': [], 'missing': [],
        'newest': pins[-1]['seq'] if pins else None, 'newest_ok': False,
        'evidence': [], 'evidence_missing': [], 'revoked': []}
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
            if evidence_dir is not None and not _keep_evidence(name, token, digest, roots, verifier,
                                                              evidence_dir, result, opener, timeout):
                continue  # its certificate was revoked before it signed: never published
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
    if evidence_dir is not None and published_dir is not None:
        _backfill_evidence(Path(published_dir), pins, roots, verifier, evidence_dir, set(have_evidence),
                           result, opener, timeout, now or dt.datetime.now(dt.timezone.utc))
    return result


def _backfill_evidence(published_dir: Path, pins, roots, verifier, evidence_dir: Path, have: set,
                       result: dict, opener, timeout: float, now: dt.datetime) -> None:
    """Evidence for published tokens that have none and are recent enough to get it."""
    by_seq = {p['seq']: p for p in pins}
    answers: dict = {}
    for name in sorted((p.name for p in published_dir.glob('*.tst')), reverse=True):
        token_of = TOKEN_NAME.match(name)
        if token_of is None or any(other in have for other in evidence_names(name)):
            continue
        pin = by_seq.get(int(token_of.group(1)))
        if pin is None:
            continue
        digest, token = bytes.fromhex(pin['anchor_hash']), (published_dir / name).read_bytes()
        try:
            gen_time = dt.datetime.fromisoformat(
                verifier.verify_token(token, digest, roots)['gen_time'].replace('Z', '+00:00'))
        except verifier.TimestampError as exc:
            result['evidence_missing'].append((name, f'published token does not verify: {exc}'))
            continue
        if now - gen_time > LOOK_BACK:
            continue
        if now - gen_time > verifier.REVOCATION_WINDOW:  # its last chance: no later run may do better
            result = {**result, 'evidence_missing': []}
        _keep_evidence(name, token, digest, roots, verifier, evidence_dir, result, opener, timeout, answers)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Get RFC 3161 time-stamps for pinned anchors.')
    parser.add_argument('--pins', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--have-file', help='token file names already published, one per line')
    parser.add_argument('--tsa', action='append', help='TSA URL (repeatable; default RF_TSA_URLS)')
    parser.add_argument('--roots', help='pinned TSA roots, PEM (default verifier/tsa-roots.pem)')
    parser.add_argument('--max-pins', type=int, default=MAX_PINS)
    parser.add_argument('--timeout', type=float, default=TIMEOUT)
    parser.add_argument('--evidence-dir', help='write revocation evidence (OCSP or CRL) for each token here')
    parser.add_argument('--published-dir', help='published tokens, to fill in evidence they lack')
    parser.add_argument('--have-evidence-file', help='evidence file names already published, one per line')
    args = parser.parse_args(argv)
    if (args.published_dir or args.have_evidence_file) and not args.evidence_dir:
        parser.error('--published-dir and --have-evidence-file need --evidence-dir')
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
    def names(path: str | None) -> list[str]:
        if not path:
            return []
        return [line.strip() for line in Path(path).read_text(encoding='utf-8').splitlines() if line.strip()]

    try:
        result = timestamp_pins(args.pins, args.out_dir, urls, args.roots or os.environ.get('RF_TSA_ROOTS'),
                                names(args.have_file), args.max_pins, timeout=args.timeout,
                                evidence_dir=args.evidence_dir, published_dir=args.published_dir,
                                have_evidence=names(args.have_evidence_file))
    except Exception as exc:  # unreadable pins or roots: nothing was requested
        print(f'FAILED: {exc}')
        return 1
    for name, gen_time in result['tokens']:
        print(f'token: {name} {gen_time}')
    for name, why in result['failures']:
        print(f'FAILED: {name}: {why}')
    for name, status, produced in result['evidence']:
        print(f'evidence: {name} {produced} {status}')
    for name, why in result['evidence_missing']:
        print(f'NO EVIDENCE: {name}: {why}')
    for name, why in result['revoked']:
        print(f'REVOKED: {name}: {why}')
    print(f'tsas: {len(urls)}')
    print(f"pins: {result['pins']}")
    print(f"published: {result['published']}")
    print(f"asked: {result['asked']}")
    print(f"new: {len(result['tokens'])}")
    print(f"tsa_failures: {len(result['failures'])}")
    print(f"missing: {' '.join(str(s) for s in result['missing'])}")
    print(f"newest: {result['newest'] if result['newest'] is not None else ''}")
    print(f"newest_ok: {'yes' if result['newest_ok'] else 'no'}")
    if args.evidence_dir:
        print(f"evidence_new: {len(result['evidence'])}")
        print(f"evidence_missing: {len(result['evidence_missing'])}")
        print(f"revoked: {len(result['revoked'])}")
    return 1 if result['missing'] else 0


if __name__ == '__main__':
    sys.exit(main())
