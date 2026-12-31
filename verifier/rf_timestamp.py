#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""Independent RFC 3161 time-stamp token verifier.

Checks that an RFC 3161 TimeStampToken (a CMS SignedData over a TSTInfo) was issued
by a time-stamping authority (TSA) that chains to a pinned root, over a given SHA-256
digest, and returns the time the TSA signed. RightsFrames uses it to show, without
trusting the node's clock, that a ledger anchor existed no later than that time.

Like rf_verify.py it imports nothing from RightsFrames; it needs only `cryptography`.

    python verifier/rf_timestamp.py TOKEN.tst --digest SHA256HEX [--roots tsa-roots.pem]

What is checked, failing closed on the first violation:
  - strict DER structure (definite lengths, minimal length encoding, size and depth
    limits), exactly one signer, nothing trailing
  - the TSTInfo message imprint is SHA-256 and equals --digest
  - the signed attributes carry content type id-ct-TSTInfo and the message digest of
    the TSTInfo; an ESS SigningCertificateV2 attribute (SHA-2), when present, names the
    signer's certificate. A SigningCertificate (v1) attribute is checked for form only:
    its hash is SHA-1 by definition, and it adds nothing here, because the signer
    certificate is the one the signer identifier names, its key must verify the
    signature, and it must itself pass every certificate check below
  - the signature verifies with the signer certificate's key (RSA >= 2048 bits with
    PKCS #1 v1.5, ECDSA P-256/P-384/P-521, or Ed25519; SHA-256/384/512 only)
  - the signer certificate's extended key usage is exactly id-kp-timeStamping and
    critical, as RFC 3161 section 2.3 requires; it is not a CA certificate
  - the chain from the signer to a pinned root: every link signed by its issuer,
    every certificate valid at the TSA's own time, every intermediate a CA allowed to
    sign certificates within its path length, no unhandled critical extension. A
    certificate with the same subject and key as a pinned root is that root
    (cross-signed copies included).

Revocation, with --ocsp FILE or --crl FILE: evidence captured when the token was
fetched and kept with it, checked offline, so the answer never depends on when or
whether a CA's service is asked. An OCSP response must be signed by the TSA
certificate's issuer or a responder it delegated to, name exactly this certificate,
and give status known as of a time (thisUpdate) no earlier than the token's genTime and
at most 7 days after it (--window-days); a CRL must be a complete CRL signed by the
issuer, issued in that same window, that covers this certificate (not a delta CRL or
a partition for other certificates). Revoked at or before genTime (or with an
invalidity date at or before it), or unknown to the responder: not verified. Revoked
later: verified, reported as revoked-after with its reason.

What it cannot show: a revocation after the evidence was made, and a token backdated by
someone holding a key whose compromise was not yet revoked, with genuine evidence from
that earlier week attached. Without evidence revocation is not checked (see
docs/DESIGN-TSA-REVOCATION.md).

Exit status 0 verified, 1 not verified, 2 usage error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import re
import sys
import warnings
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence, TypeVar

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

DEFAULT_ROOTS = Path(__file__).resolve().with_name('tsa-roots.pem')
MAX_TOKEN_BYTES = 65536
MAX_DEPTH = 32
MAX_CHAIN = 6

OID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_TST_INFO = '1.2.840.113549.1.9.16.1.4'
OID_CONTENT_TYPE = '1.2.840.113549.1.9.3'
OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4'
OID_SIGNING_CERT = '1.2.840.113549.1.9.16.2.12'
OID_SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.47'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
HASHES: dict[str, Callable[[], hashes.HashAlgorithm]] = {
    OID_SHA256: hashes.SHA256, '2.16.840.1.101.3.4.2.2': hashes.SHA384,
    '2.16.840.1.101.3.4.2.3': hashes.SHA512}
OID_RSA = '1.2.840.113549.1.1.1'
RSA_WITH: dict[str, Callable[[], hashes.HashAlgorithm]] = {
    '1.2.840.113549.1.1.11': hashes.SHA256, '1.2.840.113549.1.1.12': hashes.SHA384,
    '1.2.840.113549.1.1.13': hashes.SHA512}
ECDSA_WITH: dict[str, Callable[[], hashes.HashAlgorithm]] = {
    '1.2.840.10045.4.3.2': hashes.SHA256, '1.2.840.10045.4.3.3': hashes.SHA384,
    '1.2.840.10045.4.3.4': hashes.SHA512}
OID_ED25519 = '1.3.101.112'
EC_CURVES = ('secp256r1', 'secp384r1', 'secp521r1')
CURVE_NAMES = {'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}
# Critical extensions this verifier evaluates; any other critical one fails closed.
HANDLED_CRITICAL = {ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE,
                    ExtensionOID.EXTENDED_KEY_USAGE}
GENERALIZED_TIME = re.compile(rb'^(\d{14})(?:\.(\d{1,6}))?Z\Z')
HEX64 = re.compile(r'^[0-9a-f]{64}\Z')

T_INTEGER, T_OCTETS, T_NULL, T_OID, T_GENTIME = 0x02, 0x04, 0x05, 0x06, 0x18
T_BOOLEAN, T_SEQUENCE, T_SET = 0x01, 0x30, 0x31
_Kind = TypeVar('_Kind', bound=x509.ExtensionType)


class TimestampError(Exception):
    """Raised on the first violated property. The verifier fails closed."""


class RevokedError(TimestampError):
    """Revocation evidence shows the TSA certificate was revoked at or before genTime: the
    token itself is worthless, not just unconfirmed."""


# What `cryptography` raises on a malformed certificate field. Certificates parse
# lazily, so a damaged field can surface on first use; every such error fails closed.
CERT_ERRORS = (ValueError, TypeError, UnsupportedAlgorithm, x509.InvalidVersion,
               x509.DuplicateExtension, x509.UnsupportedGeneralNameType)


def _fail(message: str) -> NoReturn:
    raise TimestampError(message)


# ------------------------------------------------------------------- DER ---
class _TLV:
    __slots__ = ('tag', 'raw', 'body', 'depth')

    def __init__(self, tag: int, raw: bytes, body: bytes, depth: int):
        self.tag, self.raw, self.body, self.depth = tag, raw, body, depth

    def children(self) -> list[_TLV]:
        if not self.tag & 0x20:
            _fail('expected a constructed DER value')
        if self.depth >= MAX_DEPTH:
            _fail('DER nesting too deep')
        items, pos = [], 0
        while pos < len(self.body):
            item, pos = _read(self.body, pos, self.depth + 1)
            items.append(item)
        return items


def _read(data: bytes, pos: int, depth: int) -> tuple[_TLV, int]:
    if pos + 2 > len(data):
        _fail('truncated DER value')
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        _fail('DER high tag numbers are not supported')
    first, start = data[pos + 1], pos + 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        _fail('indefinite DER length')
    else:
        count = first & 0x7F
        if count > 3 or start + count > len(data):
            _fail('bad DER length')
        encoded = data[start:start + count]
        length = int.from_bytes(encoded, 'big')
        if encoded[0] == 0 or length < 0x80:
            _fail('non-minimal DER length')
        start += count
    end = start + length
    if end > len(data):
        _fail('truncated DER value')
    return _TLV(tag, data[pos:end], data[start:end], depth), end


def _parse(data: bytes) -> _TLV:
    node, end = _read(data, 0, 0)
    if end != len(data):
        _fail('trailing data after DER value')
    return node


def _expect(node: _TLV, tag: int, what: str) -> _TLV:
    if node.tag != tag:
        _fail(f'{what}: unexpected DER tag 0x{node.tag:02x}')
    return node


def _only_child(node: _TLV, tag: int, what: str) -> _TLV:
    items = _expect(node, tag, what).children()
    if len(items) != 1:
        _fail(f'{what}: expected exactly one value')
    return items[0]


def _fields(node: _TLV, what: str, low: int, high: int | None = None) -> list[_TLV]:
    items = _expect(node, T_SEQUENCE, what).children()
    if len(items) < low or (high is not None and len(items) > high):
        _fail(f'{what}: unexpected number of fields')
    return items


def _oid(node: _TLV, what: str) -> str:
    body = _expect(node, T_OID, what).body
    if not body or body[-1] & 0x80:
        _fail(f'{what}: malformed object identifier')
    arcs, value = [], 0
    for index, byte in enumerate(body):
        if value == 0 and byte == 0x80:
            _fail(f'{what}: non-minimal object identifier')
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
        elif index == len(body) - 1:
            _fail(f'{what}: malformed object identifier')
    first = min(arcs[0] // 40, 2)
    return '.'.join(str(arc) for arc in [first, arcs[0] - first * 40, *arcs[1:]])


def _int(node: _TLV, what: str) -> int:
    body = _expect(node, T_INTEGER, what).body
    if not body or (len(body) > 1 and (body[0] == 0 and not body[1] & 0x80
                                        or body[0] == 0xFF and body[1] & 0x80)):
        _fail(f'{what}: malformed integer')
    return int.from_bytes(body, 'big', signed=True)


def _algorithm(node: _TLV, what: str) -> str:
    items = _fields(node, what, 1, 2)
    if len(items) == 2 and items[1].tag != T_NULL:
        _fail(f'{what}: unexpected algorithm parameters')
    return _oid(items[0], what)


def _hash(oid: str, what: str) -> Callable[[], hashes.HashAlgorithm]:
    if oid not in HASHES:
        _fail(f'{what}: unsupported hash algorithm {oid}')
    return HASHES[oid]


def _digest(algorithm: Callable[[], hashes.HashAlgorithm], data: bytes) -> bytes:
    h = hashes.Hash(algorithm())
    h.update(data)
    return h.finalize()


def _gentime(node: _TLV) -> dt.datetime:
    match = GENERALIZED_TIME.match(_expect(node, T_GENTIME, 'genTime').body)
    if not match:
        _fail('genTime is not a UTC GeneralizedTime')
    try:
        stamp = dt.datetime.strptime(match.group(1).decode(), '%Y%m%d%H%M%S')
    except ValueError:
        _fail('genTime is not a valid date')
    micros = int((match.group(2) or b'0').decode().ljust(6, '0'))
    return stamp.replace(microsecond=micros, tzinfo=dt.timezone.utc)


# ------------------------------------------------------------- the token ---
def token_from_response(data: bytes) -> bytes:
    """The TimeStampToken inside a granted TimeStampResp (RFC 3161 section 2.4.2)."""
    if len(data) > MAX_TOKEN_BYTES:
        _fail('time-stamp response exceeds size limit')
    items = _fields(_parse(data), 'TimeStampResp', 1, 2)
    status = _fields(items[0], 'PKIStatusInfo', 1, 3)
    code = _int(status[0], 'PKIStatus')
    if code not in (0, 1):
        # Only RFC 3161's statuses are shown. A response can carry any integer, and
        # Python refuses to print one longer than 4300 digits (ValueError).
        shown = f'PKIStatus {code}' if 2 <= code <= 5 else 'an unknown PKIStatus'
        _fail(f'the TSA refused the request ({shown})')
    if len(items) != 2:
        _fail('granted response carries no time-stamp token')
    return items[1].raw


def _parse_tst_info(der: bytes) -> dict[str, Any]:
    items = _fields(_parse(der), 'TSTInfo', 5)
    if _int(items[0], 'TSTInfo version') != 1:
        _fail('unsupported TSTInfo version')
    imprint = _fields(items[2], 'messageImprint', 2, 2)
    info = {'policy': _oid(items[1], 'TSA policy'),
            'imprint_algorithm': _algorithm(imprint[0], 'messageImprint algorithm'),
            'imprint': _expect(imprint[1], T_OCTETS, 'hashedMessage').body,
            'serial': _int(items[3], 'TSTInfo serialNumber'),
            'gen_time': _gentime(items[4]), 'nonce': None}
    for item in items[5:]:
        if item.tag == T_INTEGER:
            info['nonce'] = _int(item, 'nonce')
    return info


def _signed_attributes(node: _TLV) -> dict[str, _TLV]:
    attributes: dict[str, _TLV] = {}
    for attribute in node.children():
        oid_node, values = _fields(attribute, 'signed attribute', 2, 2)
        oid = _oid(oid_node, 'signed attribute type')
        members = _expect(values, T_SET, 'signed attribute values').children()
        if oid in attributes or len(members) != 1:
            _fail(f'signed attribute {oid} must appear once with one value')
        attributes[oid] = members[0]
    return attributes


def _extension(cert: x509.Certificate | x509.RevokedCertificate, kind: type[_Kind]) -> x509.Extension[_Kind] | None:
    """The certificate's (or CRL entry's) extension of this type, or None when it has none."""
    try:
        return cert.extensions.get_extension_for_class(kind)
    except x509.ExtensionNotFound:
        return None


def _cert_matches_sid(cert: x509.Certificate, sid: _TLV) -> bool:
    if sid.tag == T_SEQUENCE:  # IssuerAndSerialNumber
        issuer, serial = _fields(sid, 'issuerAndSerialNumber', 2, 2)
        return cert.issuer.public_bytes() == issuer.raw and cert.serial_number == _int(serial, 'serial')
    if sid.tag == 0x80:  # [0] SubjectKeyIdentifier
        ski = _extension(cert, x509.SubjectKeyIdentifier)
        return ski is not None and hmac.compare_digest(ski.value.digest, sid.body)
    _fail('unsupported signer identifier')
    return False


def _check_ess(attributes: dict[str, _TLV], cert_der: bytes) -> None:
    """SigningCertificateV2, when present, must name the signer certificate; v1 must be
    well formed (see the module docstring for why its SHA-1 hash is not evaluated)."""
    if OID_SIGNING_CERT_V2 in attributes:
        certs = _fields(attributes[OID_SIGNING_CERT_V2], 'SigningCertificateV2', 1, 2)[0]
        first = _expect(certs, T_SEQUENCE, 'ESSCertIDv2 list').children()
        if not first:
            _fail('SigningCertificateV2 names no certificate')
        parts = _fields(first[0], 'ESSCertIDv2', 1, 3)
        algorithm: Callable[[], hashes.HashAlgorithm] = hashes.SHA256
        if parts[0].tag == T_SEQUENCE:
            algorithm = _hash(_algorithm(parts[0], 'ESSCertIDv2 hash'), 'ESSCertIDv2')
            parts = parts[1:]
        if not parts or not hmac.compare_digest(_expect(parts[0], T_OCTETS, 'certHash').body,
                                                _digest(algorithm, cert_der)):
            _fail('SigningCertificateV2 does not name the signer certificate')
    if OID_SIGNING_CERT in attributes:
        certs = _fields(attributes[OID_SIGNING_CERT], 'SigningCertificate', 1, 2)[0]
        first = _expect(certs, T_SEQUENCE, 'ESSCertID list').children()
        if not first:
            _fail('SigningCertificate names no certificate')
        cert_hash = _fields(first[0], 'ESSCertID', 1, 2)[0]
        if len(_expect(cert_hash, T_OCTETS, 'certHash').body) != 20:
            _fail('SigningCertificate certHash is not a SHA-1 sized value')


def _verify_signature(cert: x509.Certificate, signature_oid: str, digest_oid: str | None,
                      data: bytes, signature: bytes, what: str = 'time-stamp') -> None:
    """Verify `signature` over `data` with the certificate's key, under one algorithm policy
    for tokens, OCSP responses and CRLs alike: RSA >= 2048 bits with PKCS #1 v1.5, ECDSA
    on P-256/384/521, or Ed25519, and SHA-256/384/512 only (never SHA-1 or MD5)."""
    key = cert.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            if key.key_size < 2048:
                _fail(f'{what} RSA key is shorter than 2048 bits')
            if signature_oid == OID_RSA and digest_oid is not None:
                algorithm = _hash(digest_oid, 'signer digest')
            elif signature_oid in RSA_WITH:
                algorithm = RSA_WITH[signature_oid]
            else:
                _fail(f'unsupported {what} RSA signature algorithm {signature_oid}')
            key.verify(signature, data, padding.PKCS1v15(), algorithm())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            if signature_oid not in ECDSA_WITH or key.curve.name not in EC_CURVES:
                _fail(f'unsupported {what} ECDSA signature ({signature_oid}, {key.curve.name})')
            key.verify(signature, data, ec.ECDSA(ECDSA_WITH[signature_oid]()))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            if signature_oid != OID_ED25519:
                _fail(f'unsupported {what} Ed25519 signature algorithm {signature_oid}')
            key.verify(signature, data)
        else:
            _fail(f'unsupported {what} key type')
    except InvalidSignature:
        _fail(f'{what} signature does not verify')


# ------------------------------------------------------------- the chain ---
def _identity(cert: x509.Certificate) -> tuple[bytes, bytes]:
    spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    return cert.subject.public_bytes(), spki


def _valid_at(cert: x509.Certificate, when: dt.datetime) -> bool:
    return cert.not_valid_before_utc <= when <= cert.not_valid_after_utc


def _unhandled_critical(cert: x509.Certificate) -> bool:
    return any(ext.critical and ext.oid not in HANDLED_CRITICAL for ext in cert.extensions)


def _check_leaf(cert: x509.Certificate, when: dt.datetime) -> None:
    eku = _extension(cert, x509.ExtendedKeyUsage)
    if eku is None:
        _fail('TSA certificate has no extended key usage')
    if not eku.critical or list(eku.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
        _fail('TSA certificate extended key usage is not exactly id-kp-timeStamping (critical)')
    constraints = _extension(cert, x509.BasicConstraints)
    if constraints is not None and constraints.value.ca:
        _fail('TSA certificate is a CA certificate')
    usage = _extension(cert, x509.KeyUsage)  # optional; when present it must allow signing
    if usage is not None and not (usage.value.digital_signature or usage.value.content_commitment):
        _fail('TSA certificate key usage does not allow signing')
    if _unhandled_critical(cert):
        _fail('TSA certificate has a critical extension this verifier does not handle')
    if not _valid_at(cert, when):
        _fail('TSA certificate was not valid at the time-stamp time')


def _usable_ca(cert: x509.Certificate, when: dt.datetime, below: int) -> bool:
    constraints = _extension(cert, x509.BasicConstraints)
    if constraints is None or not constraints.value.ca:
        return False
    if constraints.value.path_length is not None and below > constraints.value.path_length:
        return False
    usage = _extension(cert, x509.KeyUsage)  # optional; when present it must allow keyCertSign
    if usage is not None and not usage.value.key_cert_sign:
        return False
    return _valid_at(cert, when) and not _unhandled_critical(cert)


def _chain(leaf: x509.Certificate, pool: list[x509.Certificate], anchors: set[tuple[bytes, bytes]],
           when: dt.datetime) -> list[x509.Certificate]:
    def walk(current: x509.Certificate, below: int, seen: set[bytes]) -> list[x509.Certificate] | None:
        if len(seen) > MAX_CHAIN:
            return None
        for candidate in pool:
            der = candidate.public_bytes(serialization.Encoding.DER)
            if der in seen or candidate.subject.public_bytes() != current.issuer.public_bytes():
                continue
            try:
                current.verify_directly_issued_by(candidate)
            except (ValueError, TypeError, InvalidSignature):
                continue
            if _identity(candidate) in anchors:
                return [candidate]
            if _usable_ca(candidate, when, below):
                rest = walk(candidate, below + 1, seen | {der})
                if rest is not None:
                    return [candidate, *rest]
        return None

    found = walk(leaf, 0, {leaf.public_bytes(serialization.Encoding.DER)})
    if found is None:
        _fail('TSA certificate does not chain to a pinned TSA root')
    return found


def load_roots(path: str | Path | None = None) -> list[x509.Certificate]:
    data = Path(path or DEFAULT_ROOTS).read_bytes()
    roots = x509.load_pem_x509_certificates(data)
    if not roots:
        _fail('no TSA root certificates')
    return roots


def _name(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(names[0].value) if names else cert.subject.rfc4514_string()


def _load_certificate(der: bytes) -> x509.Certificate:
    """Parse a certificate and every field the checks read, so damage shows up here.

    A certificate `cryptography` warns about (a negative serial number, a malformed
    attribute) breaks RFC 5280 and is refused rather than accepted with a warning.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            cert = x509.load_der_x509_certificate(der)
            _ = (cert.subject.public_bytes(), cert.issuer.public_bytes(), cert.serial_number,
                 cert.not_valid_before_utc, cert.not_valid_after_utc, list(cert.extensions),
                 _identity(cert))
    except (*CERT_ERRORS, Warning):
        _fail('malformed certificate in time-stamp token')
    return cert


def key_algorithm(cert: x509.Certificate) -> str:
    """The algorithm of a certificate's key, for reports: RSA-4096, ECDSA P-256, Ed25519."""
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f'RSA-{key.key_size}'
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f'ECDSA {CURVE_NAMES.get(key.curve.name, key.curve.name)}'
    if isinstance(key, ed25519.Ed25519PublicKey):
        return 'Ed25519'
    return type(key).__name__


# ------------------------------------------------------------ revocation ---
# Evidence that the TSA's certificate was not revoked when it signed: an OCSP response
# (RFC 6960) or a CRL (RFC 5280) captured soon after the token and kept with it, so
# anyone can check it offline and get the same answer for good (design and reasons:
# docs/DESIGN-TSA-REVOCATION.md). It must speak about the certificate AFTER genTime,
# and within REVOCATION_WINDOW of it, so a compromise in between is unlikely.
REVOCATION_WINDOW = dt.timedelta(days=7)
MAX_OCSP_BYTES = 65536
MAX_CRL_BYTES = 1024 * 1024
# The reasons RFC 5280 section 5.3.1 defines, as cryptography names them.
KEY_COMPROMISE = ('key_compromise', 'ca_compromise', 'aa_compromise')
# CRL extensions this verifier evaluates; any other critical one fails closed.
HANDLED_CRL_CRITICAL = {ExtensionOID.ISSUING_DISTRIBUTION_POINT}


def _utc_text(when: dt.datetime) -> str:
    return when.astimezone(dt.timezone.utc).isoformat().replace('+00:00', 'Z')


def _within(when: dt.datetime, gen_time: dt.datetime, window: dt.timedelta, what: str) -> None:
    """genTime <= when <= genTime + window. OCSP and CRL times have whole seconds, so genTime
    is compared without its fraction: evidence made in the token's own second counts."""
    gen_time = gen_time.replace(microsecond=0)
    if when < gen_time:
        _fail(f'{what} predates the time-stamp, so it says nothing about the certificate at that '
              'time (a later response is needed)')
    if when > gen_time + window:
        _fail(f'{what} is more than {window.days} day(s) after the time-stamp')


def _invalidity_date(extensions: Any) -> dt.datetime | None:
    """An InvalidityDate (RFC 5280 section 5.3.2): when the key is known or suspected to
    have been compromised, which can be earlier than the revocation itself."""
    for extension in extensions:
        if isinstance(extension.value, x509.InvalidityDate):
            return extension.value.invalidity_date_utc
    return None


def _revocation_outcome(kind: str, issuer_name: str, produced: dt.datetime,
                        revoked_at: dt.datetime | None, reason: Any, gen_time: dt.datetime,
                        extra: dict[str, Any], invalid_since: dt.datetime | None = None) -> dict[str, Any]:
    result = {'kind': kind, 'responder': issuer_name, 'produced_at': _utc_text(produced), **extra}
    if revoked_at is None:
        return {**result, 'status': 'good'}
    if revoked_at <= gen_time:
        raise RevokedError(f'the TSA certificate was revoked at {_utc_text(revoked_at)}, at or '
                           'before the time-stamp')
    if invalid_since is not None and invalid_since <= gen_time:
        raise RevokedError(f'the TSA certificate was revoked later, but its key is held invalid '
                           f'from {_utc_text(invalid_since)}, at or before the time-stamp')
    name = getattr(reason, 'name', None) if reason is not None else None
    return {**result, 'status': 'revoked-after', 'revoked_at': _utc_text(revoked_at),
            'reason': name or 'unspecified', 'key_compromise': name in KEY_COMPROMISE}


def _ocsp_signer(response: Any, issuer: x509.Certificate,
                 produced: dt.datetime) -> x509.Certificate:
    """The certificate whose key verifies an OCSP response's signature: the issuing CA
    itself, or a responder it delegated to (issued by it, id-kp-OCSPSigning, valid at
    producedAt).

    The signature, not the ResponderID, decides who signed. A ResponderID by name only
    narrows the candidates; one by key is a SHA-1 hash (RFC 6960), which this verifier
    never computes, so every carried certificate is tried instead.
    """
    candidates = [issuer, *response.certificates]
    if response.responder_name is not None:
        wanted = response.responder_name.public_bytes()
        candidates = [cert for cert in candidates if cert.subject.public_bytes() == wanted]
    first_error: TimestampError | None = None
    signer = None
    for cert in candidates:
        try:
            _verify_signature(cert, response.signature_algorithm_oid.dotted_string, None,
                              response.tbs_response_bytes, response.signature, 'OCSP response')
        except TimestampError as exc:
            first_error = first_error or exc
            continue
        signer = cert
        break
    if signer is None:
        raise first_error or TimestampError(
            'OCSP response is not signed by the TSA certificate\'s issuer or a responder it names')
    if signer is issuer:
        return issuer
    delegate = signer
    if delegate.issuer.public_bytes() != issuer.subject.public_bytes():
        _fail('OCSP responder certificate was not issued by the TSA certificate\'s issuer')
    try:
        delegate.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        _fail('OCSP responder certificate was not issued by the TSA certificate\'s issuer')
    eku = _extension(delegate, x509.ExtendedKeyUsage)
    if eku is None or ExtendedKeyUsageOID.OCSP_SIGNING not in eku.value:
        _fail('OCSP responder certificate lacks id-kp-OCSPSigning')
    constraints = _extension(delegate, x509.BasicConstraints)
    if constraints is not None and constraints.value.ca:
        _fail('OCSP responder certificate is a CA certificate')
    usage = _extension(delegate, x509.KeyUsage)
    if usage is not None and not (usage.value.digital_signature or usage.value.content_commitment):
        _fail('OCSP responder certificate key usage does not allow signing')
    if _unhandled_critical(delegate):
        _fail('OCSP responder certificate has a critical extension this verifier does not handle')
    if not _valid_at(delegate, produced):
        _fail('OCSP responder certificate was not valid when the response was produced')
    return delegate


def _names_certificate(single: Any, leaf: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Does an OCSP SingleResponse's CertID name `leaf`: its serial number, and the hashes
    of its issuer's name and key?

    Those hashes are identifiers, not integrity checks. RFC 9919 has clients use SHA-256,
    but responders built for RFC 5019 may still answer with SHA-1 CertIDs, so
    cryptography computes whichever hash the CertID names to compare them. What vouches for the answer is the response's own signature, which
    must use SHA-256 or stronger (_verify_signature).
    """
    from cryptography.x509 import ocsp

    if single.serial_number != leaf.serial_number:
        return False
    expected = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, single.hash_algorithm).build()
    return (hmac.compare_digest(single.issuer_name_hash, expected.issuer_name_hash)
            and hmac.compare_digest(single.issuer_key_hash, expected.issuer_key_hash))


def verify_ocsp(data: bytes, leaf: x509.Certificate, issuer: x509.Certificate,
                gen_time: dt.datetime, window: dt.timedelta = REVOCATION_WINDOW) -> dict[str, Any]:
    """Check a DER OCSPResponse about `leaf` (issued by `issuer`) against a token's genTime.

    Accepted when the response is successful and basic, signed by the issuer or a responder
    it delegated to, its CertID names exactly this certificate, it has no critical extension,
    thisUpdate <= producedAt and genTime <= thisUpdate <= genTime + window. Status good
    passes; revoked at or before genTime fails; revoked after it passes as 'revoked-after'
    (reason given); unknown fails.
    """
    from cryptography.x509 import ocsp

    if len(data) > MAX_OCSP_BYTES:
        _fail('OCSP response exceeds size limit')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            response = ocsp.load_der_ocsp_response(data)
            if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
                _fail(f'OCSP responder did not answer ({response.response_status.name})')
            produced = response.produced_at_utc
            signer = _ocsp_signer(response, issuer, produced)
            # The node asks about one certificate, so the answer holds exactly one
            # SingleResponse (which also lets its extensions be read: cryptography
            # exposes them only then).
            singles = list(response.responses)
            if len(singles) != 1:
                _fail('OCSP response must answer for exactly one certificate')
            single = singles[0]
            if not _names_certificate(single, leaf, issuer):
                _fail('OCSP response does not speak about this TSA certificate')
            if any(e.critical for e in (*response.extensions, *response.single_extensions)):
                _fail('OCSP response has a critical extension this verifier does not handle')
            this_update, next_update = single.this_update_utc, single.next_update_utc
            if this_update > produced or (next_update is not None and next_update < this_update):
                _fail('OCSP response times are inconsistent')
            # The status is known correct as of thisUpdate (RFC 6960 section 2.4), which can
            # be earlier than producedAt when a responder signs from cached status; it is
            # thisUpdate that must come after the token.
            _within(this_update, gen_time, window, 'OCSP response status (thisUpdate)')
            status = single.certificate_status
            if status == ocsp.OCSPCertStatus.UNKNOWN:
                _fail('OCSP responder does not know the TSA certificate')
            revoked = single.revocation_time_utc if status == ocsp.OCSPCertStatus.REVOKED else None
            reason = single.revocation_reason if revoked is not None else None
            invalid_since = _invalidity_date(response.single_extensions) if revoked is not None else None
    except TimestampError:
        raise
    except (*CERT_ERRORS, Warning) as exc:
        raise TimestampError(f'malformed OCSP response ({type(exc).__name__})') from exc
    return _revocation_outcome('ocsp', _name(signer), produced, revoked, reason, gen_time, {
        'this_update': _utc_text(this_update),
        'next_update': _utc_text(next_update) if next_update is not None else None}, invalid_since)


def verify_crl(data: bytes, leaf: x509.Certificate, issuer: x509.Certificate,
               gen_time: dt.datetime, window: dt.timedelta = REVOCATION_WINDOW) -> dict[str, Any]:
    """Check a DER CRL against a token's TSA certificate and genTime.

    Accepted when the issuing CA signed it (and may sign CRLs), it is a complete CRL that
    covers end-entity certificates (no delta, indirect or reason-partitioned CRL), and
    genTime <= thisUpdate <= genTime + window. The serial not listed passes; listed with a
    date at or before genTime fails; listed after it passes as 'revoked-after'.
    """
    if len(data) > MAX_CRL_BYTES:
        _fail('CRL exceeds size limit')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            crl = x509.load_der_x509_crl(data)
            if crl.issuer.public_bytes() != issuer.subject.public_bytes():
                _fail('CRL was not issued by the TSA certificate\'s issuer')
            usage = _extension(issuer, x509.KeyUsage)
            if usage is not None and not usage.value.crl_sign:
                _fail('the TSA certificate\'s issuer may not sign CRLs')
            _verify_signature(issuer, crl.signature_algorithm_oid.dotted_string, None,
                              crl.tbs_certlist_bytes, crl.signature, 'CRL')
            for extension in crl.extensions:
                if extension.oid == ExtensionOID.DELTA_CRL_INDICATOR:  # critical or not (RFC 5280: MUST be)
                    _fail('a delta CRL lists only changes; a complete CRL is needed')
                if extension.critical and extension.oid not in HANDLED_CRL_CRITICAL:
                    _fail('CRL has a critical extension this verifier does not handle')
            point = next((e.value for e in crl.extensions
                          if e.oid == ExtensionOID.ISSUING_DISTRIBUTION_POINT), None)
            if point is not None and (point.indirect_crl or point.only_some_reasons
                                      or point.only_contains_ca_certs
                                      or point.only_contains_attribute_certs):
                _fail('CRL does not cover every reason for end-entity certificates of its issuer')
            if point is not None and not _crl_covers(point, leaf):
                _fail('CRL is a partition that does not cover the TSA certificate (its issuing '
                      'distribution point is not one the certificate names)')
            this_update, next_update = crl.last_update_utc, crl.next_update_utc
            if next_update is not None and next_update < this_update:
                _fail('CRL times are inconsistent')
            _within(this_update, gen_time, window, 'CRL')
            entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
            revoked, reason, invalid_since = None, None, None
            if entry is not None:
                if any(e.critical for e in entry.extensions):
                    _fail('CRL entry has a critical extension this verifier does not handle')
                revoked = entry.revocation_date_utc
                found = _extension(entry, x509.CRLReason)
                reason = found.value.reason if found is not None else None
                invalid_since = _invalidity_date(entry.extensions)
    except TimestampError:
        raise
    except (*CERT_ERRORS, Warning) as exc:
        raise TimestampError(f'malformed CRL ({type(exc).__name__})') from exc
    return _revocation_outcome('crl', _name(issuer), this_update, revoked, reason, gen_time, {
        'this_update': _utc_text(this_update),
        'next_update': _utc_text(next_update) if next_update is not None else None}, invalid_since)


def _crl_covers(point: Any, leaf: x509.Certificate) -> bool:
    """RFC 5280 section 6.3.3 (b)(2)(i): a CRL whose issuing distribution point names a
    distribution point covers only certificates that name the same one in their CRL
    distribution points. Only full names (URIs) are compared; a relative name is refused."""
    if point.relative_name is not None:
        return False
    if point.full_name is None:
        return True
    named = _extension(leaf, x509.CRLDistributionPoints)
    if named is None:
        return False
    wanted = {name for name in point.full_name}
    return any(name in wanted for dp in named.value for name in dp.full_name or ())


def verify_token(token: bytes, digest: bytes, roots: Sequence[x509.Certificate], *,
                 ocsp: bytes | None = None, crl: bytes | None = None,
                 window: dt.timedelta = REVOCATION_WINDOW) -> dict[str, Any]:
    """Verify an RFC 3161 TimeStampToken over a SHA-256 digest; return what the TSA signed.

    With `ocsp` (a DER OCSPResponse) or `crl` (a DER CRL), also check that evidence about
    the TSA certificate (see verify_ocsp, verify_crl); the result then carries `revocation`.
    """
    if ocsp is not None and crl is not None:
        _fail('give one piece of revocation evidence, an OCSP response or a CRL')
    try:
        result, leaf, issuer = _verify_token(token, digest, roots)
        if ocsp is not None:
            result['revocation'] = verify_ocsp(ocsp, leaf, issuer, _gentime_of(result), window)
        elif crl is not None:
            result['revocation'] = verify_crl(crl, leaf, issuer, _gentime_of(result), window)
        return result
    except CERT_ERRORS as exc:  # a certificate field failed to parse: never a pass
        raise TimestampError(f'malformed certificate data ({type(exc).__name__})') from exc


def signer_certificates(token: bytes, digest: bytes,
                        roots: Sequence[x509.Certificate]) -> tuple[x509.Certificate, x509.Certificate]:
    """The TSA certificate of a token that verifies, and the certificate that issued it:
    the two an OCSP request or a CRL lookup is about."""
    try:
        _, leaf, issuer = _verify_token(token, digest, roots)
    except CERT_ERRORS as exc:
        raise TimestampError(f'malformed certificate data ({type(exc).__name__})') from exc
    return leaf, issuer


def _gentime_of(result: dict[str, Any]) -> dt.datetime:
    return dt.datetime.fromisoformat(result['gen_time'].replace('Z', '+00:00'))


def _verify_token(token: bytes, digest: bytes, roots: Sequence[x509.Certificate]
                  ) -> tuple[dict[str, Any], x509.Certificate, x509.Certificate]:
    if len(token) > MAX_TOKEN_BYTES:
        _fail('time-stamp token exceeds size limit')
    if len(digest) != 32:
        _fail('expected a SHA-256 digest')
    content_type, wrapped = _fields(_parse(token), 'ContentInfo', 2, 2)
    if _oid(content_type, 'ContentInfo type') != OID_SIGNED_DATA:
        _fail('time-stamp token is not CMS SignedData')
    items = _fields(_only_child(wrapped, 0xA0, 'ContentInfo content'), 'SignedData', 4)
    encap = _fields(items[2], 'encapContentInfo', 2, 2)
    if _oid(encap[0], 'eContentType') != OID_TST_INFO:
        _fail('signed content is not a TSTInfo')
    tst_der = _expect(_only_child(encap[1], 0xA0, 'eContent'), T_OCTETS, 'eContent').body
    info = _parse_tst_info(tst_der)
    if info['imprint_algorithm'] != OID_SHA256 or not hmac.compare_digest(info['imprint'], digest):
        _fail('time-stamp is not over this digest')

    certs: list[x509.Certificate] = []
    signer_infos = None
    for item in items[3:]:
        if item.tag == 0xA0:
            certs.extend(_load_certificate(cert.raw) for cert in item.children())
        elif item.tag == T_SET:
            signer_infos = item.children()
        elif item.tag != 0xA1:
            _fail('unexpected field in SignedData')
    if not signer_infos or len(signer_infos) != 1:
        _fail('time-stamp token must have exactly one signer')
    # version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm, signature,
    # [1] unsignedAttrs OPTIONAL. RFC 3161 needs the signed attributes.
    signer = _fields(signer_infos[0], 'SignerInfo', 5, 7)
    if signer[3].tag != 0xA0 or len(signer) < 6:
        _fail('time-stamp signer has no signed attributes')
    if len(signer) == 7 and signer[6].tag != 0xA1:
        _fail('unexpected field in SignerInfo')
    sid, digest_oid = signer[1], _algorithm(signer[2], 'signer digest algorithm')
    attributes = _signed_attributes(signer[3])
    signature_oid = _algorithm(signer[4], 'signature algorithm')
    signature = _expect(signer[5], T_OCTETS, 'signature').body

    if OID_CONTENT_TYPE not in attributes or \
            _oid(attributes[OID_CONTENT_TYPE], 'content-type attribute') != OID_TST_INFO:
        _fail('signed content-type attribute is not id-ct-TSTInfo')
    if OID_MESSAGE_DIGEST not in attributes or not hmac.compare_digest(
            _expect(attributes[OID_MESSAGE_DIGEST], T_OCTETS, 'message-digest attribute').body,
            _digest(_hash(digest_oid, 'signer digest'), tst_der)):
        _fail('signed message digest does not match the TSTInfo')

    matching = [c for c in certs if _cert_matches_sid(c, sid)]
    if len(matching) != 1:
        _fail('time-stamp token does not carry exactly one signer certificate')
    leaf = matching[0]
    leaf_der = leaf.public_bytes(serialization.Encoding.DER)
    _check_ess(attributes, leaf_der)
    # The signature covers the DER SET OF the signed attributes ([0] IMPLICIT retagged).
    _verify_signature(leaf, signature_oid, digest_oid, b'\x31' + signer[3].raw[1:], signature)

    when = info['gen_time']
    _check_leaf(leaf, when)
    anchors = {_identity(root) for root in roots}
    chain = _chain(leaf, [*roots, *certs], anchors, when)
    return {'status': 'VERIFIED', 'gen_time': when.isoformat().replace('+00:00', 'Z'),
            'tsa': _name(leaf), 'root': _name(chain[-1]), 'policy': info['policy'],
            'serial': format(info['serial'], 'x'), 'nonce': info['nonce'],
            'tsa_certificate_sha256': hashlib.sha256(leaf_der).hexdigest(),
            'tsa_key_algorithm': key_algorithm(leaf),
            'chain': [_name(leaf), *(_name(c) for c in chain)]}, leaf, chain[0]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Verify an RFC 3161 time-stamp token offline.')
    parser.add_argument('token', help='TimeStampToken (DER), or a TimeStampResp with --response')
    parser.add_argument('--digest', required=True, help='the SHA-256 digest it must cover (hex)')
    parser.add_argument('--roots', help=f'pinned TSA roots, PEM (default: {DEFAULT_ROOTS.name})')
    parser.add_argument('--response', action='store_true', help='the file is a TimeStampResp')
    evidence = parser.add_mutually_exclusive_group()
    evidence.add_argument('--ocsp', help='revocation evidence: a DER OCSP response about the TSA certificate')
    evidence.add_argument('--crl', help='revocation evidence: a DER CRL from the TSA certificate\'s issuer')
    parser.add_argument('--window-days', type=int, default=REVOCATION_WINDOW.days,
                        help='how long after the token the evidence may be made (default %(default)s)')
    args = parser.parse_args(argv)
    if not HEX64.match(args.digest):
        parser.error('--digest takes 64 lowercase hex characters')
    if not 1 <= args.window_days <= 366:
        parser.error('--window-days takes 1 to 366')
    try:
        data = Path(args.token).read_bytes()[:MAX_TOKEN_BYTES + 1]
        token = token_from_response(data) if args.response else data
        ocsp = Path(args.ocsp).read_bytes()[:MAX_OCSP_BYTES + 1] if args.ocsp else None
        crl = Path(args.crl).read_bytes()[:MAX_CRL_BYTES + 1] if args.crl else None
        result = verify_token(token, bytes.fromhex(args.digest), load_roots(args.roots), ocsp=ocsp,
                              crl=crl, window=dt.timedelta(days=args.window_days))
    except (TimestampError, OSError, ValueError) as exc:
        print(json.dumps({'status': 'FAILED', 'error': str(exc)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
