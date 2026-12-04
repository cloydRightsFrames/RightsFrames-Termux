"""A stand-in RFC 3161 time-stamping authority for tests.

Builds a throwaway PKI (root, intermediate, TSA certificate) with `cryptography` and
issues TimeStampTokens with a small DER encoder, so tests can produce both honest
tokens and tokens that break exactly one rule. `serve()` runs it as a local HTTP TSA
(application/timestamp-query in, application/timestamp-reply out) for tools that
fetch tokens over the network. Test-only; nothing here is trusted by the product.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import importlib.util
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]

OID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_TST_INFO = '1.2.840.113549.1.9.16.1.4'
OID_CONTENT_TYPE = '1.2.840.113549.1.9.3'
OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4'
OID_SIGNING_CERT = '1.2.840.113549.1.9.16.2.12'
OID_SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.47'
OID_SHA1 = '1.3.14.3.2.26'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'
OID_SHA384 = '2.16.840.1.101.3.4.2.2'
OID_SHA256_RSA = '1.2.840.113549.1.1.11'
OID_ECDSA_SHA256 = '1.2.840.10045.4.3.2'
OID_ED25519 = '1.3.101.112'
POLICY = '1.3.6.1.4.1.99999.1'


def load_verifier():
    name = 'rf_timestamp_under_test'
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, ROOT / 'verifier' / 'rf_timestamp.py')
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


# ------------------------------------------------------------------- DER ---
def tlv(tag: int, body: bytes) -> bytes:
    if len(body) < 0x80:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, 'big')
    return bytes([tag, 0x80 | len(size)]) + size + body


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b''.join(items))


def set_of(*items: bytes) -> bytes:
    return tlv(0x31, b''.join(sorted(items)))


def ctx(number: int, body: bytes, constructed: bool = True) -> bytes:
    return tlv((0xA0 if constructed else 0x80) | number, body)


def integer(value: int) -> bytes:
    size = max(1, (value + (value < 0)).bit_length() // 8 + 1)
    return tlv(0x02, value.to_bytes(size, 'big', signed=True))


def octets(data: bytes) -> bytes:
    return tlv(0x04, data)


def null() -> bytes:
    return b'\x05\x00'


def boolean(value: bool) -> bytes:
    return tlv(0x01, b'\xff' if value else b'\x00')


def oid(dotted: str) -> bytes:
    arcs = [int(arc) for arc in dotted.split('.')]
    body = bytearray()
    for arc in [arcs[0] * 40 + arcs[1], *arcs[2:]]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, bytes(body))


def gentime(when: dt.datetime) -> bytes:
    return tlv(0x18, when.astimezone(dt.timezone.utc).strftime('%Y%m%d%H%M%SZ').encode())


def algorithm(dotted: str, params: bool = True) -> bytes:
    return seq(oid(dotted), null()) if params else seq(oid(dotted))


# ------------------------------------------------------------------- PKI ---
def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def new_key(kind: str = 'rsa', bits: int = 2048):
    if kind == 'rsa':
        return rsa.generate_private_key(public_exponent=65537, key_size=bits)
    if kind == 'ec':
        return ec.generate_private_key(ec.SECP256R1())
    if kind == 'ed25519':
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(kind)


def _sign_hash(key):
    return None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()


def certificate(subject: str, key, issuer_cert: x509.Certificate | None, issuer_key, *,
                ca: bool, path_length: int | None = None, eku: list | None = None,
                eku_critical: bool = True, key_usage: str | None = None,
                not_before: dt.datetime | None = None, not_after: dt.datetime | None = None,
                basic_constraints: bool = True, extra: list | None = None,
                issuer_name: x509.Name | None = None) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'RightsFrames test PKI')])
    issuer = issuer_name or (issuer_cert.subject if issuer_cert is not None else name)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(not_before or now() - dt.timedelta(days=30))
               .not_valid_after(not_after or now() + dt.timedelta(days=365))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False))
    if basic_constraints:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), True)
    usage = key_usage or ('cert' if ca else 'sign')
    if usage != 'none':
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=usage == 'sign', content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=usage == 'cert',
            crl_sign=usage == 'cert', encipher_only=False, decipher_only=False), True)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), eku_critical)
    for extension, critical in extra or []:
        builder = builder.add_extension(extension, critical)
    signer = issuer_key if issuer_key is not None else key
    return builder.sign(signer, _sign_hash(signer))


class StubTSA:
    """Root -> intermediate -> TSA certificate, and a token factory with knobs."""

    def __init__(self, kind: str = 'rsa', name: str = 'Stub TSA', leaf: dict | None = None,
                 intermediate: dict | None = None):
        self.root_key = new_key('ec')
        self.root = certificate(f'{name} Root', self.root_key, None, None, ca=True)
        self.ca_key = new_key('ec')
        ca_options = {'ca': True, 'path_length': 0}
        ca_options.update(intermediate or {})
        self.ca = certificate(f'{name} CA', self.ca_key, self.root, self.root_key, **ca_options)
        self.key = new_key(kind)
        options = {'ca': False, 'eku': [ExtendedKeyUsageOID.TIME_STAMPING]}
        options.update(leaf or {})
        self.cert = certificate(f'{name} Signer', self.key, self.ca, self.ca_key, **options)
        self.serial = 1
        self.requests = 0
        self.clock: Callable[[], dt.datetime] | None = None  # the TSA's time; default now

    def der(self, cert: x509.Certificate) -> bytes:
        return cert.public_bytes(serialization.Encoding.DER)

    def roots_pem(self) -> bytes:
        return self.root.public_bytes(serialization.Encoding.PEM)

    def _signature_algorithm(self, key) -> tuple[str, bool]:
        if isinstance(key, rsa.RSAPrivateKey):
            return OID_SHA256_RSA, True
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return OID_ECDSA_SHA256, False
        return OID_ED25519, False

    def _sign(self, key, data: bytes) -> bytes:
        if isinstance(key, rsa.RSAPrivateKey):
            return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return key.sign(data, ec.ECDSA(hashes.SHA256()))
        return key.sign(data)

    def tst_info(self, digest: bytes, gen_time: dt.datetime, nonce: int | None,
                 imprint_oid: str = OID_SHA256, version: int = 1) -> bytes:
        fields = [integer(version), oid(POLICY), seq(algorithm(imprint_oid), octets(digest)),
                  integer(self.serial), gentime(gen_time)]
        if nonce is not None:
            fields.append(integer(nonce))
        self.serial += 1
        return seq(*fields)

    def token(self, digest: bytes, *, gen_time: dt.datetime | None = None, nonce: int | None = 7,
              imprint_oid: str = OID_SHA256, ess: str = 'v2', sid: str = 'issuer_serial',
              content_type: str = OID_TST_INFO, message_digest: bytes | None = None,
              certs: list[x509.Certificate] | None = None, extra_attributes: list[bytes] = (),
              signers: int = 1, signer_cert: x509.Certificate | None = None, signer_key=None,
              tamper_signature: bool = False, tst: bytes | None = None,
              econtent_type: str = OID_TST_INFO) -> bytes:
        cert, key = signer_cert or self.cert, signer_key or self.key
        tst = tst if tst is not None else self.tst_info(digest, gen_time or now(), nonce, imprint_oid)
        cert_der = self.der(cert)
        attributes = [seq(oid(OID_CONTENT_TYPE), set_of(oid(content_type))),
                      seq(oid(OID_MESSAGE_DIGEST),
                          set_of(octets(message_digest or hashlib.sha256(tst).digest())))]
        if ess in ('v2', 'both'):
            attributes.append(seq(oid(OID_SIGNING_CERT_V2),
                                  set_of(seq(seq(seq(octets(hashlib.sha256(cert_der).digest())))))))
        # ESSCertID (v1) is SHA-1 by definition (RFC 2634); real TSAs still send it.
        sha1 = hashlib.sha1(cert_der).digest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        other_sha1 = hashlib.sha1(b'other').digest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
        if ess in ('v1', 'both'):
            attributes.append(seq(oid(OID_SIGNING_CERT), set_of(seq(seq(seq(octets(sha1)))))))
        if ess == 'wrong':
            attributes.append(seq(oid(OID_SIGNING_CERT_V2),
                                  set_of(seq(seq(seq(octets(hashlib.sha256(b'other').digest())))))))
        if ess == 'wrong_v1':
            attributes.append(seq(oid(OID_SIGNING_CERT), set_of(seq(seq(seq(octets(other_sha1)))))))
        if ess == 'short_v1':
            attributes.append(seq(oid(OID_SIGNING_CERT), set_of(seq(seq(seq(octets(sha1[:8])))))))
        attributes.extend(extra_attributes)
        body = b''.join(sorted(attributes))
        signature = self._sign(key, tlv(0x31, body))
        if tamper_signature:
            signature = signature[:-1] + bytes([signature[-1] ^ 1])
        if sid == 'issuer_serial':
            identifier, version = seq(cert.issuer.public_bytes(), integer(cert.serial_number)), 1
        else:
            ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
            identifier, version = ctx(0, ski, constructed=False), 3
        sig_oid, params = self._signature_algorithm(key)
        signer_info = seq(integer(version), identifier, algorithm(OID_SHA256), ctx(0, body),
                          algorithm(sig_oid, params), octets(signature))
        chain = certs if certs is not None else [cert, self.ca]
        signed_data = seq(integer(3), set_of(algorithm(OID_SHA256)),
                          seq(oid(econtent_type), ctx(0, octets(tst))),
                          ctx(0, b''.join(self.der(c) for c in chain)),
                          tlv(0x31, signer_info * signers))
        return seq(oid(OID_SIGNED_DATA), ctx(0, signed_data))

    def response(self, token: bytes | None, status: int = 0) -> bytes:
        info = seq(integer(status))
        return seq(info, token) if token is not None else seq(info)

    def answer(self, request: bytes) -> bytes:
        """A TimeStampResp for a DER TimeStampReq, echoing its nonce."""
        ts = load_verifier()
        fields = ts._fields(ts._parse(request), 'TimeStampReq', 2)
        imprint = ts._fields(fields[1], 'messageImprint', 2, 2)
        if ts._algorithm(imprint[0], 'imprint') != OID_SHA256:
            return self.response(None, status=2)
        nonce = next((ts._int(f, 'nonce') for f in fields[2:] if f.tag == 0x02), None)
        self.requests += 1
        return self.response(self.token(imprint[1].body, nonce=nonce,
                                        gen_time=self.clock() if self.clock else None))


def serve(answer: Callable[[bytes, Any], tuple[int, str, bytes]]) -> tuple[str, Callable[[], None]]:
    """Run `answer(body, headers) -> (status, content_type, reply)` as a local HTTP server."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 (http.server naming)
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
            status, content_type, reply = answer(body, self.headers)
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def stop() -> None:
        server.shutdown()
        server.server_close()

    return f'http://127.0.0.1:{server.server_address[1]}/', stop


def tsa_handler(tsa: StubTSA) -> Callable[[bytes, Any], tuple[int, str, bytes]]:
    def answer(body: bytes, headers: Any) -> tuple[int, str, bytes]:
        if headers.get('Content-Type') != 'application/timestamp-query':
            return 415, 'text/plain', b'want application/timestamp-query'
        return 200, 'application/timestamp-reply', tsa.answer(body)
    return answer
