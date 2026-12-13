"""rightsframes_verify/rf_timestamp.py: independent RFC 3161 time-stamp token verification.

Real tokens from four public TSAs (DigiCert, Sectigo, GlobalSign, SSL.com) must verify
against the pinned roots, offline and for good: certificates are checked at the TSA's
own signing time, not at test time. A fifth real token (FreeTSA) chains to a root that
is not pinned and must not. Synthetic tokens from tests/tsa_stub.py each break exactly
one rule; every one must be rejected with TimestampError, never another exception.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsa_stub  # noqa: E402
from tsa_stub import StubTSA, ctx, integer, now, octets, oid, seq, set_of, tlv  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests' / 'data' / 'tsa'
SOURCE = ROOT / 'rightsframes_verify' / 'rf_timestamp.py'
ts = tsa_stub.load_verifier()

FIXTURE_DIGEST = bytes.fromhex('f8e966b2455a042fa9a8ad0e24791d93834fd84477bf12f1ef1f30090f8f2a8d')
REAL = {
    'digicert': ('DigiCert SHA256 RSA4096 Timestamp Responder 2026 1', 'DigiCert Trusted Root G4',
                 '2026-12-03T23:32:43Z'),
    'sectigo': ('Sectigo Public Time Stamping Signer R37', 'USERTrust RSA Certification Authority',
                '2026-12-03T23:32:43Z'),
    'globalsign': ('Globalsign R45 TSA for CodeSign 202610', 'GlobalSign', '2026-12-03T23:32:44Z'),
    'sslcom': ('SSL.com Timestamping Unit 2026 E1', 'SSL.com Root Certification Authority RSA',
               '2026-12-03T23:32:45Z'),
}
PINNED_ROOTS = {
    '552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988',  # DigiCert Trusted Root G4
    'e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2',  # USERTrust RSA (Sectigo)
    '2cabeafe37d06ca22aba7391c0033d25982952c453647349763a3ab5ad6ccf69',  # GlobalSign Root CA R6
    '85666a562ee0be5ce925c1d8890a6f76a87ec16d4d7d5f29ea7419cf20123b69',  # SSL.com Root RSA
}
DIGEST = hashlib.sha256(b'rightsframes anchor').digest()


def _openssl3() -> str:
    """OpenSSL 3 as the reference implementation (1.1 is end of life and builds chains
    differently); skips the test when there is none."""
    exe = shutil.which('openssl')
    if exe is None:
        pytest.skip('openssl not installed')
    version = subprocess.run([exe, 'version'], capture_output=True, text=True, timeout=30,
                             check=False).stdout.strip()
    if not version.startswith('OpenSSL 3.'):
        pytest.skip(f'needs OpenSSL 3 as the reference, found {version or "unknown"}')
    return exe


def rejected(token: bytes, digest: bytes = DIGEST, roots=None, match: str | None = None) -> str:
    with pytest.raises(ts.TimestampError, match=match) as info:
        ts.verify_token(token, digest, roots)
    return str(info.value)


@pytest.fixture(scope='module')
def tsa() -> StubTSA:
    return StubTSA()


@pytest.fixture(scope='module')
def roots(tsa):
    return [tsa.root]


# ------------------------------------------------------------ real tokens ---
@pytest.mark.parametrize('name', sorted(REAL))
def test_real_tsa_tokens_verify_against_the_pinned_roots(name):
    tsa_name, root_name, gen_time = REAL[name]
    result = ts.verify_token((FIXTURES / f'{name}.tst').read_bytes(), FIXTURE_DIGEST, ts.load_roots())
    assert result['status'] == 'VERIFIED'
    assert (result['tsa'], result['root'], result['gen_time']) == (tsa_name, root_name, gen_time)
    assert result['chain'][0] == tsa_name and result['chain'][-1] == root_name
    assert re.fullmatch(r'[0-9a-f]{64}', result['tsa_certificate_sha256'])
    assert re.fullmatch(r'RSA-\d{4}|ECDSA P-(256|384|521)', result['tsa_key_algorithm'])


def test_a_real_token_from_an_unpinned_tsa_is_rejected():
    rejected((FIXTURES / 'freetsa.tst').read_bytes(), FIXTURE_DIGEST, ts.load_roots(),
             match='does not chain to a pinned TSA root')


@pytest.mark.parametrize('name', sorted(REAL))
def test_a_real_token_does_not_verify_for_another_digest(name):
    other = bytes([FIXTURE_DIGEST[0] ^ 1]) + FIXTURE_DIGEST[1:]
    rejected((FIXTURES / f'{name}.tst').read_bytes(), other, ts.load_roots(),
             match='not over this digest')


@pytest.mark.parametrize('name', sorted(REAL))
def test_a_real_token_does_not_verify_without_its_root(name):
    roots = [r for r in ts.load_roots() if ts._name(r) != REAL[name][1]]
    rejected((FIXTURES / f'{name}.tst').read_bytes(), FIXTURE_DIGEST, roots,
             match='does not chain to a pinned TSA root')


def test_real_tokens_agree_with_openssl():
    """A second, unrelated implementation reaches the same verdicts (where OpenSSL 3 is installed)."""
    exe = _openssl3()
    for name in [*REAL, 'freetsa']:
        result = subprocess.run(
            [exe, 'ts', '-verify', '-digest', FIXTURE_DIGEST.hex(), '-token_in',
             '-in', str(FIXTURES / f'{name}.tst'), '-CAfile', str(ts.DEFAULT_ROOTS)],
            capture_output=True, text=True, timeout=60, check=False)
        assert ('Verification: OK' in result.stdout) == (name != 'freetsa'), (name, result.stdout,
                                                                              result.stderr)


def test_every_single_byte_change_to_a_real_token_is_rejected_or_harmless():
    """Flip one bit in every byte: either rejected, or what the TSA signed is unchanged."""
    good = (FIXTURES / 'sslcom.tst').read_bytes()
    roots = ts.load_roots()
    base = ts.verify_token(good, FIXTURE_DIGEST, roots)
    keys = ('gen_time', 'policy', 'serial', 'nonce', 'tsa_certificate_sha256', 'tsa')
    outcomes = {'rejected': 0, 'harmless': 0}
    for position in range(len(good)):
        data = bytearray(good)
        data[position] ^= 1 << (position % 8)
        try:
            result = ts.verify_token(bytes(data), FIXTURE_DIGEST, roots)
        except ts.TimestampError:
            outcomes['rejected'] += 1
            continue
        assert all(result[k] == base[k] for k in keys), position
        outcomes['harmless'] += 1
    # Only bytes the verifier never relies on (a spare certificate) may change harmlessly.
    assert outcomes['rejected'] > 0.7 * len(good), outcomes


def test_the_pinned_roots_file_holds_exactly_the_reviewed_roots():
    roots = ts.load_roots()
    fingerprints = {r.fingerprint(ts.hashes.SHA256()).hex() for r in roots}
    assert fingerprints == PINNED_ROOTS
    text = ts.DEFAULT_ROOTS.read_text(encoding='ascii')
    for fingerprint in PINNED_ROOTS:
        assert f'# SHA-256: {fingerprint}' in text
    for root in roots:  # each is a self-signed CA
        root.verify_directly_issued_by(root)
        assert root.extensions.get_extension_for_class(x509.BasicConstraints).value.ca


def test_the_verifier_imports_nothing_from_rightsframes():
    imports = re.findall(r'^\s*(?:from|import)\s+([\w.]+)', SOURCE.read_text(encoding='utf-8'), re.M)
    roots = {name.split('.')[0] for name in imports}
    assert roots <= {'__future__', 'argparse', 'datetime', 'hashlib', 'hmac', 'json', 're', 'sys',
                     'warnings', 'pathlib', 'typing', 'cryptography'}, roots


# -------------------------------------------------------- synthetic: pass ---
def test_an_honest_stub_token_verifies(tsa, roots):
    when = now()
    result = ts.verify_token(tsa.token(DIGEST, gen_time=when, nonce=99), DIGEST, roots)
    assert result['status'] == 'VERIFIED'
    assert result['gen_time'] == when.isoformat().replace('+00:00', 'Z')
    assert result['nonce'] == 99 and result['policy'] == tsa_stub.POLICY
    assert result['chain'] == ['Stub TSA Signer', 'Stub TSA CA', 'Stub TSA Root']
    assert result['tsa_certificate_sha256'] == hashlib.sha256(tsa.der(tsa.cert)).hexdigest()


@pytest.mark.parametrize('kind, algorithm', [('rsa', 'RSA-2048'), ('ec', 'ECDSA P-256'),
                                             ('ed25519', 'Ed25519')])
def test_every_supported_tsa_key_type_verifies(kind, algorithm):
    stub = StubTSA(kind)
    result = ts.verify_token(stub.token(DIGEST), DIGEST, [stub.root])
    assert result['status'] == 'VERIFIED' and result['tsa_key_algorithm'] == algorithm


@pytest.mark.parametrize('ess', ['v1', 'both', 'none'])
def test_signing_certificate_attribute_variants_verify(tsa, roots, ess):
    assert ts.verify_token(tsa.token(DIGEST, ess=ess), DIGEST, roots)['status'] == 'VERIFIED'


def test_a_signer_named_by_key_identifier_verifies(tsa, roots):
    assert ts.verify_token(tsa.token(DIGEST, sid='ski'), DIGEST, roots)['status'] == 'VERIFIED'


def test_a_token_without_a_nonce_verifies(tsa, roots):
    assert ts.verify_token(tsa.token(DIGEST, nonce=None), DIGEST, roots)['nonce'] is None


def test_a_cross_signed_copy_of_a_pinned_root_counts_as_that_root(tsa):
    """Same subject and key as the pinned root, issued by someone else: it is the root."""
    other_key = tsa_stub.new_key('ec')
    other = tsa_stub.certificate('Other Root', other_key, None, None, ca=True)
    cross = tsa_stub.certificate('Stub TSA Root', tsa.root_key, other, other_key, ca=True)
    assert cross.subject == tsa.root.subject and cross != tsa.root
    # The token carries the cross-signed copy; the self-signed root is pinned.
    token = tsa.token(DIGEST, certs=[tsa.cert, tsa.ca, cross])
    assert ts.verify_token(token, DIGEST, [tsa.root])['root'] == 'Stub TSA Root'
    # The cross-signed copy is pinned; the token carries no root at all.
    assert ts.verify_token(tsa.token(DIGEST), DIGEST, [cross])['root'] == 'Stub TSA Root'


def test_a_lookalike_root_with_another_key_is_not_the_root(tsa):
    impostor_key = tsa_stub.new_key('ec')
    impostor = tsa_stub.certificate('Stub TSA Root', impostor_key, None, None, ca=True)
    assert impostor.subject == tsa.root.subject
    rejected(tsa.token(DIGEST, certs=[tsa.cert, tsa.ca, impostor]), DIGEST, [impostor],
             match='does not chain')


def test_a_certificate_that_expired_after_the_time_stamp_still_verifies():
    """Validity is checked at the TSA's signing time, so old tokens keep verifying."""
    signed_at = now() - dt.timedelta(days=400)
    stub = StubTSA(leaf={'not_before': signed_at - dt.timedelta(days=1),
                         'not_after': signed_at + dt.timedelta(days=30)},
                   intermediate={'not_before': signed_at - dt.timedelta(days=2)})
    assert ts.verify_token(stub.token(DIGEST, gen_time=signed_at), DIGEST,
                           [stub.root])['status'] == 'VERIFIED'


# -------------------------------------------------------- synthetic: fail ---
def test_wrong_digest(tsa, roots):
    rejected(tsa.token(DIGEST), hashlib.sha256(b'other').digest(), roots, match='not over this digest')


def test_a_digest_that_is_not_sha256_sized(tsa, roots):
    rejected(tsa.token(DIGEST), DIGEST[:20], roots, match='SHA-256')


def test_an_imprint_with_another_hash_algorithm(tsa, roots):
    rejected(tsa.token(DIGEST, imprint_oid=tsa_stub.OID_SHA384), DIGEST, roots,
             match='not over this digest')


def test_a_tampered_signature(tsa, roots):
    rejected(tsa.token(DIGEST, tamper_signature=True), DIGEST, roots, match='signature does not verify')


def test_an_untrusted_root(tsa):
    rejected(tsa.token(DIGEST), DIGEST, [StubTSA().root], match='does not chain')


def test_no_roots_at_all(tsa):
    rejected(tsa.token(DIGEST), DIGEST, [], match='does not chain')


def test_a_tstinfo_swapped_after_signing(tsa, roots):
    """A TSTInfo for another digest, under the signed attributes of the honest one."""
    honest = tsa.tst_info(DIGEST, now(), 7)
    forged = tsa.tst_info(hashlib.sha256(b'forged').digest(), now() - dt.timedelta(days=900), 7)
    token = tsa.token(DIGEST, tst=forged, message_digest=hashlib.sha256(honest).digest())
    rejected(token, hashlib.sha256(b'forged').digest(), roots, match='message digest')


def test_a_wrong_content_type_attribute(tsa, roots):
    rejected(tsa.token(DIGEST, content_type='1.2.840.113549.1.7.1'), DIGEST, roots,
             match='content-type')


def test_a_wrong_encapsulated_content_type(tsa, roots):
    rejected(tsa.token(DIGEST, econtent_type='1.2.840.113549.1.7.1'), DIGEST, roots,
             match='not a TSTInfo')


def test_a_signing_certificate_attribute_naming_another_certificate(tsa, roots):
    rejected(tsa.token(DIGEST, ess='wrong'), DIGEST, roots, match='SigningCertificateV2')
    # v1 (SHA-1) is checked for form only: the signer certificate is fixed by the signer
    # identifier, the signature and the certificate checks, never by this attribute.
    assert ts.verify_token(tsa.token(DIGEST, ess='wrong_v1'), DIGEST, roots)['status'] == 'VERIFIED'
    rejected(tsa.token(DIGEST, ess='short_v1'), DIGEST, roots, match='not a SHA-1 sized value')


def test_the_verifier_computes_no_sha1():
    source = SOURCE.read_text(encoding='utf-8')
    # No SHA-1 in this file's code. The one place SHA-1 can be computed on its behalf is
    # cryptography hashing an OCSP CertID to match it (an identifier that RFC 5019-era
    # responders take in SHA-1); OCSP signatures themselves must be SHA-256 or stronger.
    assert 'sha1' not in source.lower().replace('sha-1', ''), 'SHA-1 is never used for integrity'


def test_a_duplicated_signed_attribute(tsa, roots):
    duplicate = seq(oid(tsa_stub.OID_CONTENT_TYPE), set_of(oid(tsa_stub.OID_TST_INFO)))
    rejected(tsa.token(DIGEST, extra_attributes=[duplicate + b'']), DIGEST, roots,
             match='must appear once')


def _signer_info_fields(tsa, change) -> bytes:
    """An honest token whose SignerInfo fields are change(fields), every length re-encoded."""
    def rebuild(node, path):
        if not path:
            return tlv(node.tag, b''.join(c.raw for c in change(node.children())))
        children = node.children()
        children[path[0]] = _Raw(rebuild(children[path[0]], path[1:]))
        return tlv(node.tag, b''.join(c.raw for c in children))
    token = ts._parse(tsa.token(DIGEST))
    # ContentInfo -> [0] -> SignedData -> SET OF SignerInfo (last field) -> SignerInfo
    signed = token.children()[1].children()[0]
    last = len(signed.children()) - 1
    return rebuild(token, [1, 0, last, 0])


class _Raw:
    def __init__(self, raw: bytes):
        self.raw = raw


@pytest.mark.parametrize('change, why', [
    (lambda f: f[:3] + f[3:4] + f[5:], 'no signed attributes'),     # signature missing (found by fuzzing)
    (lambda f: f[:3] + f[4:], 'no signed attributes'),              # signed attributes missing
    (lambda f: f + [_Raw(octets(b'x'))], 'unexpected field in SignerInfo'),
    (lambda f: f[:3] + [_Raw(ctx(1, b''))] + f[4:], 'no signed attributes'),
])
def test_a_signer_info_with_missing_or_extra_fields(tsa, roots, change, why):
    rejected(_signer_info_fields(tsa, change), DIGEST, roots, match=why)


def test_two_signers(tsa, roots):
    rejected(tsa.token(DIGEST, signers=2), DIGEST, roots, match='exactly one signer')


def test_the_signer_certificate_missing_or_ambiguous(tsa, roots):
    rejected(tsa.token(DIGEST, certs=[tsa.ca]), DIGEST, roots, match='exactly one signer certificate')
    rejected(tsa.token(DIGEST, certs=[tsa.cert, tsa.cert, tsa.ca]), DIGEST, roots,
             match='exactly one signer certificate')


def test_the_intermediate_missing(tsa, roots):
    rejected(tsa.token(DIGEST, certs=[tsa.cert]), DIGEST, roots, match='does not chain')


def test_a_signature_by_another_key_under_the_same_certificate(tsa, roots):
    rejected(tsa.token(DIGEST, signer_key=tsa_stub.new_key('rsa')), DIGEST, roots,
             match='signature does not verify')


@pytest.mark.parametrize('leaf, why', [
    ({'eku': None}, 'no extended key usage'),
    ({'eku_critical': False}, 'exactly id-kp-timeStamping'),
    ({'eku': [ExtendedKeyUsageOID.TIME_STAMPING, ExtendedKeyUsageOID.CODE_SIGNING]},
     'exactly id-kp-timeStamping'),
    ({'eku': [ExtendedKeyUsageOID.CODE_SIGNING]}, 'exactly id-kp-timeStamping'),
    ({'ca': True}, 'is a CA certificate'),
    ({'key_usage': 'cert'}, 'key usage does not allow signing'),
    ({'not_before': now() + dt.timedelta(days=1)}, 'not valid at the time-stamp time'),
    ({'not_after': now() - dt.timedelta(days=1)}, 'not valid at the time-stamp time'),
    ({'extra': [(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.3.6.1.4.1.99999.9'), b'\x05\x00'),
                 True)]}, 'critical extension'),
])
def test_a_tsa_certificate_breaking_rfc3161_rules(leaf, why):
    stub = StubTSA(leaf=leaf)
    rejected(stub.token(DIGEST), DIGEST, [stub.root], match=why)


@pytest.mark.parametrize('intermediate', [
    {'ca': False, 'path_length': None, 'key_usage': 'sign'},  # not a CA
    {'ca': False, 'path_length': None, 'key_usage': 'cert'},  # not a CA, yet keyCertSign
    {'key_usage': 'sign'},                                   # a CA that may not sign certificates
    {'basic_constraints': False},                            # no basic constraints at all
    {'not_after': now() - dt.timedelta(days=1)},             # expired at signing time
    {'extra': [(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.3.6.1.4.1.99999.9'), b'\x05\x00'),
                True)]},                                     # unhandled critical extension
])
def test_an_intermediate_that_may_not_issue_the_tsa_certificate(intermediate):
    stub = StubTSA(intermediate=intermediate)
    rejected(stub.token(DIGEST), DIGEST, [stub.root], match='does not chain')


def test_path_length_constraints_are_enforced():
    """The stub CA has pathLen 0; a second CA below it may not issue the TSA certificate."""
    stub = StubTSA()
    sub_key = tsa_stub.new_key('ec')
    sub = tsa_stub.certificate('Sub CA', sub_key, stub.ca, stub.ca_key, ca=True)
    leaf_key = tsa_stub.new_key('rsa')
    leaf = tsa_stub.certificate('Deep Signer', leaf_key, sub, sub_key, ca=False,
                                eku=[ExtendedKeyUsageOID.TIME_STAMPING])
    token = stub.token(DIGEST, signer_cert=leaf, signer_key=leaf_key, certs=[leaf, sub, stub.ca])
    rejected(token, DIGEST, [stub.root], match='does not chain')


def _deep_chain(depth: int) -> tuple[bytes, x509.Certificate]:
    root_key = tsa_stub.new_key('ec')
    root = tsa_stub.certificate('Deep Root', root_key, None, None, ca=True)
    issuer, issuer_key, chain = root, root_key, []
    for level in range(depth):
        key = tsa_stub.new_key('ec')
        issuer = tsa_stub.certificate(f'Deep CA {level}', key, issuer, issuer_key, ca=True)
        issuer_key = key
        chain.insert(0, issuer)
    leaf_key = tsa_stub.new_key('ec')
    leaf = tsa_stub.certificate('Deep Signer', leaf_key, issuer, issuer_key, ca=False,
                                eku=[ExtendedKeyUsageOID.TIME_STAMPING])
    token = StubTSA('ec').token(DIGEST, signer_cert=leaf, signer_key=leaf_key, certs=[leaf, *chain])
    return token, root


def test_chain_length_is_bounded():
    token, root = _deep_chain(4)
    assert len(ts.verify_token(token, DIGEST, [root])['chain']) == 6
    token, root = _deep_chain(ts.MAX_CHAIN + 2)
    rejected(token, DIGEST, [root], match='does not chain')


def test_a_short_rsa_key_is_refused():
    stub = StubTSA()
    weak_key = tsa_stub.new_key('rsa', bits=1024)
    weak = tsa_stub.certificate('Weak Signer', weak_key, stub.ca, stub.ca_key, ca=False,
                                eku=[ExtendedKeyUsageOID.TIME_STAMPING])
    token = stub.token(DIGEST, signer_cert=weak, signer_key=weak_key, certs=[weak, stub.ca])
    rejected(token, DIGEST, [stub.root], match='shorter than 2048')


def test_a_self_signed_tsa_certificate_is_not_its_own_anchor():
    key = tsa_stub.new_key('rsa')
    cert = tsa_stub.certificate('Self Signer', key, None, None, ca=False,
                                eku=[ExtendedKeyUsageOID.TIME_STAMPING])
    stub = StubTSA()
    token = stub.token(DIGEST, signer_cert=cert, signer_key=key, certs=[cert])
    rejected(token, DIGEST, [cert], match='does not chain')


# ------------------------------------------------------------ strict DER ---
def test_trailing_data(tsa, roots):
    rejected(tsa.token(DIGEST) + b'\x00', DIGEST, roots, match='trailing data')


def test_truncation_at_every_length_is_rejected(tsa, roots):
    token = tsa.token(DIGEST)
    for size in range(0, len(token), 97):
        rejected(token[:size], DIGEST, roots)


def test_an_indefinite_length(tsa, roots):
    token = tsa.token(DIGEST)
    rejected(b'\x30\x80' + token[4:] + b'\x00\x00', DIGEST, roots, match='indefinite')


def test_a_non_minimal_length(tsa, roots):
    content = tsa.token(DIGEST)
    body = content[4:] if content[1] == 0x82 else content[2:]
    padded = b'\x30\x83' + len(body).to_bytes(3, 'big') + body
    rejected(padded, DIGEST, roots, match='non-minimal')


def test_a_high_tag_number(roots):
    rejected(b'\x1f\x81\x01\x00', DIGEST, roots, match='high tag')


def test_deep_nesting(roots):
    nested = b'\x05\x00'
    for _ in range(40):
        nested = tlv(0x30, nested)
    rejected(seq(oid(tsa_stub.OID_SIGNED_DATA), ctx(0, nested)), DIGEST, roots)


def test_the_size_limit(tsa, roots):
    rejected(b'\x30' + b'\x00' * ts.MAX_TOKEN_BYTES, DIGEST, roots, match='size limit')


def test_not_signed_data(roots):
    rejected(seq(oid('1.2.840.113549.1.7.1'), ctx(0, octets(b'x'))), DIGEST, roots,
             match='not CMS SignedData')


def test_malformed_integers_and_object_identifiers(roots):
    rejected(seq(tlv(0x06, b'\x2a\x86'), ctx(0, b'')), DIGEST, roots, match='object identifier')
    rejected(seq(tlv(0x06, b'\x80\x01'), ctx(0, b'')), DIGEST, roots, match='object identifier')
    assert ts._int(ts._parse(integer(-129)), 'x') == -129
    with pytest.raises(ts.TimestampError, match='malformed integer'):
        ts._int(ts._parse(b'\x02\x02\x00\x01'), 'x')


def test_a_damaged_certificate_fails_closed(tsa, roots):
    token = tsa.token(DIGEST)
    cert = tsa.der(tsa.cert)
    at = token.index(cert)
    for offset in (4, 8, 15, 40, len(cert) // 2):
        damaged = bytearray(token)
        damaged[at + offset] ^= 0xFF
        rejected(bytes(damaged), DIGEST, roots)


# ------------------------------------------------------------- responses ---
def test_a_granted_response_yields_its_token(tsa):
    token = tsa.token(DIGEST)
    assert ts.token_from_response(tsa.response(token)) == token
    assert ts.token_from_response(tsa.response(token, status=1)) == token  # grantedWithMods


@pytest.mark.parametrize('status', [2, 3, 4, 5])
def test_a_refused_response(tsa, status):
    with pytest.raises(ts.TimestampError, match=f'refused the request \\(PKIStatus {status}\\)'):
        ts.token_from_response(tsa.response(None, status=status))


@pytest.mark.parametrize('status', [6, -1, 10 ** 5000], ids=['6', '-1', '10**5000'])
def test_a_refusal_with_an_unknown_status_is_rejected_without_printing_it(tsa, status):
    # 10**5000 is what the coverage-guided fuzzer found: printing it raised ValueError
    # (Python's 4300-digit limit) instead of the verifier's own TimestampError.
    with pytest.raises(ts.TimestampError, match=r'refused the request \(an unknown PKIStatus\)'):
        ts.token_from_response(tsa.response(None, status=status))


def test_a_granted_response_without_a_token(tsa):
    with pytest.raises(ts.TimestampError, match='carries no time-stamp token'):
        ts.token_from_response(tsa.response(None))


def test_garbage_responses():
    for data in (b'', b'<html>', b'\x30\x03\x02\x01\x00\x00', b'\x30' * 10):
        with pytest.raises(ts.TimestampError):
            ts.token_from_response(data)


# ------------------------------------------------------------ command line ---
def _cli(*args: str) -> tuple[int, dict]:
    result = subprocess.run([sys.executable, str(SOURCE), *args], capture_output=True, text=True,
                            timeout=120, check=False)
    return result.returncode, json.loads(result.stdout) if result.stdout.strip() else {}


def test_the_command_line_verifies_a_real_token():
    code, out = _cli(str(FIXTURES / 'digicert.tst'), '--digest', FIXTURE_DIGEST.hex())
    assert code == 0 and out['status'] == 'VERIFIED' and out['root'] == 'DigiCert Trusted Root G4'


def test_the_command_line_takes_a_response_and_custom_roots(tsa, tmp_path):
    (tmp_path / 'r.tsr').write_bytes(tsa.response(tsa.token(DIGEST)))
    (tmp_path / 'roots.pem').write_bytes(tsa.roots_pem())
    code, out = _cli(str(tmp_path / 'r.tsr'), '--response', '--digest', DIGEST.hex(),
                     '--roots', str(tmp_path / 'roots.pem'))
    assert code == 0 and out['tsa'] == 'Stub TSA Signer'
    code, out = _cli(str(tmp_path / 'r.tsr'), '--response', '--digest', DIGEST.hex())
    assert code == 1 and out['status'] == 'FAILED' and 'pinned TSA root' in out['error']


def test_the_command_line_rejects_bad_usage(tmp_path):
    assert _cli(str(FIXTURES / 'digicert.tst'), '--digest', 'XYZ')[0] == 2
    code, out = _cli(str(tmp_path / 'missing.tst'), '--digest', FIXTURE_DIGEST.hex())
    assert code == 1 and out['status'] == 'FAILED'


def test_the_stub_issues_der_that_openssl_accepts(tsa, tmp_path):
    """Keeps the stub honest: its tokens are real RFC 3161 tokens, not just ones we parse."""
    exe = _openssl3()
    (tmp_path / 't.tst').write_bytes(tsa.token(DIGEST, ess='both'))
    (tmp_path / 'ca.pem').write_bytes(tsa.roots_pem() + tsa.ca.public_bytes(serialization.Encoding.PEM))
    result = subprocess.run([exe, 'ts', '-verify', '-digest', DIGEST.hex(), '-token_in', '-in',
                             str(tmp_path / 't.tst'), '-CAfile', str(tmp_path / 'ca.pem')],
                            capture_output=True, text=True, timeout=60, check=False)
    assert 'Verification: OK' in result.stdout, result.stderr
