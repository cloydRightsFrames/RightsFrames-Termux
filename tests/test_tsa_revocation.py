"""Revocation evidence for time-stamp certificates (verifier/rf_timestamp.py).

docs/DESIGN-TSA-REVOCATION.md: an OCSP response or CRL captured soon after a token, kept
with it and checked offline. Each case below follows one rule of that design. Every
refusal must be a TimestampError, never another exception, and every acceptance must
report what the evidence said.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsa_stub  # noqa: E402
from tsa_stub import StubTSA, now  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ts = tsa_stub.load_verifier()
DIGEST = hashlib.sha256(b'rightsframes anchor, revocation').digest()
DAY = dt.timedelta(days=1)


@pytest.fixture(scope='module')
def tsa() -> StubTSA:
    return StubTSA(name='Revocation TSA')


@pytest.fixture(scope='module')
def roots(tsa):
    return [tsa.root]


def token(tsa: StubTSA, gen_time: dt.datetime | None = None) -> bytes:
    """A token made a minute ago (so evidence produced now is after it), or at gen_time."""
    return tsa.token(DIGEST, gen_time=gen_time or now() - dt.timedelta(minutes=1))


def refused(tsa, roots, match, *, tok=None, **evidence) -> str:
    with pytest.raises(ts.TimestampError, match=match) as info:
        ts.verify_token(tok or token(tsa), DIGEST, roots, **evidence)
    return str(info.value)


# ------------------------------------------------------------------ OCSP ---
def test_good_ocsp_response_from_the_issuing_ca(tsa, roots):
    result = ts.verify_token(token(tsa), DIGEST, roots, ocsp=tsa.ocsp())
    revocation = result['revocation']
    assert revocation['kind'] == 'ocsp' and revocation['status'] == 'good'
    assert revocation['responder'] == 'Revocation TSA CA'
    assert revocation['produced_at'].endswith('Z') and revocation['next_update'].endswith('Z')


def test_without_evidence_the_result_is_unchanged(tsa, roots):
    assert 'revocation' not in ts.verify_token(token(tsa), DIGEST, roots)


def test_good_response_from_a_delegated_responder(tsa, roots):
    for by_key in (False, True):
        result = ts.verify_token(token(tsa), DIGEST, roots, ocsp=tsa.ocsp(signer=tsa.responder(), by_key=by_key))
        assert result['revocation']['responder'] == 'Stub OCSP Responder'


def test_cert_id_hashed_with_sha1_by_an_older_responder_matches_too(tsa, roots):
    # Responders built for RFC 5019 answer with SHA-1 CertIDs; a CertID only names the
    # certificate, so the verifier matches it with whatever hash it names.
    older = tsa.ocsp(cert_id_hash=hashes.SHA1())  # nosemgrep: python.cryptography.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1
    result = ts.verify_token(token(tsa), DIGEST, roots, ocsp=older)
    assert result['revocation']['status'] == 'good'


def test_revoked_before_the_time_stamp_fails(tsa, roots):
    refused(tsa, roots, 'revoked at .* at or before the time-stamp',
            ocsp=tsa.ocsp(status='revoked', revoked_at=now() - DAY, reason=x509.ReasonFlags.key_compromise))
    with pytest.raises(ts.RevokedError):  # its own type: the token is worthless, not unconfirmed
        ts.verify_token(token(tsa), DIGEST, roots, ocsp=tsa.ocsp(status='revoked', revoked_at=now() - DAY))


def test_revoked_after_the_time_stamp_passes_with_its_reason(tsa, roots):
    stamp = token(tsa, now() - dt.timedelta(hours=2))
    later = now() - dt.timedelta(hours=1)
    result = ts.verify_token(stamp, DIGEST, roots, ocsp=tsa.ocsp(
        status='revoked', revoked_at=later, reason=x509.ReasonFlags.key_compromise))
    revocation = result['revocation']
    assert revocation['status'] == 'revoked-after' and revocation['reason'] == 'key_compromise'
    assert revocation['key_compromise'] is True
    superseded = ts.verify_token(stamp, DIGEST, roots, ocsp=tsa.ocsp(
        status='revoked', revoked_at=later, reason=x509.ReasonFlags.superseded))['revocation']
    assert superseded['reason'] == 'superseded' and superseded['key_compromise'] is False
    no_reason = ts.verify_token(stamp, DIGEST, roots, ocsp=tsa.ocsp(status='revoked', revoked_at=later))
    assert no_reason['revocation']['reason'] == 'unspecified'


def test_unknown_status_fails(tsa, roots):
    refused(tsa, roots, 'does not know', ocsp=tsa.ocsp(status='unknown'))


def test_unsuccessful_response_fails(tsa, roots):
    refused(tsa, roots, 'did not answer', ocsp=tsa.ocsp_unsuccessful())


def test_responder_the_ca_did_not_authorize(tsa, roots):
    stranger = StubTSA(name='Stranger')
    refused(tsa, roots, 'not issued by', ocsp=tsa.ocsp(signer=stranger.responder()))
    refused(tsa, roots, 'not issued by',
            ocsp=tsa.ocsp(signer=tsa.responder(issuer=tsa.root, issuer_key=tsa.root_key)))


def test_delegated_responder_without_ocsp_signing(tsa, roots):
    refused(tsa, roots, 'lacks id-kp-OCSPSigning', ocsp=tsa.ocsp(signer=tsa.responder(eku=False)))


def test_delegated_responder_that_is_a_ca(tsa, roots):
    refused(tsa, roots, 'is a CA certificate', ocsp=tsa.ocsp(signer=tsa.responder(ca=True)))


def test_delegated_responder_expired_when_the_response_was_produced(tsa, roots):
    expired = tsa.responder(not_after=now() - dt.timedelta(hours=1))
    refused(tsa, roots, 'not valid when the response was produced', ocsp=tsa.ocsp(signer=expired))


def test_delegated_responder_certificate_missing(tsa, roots):
    refused(tsa, roots, 'not signed by the TSA certificate\'s issuer or a responder it names',
            ocsp=tsa.ocsp(signer=tsa.responder(), include_signer=False))
    refused(tsa, roots, 'signature does not verify',
            ocsp=tsa.ocsp(signer=tsa.responder(), include_signer=False, by_key=True))


def test_cert_id_of_another_certificate(tsa, roots):
    other = tsa_stub.certificate('Another Signer', tsa_stub.new_key('ec'), tsa.ca, tsa.ca_key,
                                 ca=False, eku=[x509.ExtendedKeyUsageOID.TIME_STAMPING])
    refused(tsa, roots, 'does not speak about this TSA certificate', ocsp=tsa.ocsp(subject=other))


def test_response_produced_before_the_time_stamp(tsa, roots):
    # A responder that pre-generates answers can hand out one made before the token;
    # it says nothing about the certificate at genTime, so a later run must fetch again.
    refused(tsa, roots, 'predates the time-stamp', tok=token(tsa, now() + dt.timedelta(hours=1)),
            ocsp=tsa.ocsp())


def test_response_more_than_seven_days_after_the_time_stamp(tsa, roots):
    late = token(tsa, now() - dt.timedelta(days=8))
    refused(tsa, roots, 'more than 7 day', tok=late, ocsp=tsa.ocsp())
    wide = ts.verify_token(late, DIGEST, roots, ocsp=tsa.ocsp(), window=dt.timedelta(days=9))
    assert wide['revocation']['status'] == 'good'


def test_evidence_in_the_tokens_own_second_counts(tsa, roots):
    # producedAt has whole seconds; a token at 12:00:00.7 and a response at 12:00:00 agree.
    moment = now()
    stamp = tsa.token(DIGEST, gen_time=moment)
    tst = tsa_stub.load_verifier()
    assert tst._within(moment, moment.replace(microsecond=700000), ts.REVOCATION_WINDOW, 'x') is None
    assert ts.verify_token(stamp, DIGEST, roots, ocsp=tsa.ocsp())['revocation']['status'] == 'good'


def test_this_update_after_produced_at(tsa, roots):
    refused(tsa, roots, 'times are inconsistent', ocsp=tsa.ocsp(this_update=now() + DAY))


def test_status_known_only_from_before_the_token_is_refused(tsa, roots):
    # Signed (producedAt) after the token, but from status known (thisUpdate) an hour
    # before it: a revocation in that hour would not show. thisUpdate must follow genTime.
    stamp = token(tsa, now() - dt.timedelta(minutes=30))
    with pytest.raises(ts.TimestampError, match=r'status \(thisUpdate\) predates the time-stamp'):
        ts.verify_token(stamp, DIGEST, roots, ocsp=tsa.ocsp(this_update=now() - dt.timedelta(hours=1)))
    later = tsa.ocsp(this_update=now() - dt.timedelta(minutes=10))
    assert ts.verify_token(stamp, DIGEST, roots, ocsp=later)['revocation']['status'] == 'good'


def test_critical_ocsp_extension_is_refused(tsa, roots):
    from cryptography.x509 import ocsp
    cert, key = tsa.ca, tsa.ca_key
    this = now()
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=tsa.cert, issuer=tsa.ca, algorithm=hashes.SHA256(), cert_status=ocsp.OCSPCertStatus.GOOD,
        this_update=this, next_update=this + DAY, revocation_time=None, revocation_reason=None
    ).responder_id(ocsp.OCSPResponderEncoding.NAME, cert).add_extension(x509.OCSPNonce(b'n' * 16), True)
    data = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    refused(tsa, roots, 'critical extension', ocsp=data)


def test_tampered_ocsp_signature(tsa, roots):
    refused(tsa, roots, 'signature does not verify|malformed OCSP', ocsp=tsa.ocsp(tamper=True))


def test_ocsp_signed_with_sha1_is_refused(tsa, roots):
    rsa_ca = StubTSA(name='RSA CA TSA', intermediate={})
    rsa_key = tsa_stub.new_key('rsa')
    rsa_ca.ca_key = rsa_key
    rsa_ca.ca = tsa_stub.certificate('RSA CA TSA CA', rsa_key, rsa_ca.root, rsa_ca.root_key,
                                     ca=True, path_length=0)
    rsa_ca.cert = tsa_stub.certificate('RSA CA TSA Signer', rsa_ca.key, rsa_ca.ca, rsa_key, ca=False,
                                       eku=[x509.ExtendedKeyUsageOID.TIME_STAMPING])
    stamp = rsa_ca.token(DIGEST, gen_time=now() - dt.timedelta(minutes=1))
    honest = rsa_ca.ocsp()
    assert ts.verify_token(stamp, DIGEST, [rsa_ca.root], ocsp=honest)['revocation']['status'] == 'good'
    # cryptography will not sign with SHA-1, so relabel the honest response's algorithm:
    # sha256WithRSAEncryption (1.2.840.113549.1.1.11) -> sha1WithRSAEncryption (...1.5).
    sha256_rsa, sha1_rsa = bytes.fromhex('06092a864886f70d01010b'), bytes.fromhex('06092a864886f70d010105')
    assert honest.count(sha256_rsa) == 1
    with pytest.raises(ts.TimestampError, match='unsupported OCSP response RSA signature algorithm'):
        ts.verify_token(stamp, DIGEST, [rsa_ca.root], ocsp=honest.replace(sha256_rsa, sha1_rsa))


@pytest.mark.parametrize('data', [b'', b'\x30\x00', b'garbage' * 10, b'\x30\x82\xff\xff'])
def test_malformed_ocsp_bytes_fail_closed(tsa, roots, data):
    refused(tsa, roots, '.', ocsp=data)


def test_oversized_ocsp_fails(tsa, roots):
    refused(tsa, roots, 'exceeds size limit', ocsp=b'\x00' * (ts.MAX_OCSP_BYTES + 1))


def test_one_kind_of_evidence_at_a_time(tsa, roots):
    refused(tsa, roots, 'one piece of revocation evidence', ocsp=tsa.ocsp(), crl=tsa.crl())


# ------------------------------------------------------------------- CRL ---
def test_crl_that_does_not_list_the_certificate(tsa, roots):
    result = ts.verify_token(token(tsa), DIGEST, roots, crl=tsa.crl(revoked=[(12345, now() - DAY, None)]))
    assert result['revocation'] == {**result['revocation'], 'kind': 'crl', 'status': 'good',
                                    'responder': 'Revocation TSA CA'}


def test_crl_listing_the_certificate_before_the_time_stamp(tsa, roots):
    refused(tsa, roots, 'at or before the time-stamp',
            crl=tsa.crl(revoked=[(tsa.cert.serial_number, now() - DAY, x509.ReasonFlags.key_compromise)]))


def test_crl_listing_the_certificate_after_the_time_stamp(tsa, roots):
    stamp = token(tsa, now() - dt.timedelta(hours=2))
    result = ts.verify_token(stamp, DIGEST, roots, crl=tsa.crl(
        revoked=[(tsa.cert.serial_number, now() - dt.timedelta(hours=1), x509.ReasonFlags.cessation_of_operation)]))
    assert result['revocation']['status'] == 'revoked-after'
    assert result['revocation']['reason'] == 'cessation_of_operation'


def test_crl_from_another_issuer(tsa, roots):
    stranger = StubTSA(name='Stranger CRL')
    refused(tsa, roots, 'not issued by', crl=stranger.crl())
    forged = tsa.crl(issuer=tsa.ca, issuer_key=stranger.ca_key)  # right name, wrong key
    refused(tsa, roots, 'signature does not verify|malformed CRL', crl=forged)


def test_crl_issued_before_the_time_stamp_or_too_late(tsa, roots):
    refused(tsa, roots, 'predates the time-stamp', crl=tsa.crl(this_update=now() - DAY))
    refused(tsa, roots, 'more than 7 day', tok=token(tsa, now() - dt.timedelta(days=8)), crl=tsa.crl())


@pytest.mark.parametrize('critical', [True, False])
def test_delta_crl_is_refused_however_it_is_marked(tsa, roots, critical):
    refused(tsa, roots, 'delta CRL', crl=tsa.crl(extensions=[(x509.DeltaCRLIndicator(1), critical)]))


def _point(**options):
    base = dict(full_name=None, relative_name=None, only_contains_user_certs=False,
                only_contains_ca_certs=False, only_some_reasons=None, indirect_crl=False,
                only_contains_attribute_certs=False)
    base.update(options)
    return x509.IssuingDistributionPoint(**base)


def test_crl_partition_for_other_certificates_is_refused():
    leaf_points = tsa_stub.revocation_locations(None, 'http://crl.example/shard-1.crl')
    stub = StubTSA(name='Partitioned', leaf={'extra': leaf_points})
    stamp = stub.token(DIGEST, gen_time=now() - dt.timedelta(minutes=1))
    other = _point(full_name=[x509.UniformResourceIdentifier('http://crl.example/shard-7.crl')])
    with pytest.raises(ts.TimestampError, match='partition that does not cover'):
        ts.verify_token(stamp, DIGEST, [stub.root], crl=stub.crl(extensions=[(other, True)]))
    same = _point(full_name=[x509.UniformResourceIdentifier('http://crl.example/shard-1.crl')])
    result = ts.verify_token(stamp, DIGEST, [stub.root], crl=stub.crl(extensions=[(same, True)]))
    assert result['revocation']['status'] == 'good'
    relative = _point(relative_name=x509.RelativeDistinguishedName(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, 'shard-1')]))
    with pytest.raises(ts.TimestampError, match='partition that does not cover'):
        ts.verify_token(stamp, DIGEST, [stub.root], crl=stub.crl(extensions=[(relative, True)]))


def test_crl_partition_when_the_certificate_names_no_distribution_point(tsa, roots):
    named = _point(full_name=[x509.UniformResourceIdentifier('http://crl.example/shard-1.crl')])
    refused(tsa, roots, 'partition that does not cover', crl=tsa.crl(extensions=[(named, True)]))


def test_invalidity_date_before_the_time_stamp_fails(tsa, roots):
    # Revoked after the token, but the key is held compromised from before it.
    stamp = token(tsa, now() - dt.timedelta(hours=2))
    revoked = [(tsa.cert.serial_number, now() - dt.timedelta(hours=1), x509.ReasonFlags.superseded)]
    early = x509.InvalidityDate(now() - dt.timedelta(days=10))
    with pytest.raises(ts.RevokedError, match='held invalid from'):
        ts.verify_token(stamp, DIGEST, roots, crl=tsa.crl(revoked=revoked, entry_extensions=[(early, False)]))
    late = x509.InvalidityDate(now() - dt.timedelta(minutes=90))
    result = ts.verify_token(stamp, DIGEST, roots, crl=tsa.crl(revoked=revoked, entry_extensions=[(late, False)]))
    assert result['revocation']['status'] == 'revoked-after'


@pytest.mark.parametrize('point', [
    dict(only_contains_ca_certs=True),
    dict(indirect_crl=True),
    dict(only_some_reasons=frozenset({x509.ReasonFlags.key_compromise})),
])
def test_partitioned_or_indirect_crl_is_refused(tsa, roots, point):
    options = dict(full_name=None, relative_name=None, only_contains_user_certs=False,
                   only_contains_ca_certs=False, only_some_reasons=None, indirect_crl=False,
                   only_contains_attribute_certs=False)
    options.update(point)
    extension = x509.IssuingDistributionPoint(**options)
    refused(tsa, roots, 'does not cover every reason', crl=tsa.crl(extensions=[(extension, True)]))


def test_crl_for_end_entity_certificates_is_accepted(tsa, roots):
    extension = x509.IssuingDistributionPoint(
        full_name=None, relative_name=None, only_contains_user_certs=True, only_contains_ca_certs=False,
        only_some_reasons=None, indirect_crl=False, only_contains_attribute_certs=False)
    result = ts.verify_token(token(tsa), DIGEST, roots, crl=tsa.crl(extensions=[(extension, True)]))
    assert result['revocation']['status'] == 'good'


def test_crl_entry_with_a_critical_extension_is_refused(tsa, roots):
    issuer = x509.CertificateIssuer([x509.DirectoryName(tsa.ca.subject)])
    refused(tsa, roots, 'CRL entry has a critical extension', crl=tsa.crl(
        revoked=[(tsa.cert.serial_number, now() + DAY, None)], entry_extensions=[(issuer, True)]))


def test_issuer_that_may_not_sign_crls(roots):
    no_crl = StubTSA(name='No CRL Sign', intermediate={'key_usage': 'none'})
    usage = x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=False, encipher_only=False, decipher_only=False)
    no_crl.ca = tsa_stub.certificate('No CRL Sign CA', no_crl.ca_key, no_crl.root, no_crl.root_key,
                                     ca=True, path_length=0, key_usage='none', extra=[(usage, True)])
    no_crl.cert = tsa_stub.certificate('No CRL Sign Signer', no_crl.key, no_crl.ca, no_crl.ca_key,
                                       ca=False, eku=[x509.ExtendedKeyUsageOID.TIME_STAMPING])
    stamp = no_crl.token(DIGEST, gen_time=now() - dt.timedelta(minutes=1))
    with pytest.raises(ts.TimestampError, match='may not sign CRLs'):
        ts.verify_token(stamp, DIGEST, [no_crl.root], crl=no_crl.crl())


@pytest.mark.parametrize('data', [b'', b'\x30\x00', b'not a crl' * 5])
def test_malformed_crl_bytes_fail_closed(tsa, roots, data):
    refused(tsa, roots, '.', crl=data)


# ------------------------------------------------------------------- CLI ---
def test_command_line_checks_evidence(tsa, roots, tmp_path, capsys):
    stamp = token(tsa)
    (tmp_path / 't.tst').write_bytes(stamp)
    (tmp_path / 'r.pem').write_bytes(tsa.root.public_bytes(serialization.Encoding.PEM))
    (tmp_path / 'good.ocsp').write_bytes(tsa.ocsp())
    (tmp_path / 'bad.ocsp').write_bytes(tsa.ocsp(status='unknown'))
    (tmp_path / 'good.crl').write_bytes(tsa.crl())
    base = [str(tmp_path / 't.tst'), '--digest', DIGEST.hex(), '--roots', str(tmp_path / 'r.pem')]
    assert ts.main(base + ['--ocsp', str(tmp_path / 'good.ocsp')]) == 0
    assert json.loads(capsys.readouterr().out)['revocation']['status'] == 'good'
    assert ts.main(base + ['--crl', str(tmp_path / 'good.crl')]) == 0
    capsys.readouterr()
    assert ts.main(base + ['--ocsp', str(tmp_path / 'bad.ocsp')]) == 1
    assert 'does not know' in json.loads(capsys.readouterr().out)['error']
    with pytest.raises(SystemExit):
        ts.main(base + ['--ocsp', 'x', '--crl', 'y'])
    with pytest.raises(SystemExit):
        ts.main(base + ['--window-days', '0'])


def test_signer_certificates_are_the_tsa_certificate_and_its_issuer(tsa, roots):
    leaf, issuer = ts.signer_certificates(token(tsa), DIGEST, roots)
    assert leaf == tsa.cert and issuer == tsa.ca
    with pytest.raises(ts.TimestampError):
        ts.signer_certificates(token(tsa), b'\x00' * 32, roots)


# --------------------------------------------- capture (tools/rf_timestamp_anchor.py) ---
def _load_tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location('rf_timestamp_anchor_rev', ROOT / 'tools' / 'rf_timestamp_anchor.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tool = _load_tool()


class Services:
    """A TSA, its CA's OCSP responder and CRL on one local server, each with a mode."""

    def __init__(self, *, ocsp=True, crl=True, extra=None):
        self.ocsp_mode, self.crl_mode = 'ok', 'ok'
        self.base, self.stop, self.log = tsa_stub.serve_routes(
            post={'tsa': self._tsa, 'ocsp': self._ocsp_post},
            get={'ocsp': self._ocsp_get, 'crl': self._crl})
        locations = tsa_stub.revocation_locations(self.base + 'ocsp' if ocsp else None,
                                                  self.base + 'crl' if crl else None)
        self.tsa = StubTSA(name='Capture TSA', leaf={'extra': (extra or []) + locations})
        self.url = self.base + 'tsa'

    def _tsa(self, body):
        return 200, 'application/timestamp-reply', self.tsa.answer(body)

    def _answer_ocsp(self, request_der):
        from cryptography.x509 import ocsp
        if self.ocsp_mode == 'down':
            return 503, 'text/plain', b'busy'
        if self.ocsp_mode == 'garbage':
            return 200, 'application/ocsp-response', b'\x30\x03\x0a\x01\x00'
        request = ocsp.load_der_ocsp_request(request_der)
        assert request.serial_number == self.tsa.cert.serial_number
        assert isinstance(request.hash_algorithm, hashes.SHA256)  # RFC 9919
        return 200, 'application/ocsp-response', self.tsa.ocsp(
            status='revoked' if self.ocsp_mode == 'revoked' else 'good',
            revoked_at=now() - DAY if self.ocsp_mode == 'revoked' else None)

    def _ocsp_post(self, body):
        if self.ocsp_mode == 'get-only':
            return 405, 'text/plain', b'POST not allowed'
        return self._answer_ocsp(body)

    def _ocsp_get(self, rest):
        import base64
        import urllib.parse
        return self._answer_ocsp(base64.b64decode(urllib.parse.unquote(rest)))

    def _crl(self, rest):
        if self.crl_mode == 'down':
            return 404, 'text/plain', b'gone'
        return 200, 'application/pkix-crl', self.tsa.crl()


@pytest.fixture()
def services():
    made = []

    def make(**options):
        made.append(Services(**options))
        return made[-1]
    yield make
    for service in made:
        service.stop()


def _pins(tmp_path, seqs):
    lines = [json.dumps({'schema': 'rf.anchor-pin.v1', 'seq': seq, 'anchor_hash': hashlib.sha256(
        f'anchor {seq}'.encode()).hexdigest(), 'anchor_created_at': '2026-12-01T00:00:00.000000Z'})
        for seq in seqs]
    path = tmp_path / 'pins.jsonl'
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return path


def _run(service, tmp_path, seqs=(1,), **kwargs):
    tmp_path.mkdir(parents=True, exist_ok=True)
    roots = tmp_path / 'roots.pem'
    roots.write_bytes(service.tsa.roots_pem())
    return tool.timestamp_pins(kwargs.pop('pins', None) or _pins(tmp_path, seqs), tmp_path / 'out',
                               [service.url], roots, evidence_dir=tmp_path / 'evidence', **kwargs)


def _read_pins(path):
    pins_tool = tool._load('rf_pin_anchor_rev', 'tools/rf_pin_anchor.py')
    return {p['seq']: p for p in pins_tool.read_pins(path)}


def test_capture_keeps_a_verified_ocsp_response_beside_the_token(services, tmp_path):
    service = services()
    result = _run(service, tmp_path)
    assert [name for name, *_ in result['evidence']] == ['00000001-127.0.0.1.ocsp']
    assert result['evidence'][0][1] == 'good' and result['evidence_missing'] == []
    token = (tmp_path / 'out' / '00000001-127.0.0.1.tst').read_bytes()
    evidence = (tmp_path / 'evidence' / '00000001-127.0.0.1.ocsp').read_bytes()
    digest = hashlib.sha256(b'anchor 1').digest()
    assert ts.verify_token(token, digest, [service.tsa.root], ocsp=evidence)['revocation']['status'] == 'good'
    assert ('POST', 'ocsp') in service.log and ('GET', 'crl') not in service.log


def test_capture_falls_back_to_get_then_to_the_crl(services, tmp_path):
    service = services()
    service.ocsp_mode = 'get-only'
    assert _run(service, tmp_path / 'a')['evidence'][0][0].endswith('.ocsp')
    assert ('GET', 'ocsp') in service.log
    service.ocsp_mode = 'down'
    result = _run(service, tmp_path / 'b')
    assert result['evidence'][0][0] == '00000001-127.0.0.1.crl'


def test_capture_keeps_the_token_when_no_evidence_can_be_had(services, tmp_path):
    service = services()
    service.ocsp_mode, service.crl_mode = 'garbage', 'down'
    result = _run(service, tmp_path)
    assert result['newest_ok'] and (tmp_path / 'out' / '00000001-127.0.0.1.tst').exists()
    assert result['evidence'] == [] and not (tmp_path / 'evidence').exists()
    (name, why), = result['evidence_missing']
    assert name == '00000001-127.0.0.1.tst'
    assert 'OCSP POST 127.0.0.1' in why and 'OCSP GET 127.0.0.1' in why and 'CRL 127.0.0.1: HTTP 404' in why


def test_a_token_whose_certificate_was_revoked_before_it_signed_is_never_kept(services, tmp_path):
    service = services(crl=False)
    service.ocsp_mode = 'revoked'
    result = _run(service, tmp_path)
    assert result['evidence'] == [] and result['tokens'] == [] and result['missing'] == [1]
    assert not result['newest_ok'] and not (tmp_path / 'out' / '00000001-127.0.0.1.tst').exists()
    (name, why), = result['revoked']
    assert name == '00000001-127.0.0.1.tst' and 'at or before the time-stamp' in why


def test_a_garbled_http_answer_never_stops_the_run(tmp_path):
    """http.client raises HTTPException, not OSError, on a status line that is not HTTP."""
    import socket
    import threading
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(8)
    garbled = f'http://127.0.0.1:{listener.getsockname()[1]}/'

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            # Read the whole request (headers and any body) before answering, and close
            # gracefully: closing with unread data makes Windows reset the connection,
            # which the client would report as unreachable rather than as a bad answer.
            with conn:
                data = b''
                while b'\r\n\r\n' not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head, _, body = data.partition(b'\r\n\r\n')
                length = next((int(line.split(b':', 1)[1]) for line in head.split(b'\r\n')
                               if line.lower().startswith(b'content-length:')), 0)
                while len(body) < length:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    body += chunk
                conn.sendall(b'NOT-HTTP garbage\r\n\r\n')
                conn.shutdown(socket.SHUT_WR)
    threading.Thread(target=serve, daemon=True).start()
    stub = StubTSA(name='Garbled OCSP', leaf={'extra': tsa_stub.revocation_locations(garbled, garbled)})
    base, stop, _ = tsa_stub.serve_routes(
        post={'tsa': lambda body: (200, 'application/timestamp-reply', stub.answer(body))}, get={})
    try:
        with pytest.raises(ValueError, match='not an HTTP answer'):
            tool._get(garbled, None, 5, 100, accept='*/*')
        verifier = tool._load('rf_timestamp_verifier_garbled', 'verifier/rf_timestamp.py')
        with pytest.raises(ValueError, match='not an HTTP answer'):
            tool.fetch_token(garbled, b'\x00' * 32, [], verifier)
        # A TSA that is fine, whose certificate names the garbled responder: evidence is
        # missing, the token is kept and the run carries on.
        roots = tmp_path / 'roots.pem'
        roots.write_bytes(stub.roots_pem())
        result = tool.timestamp_pins(_pins(tmp_path, [1]), tmp_path / 'out', [base + 'tsa'], roots,
                                     evidence_dir=tmp_path / 'evidence')
        assert result['newest_ok'] and result['evidence'] == [] and result['revoked'] == []
        assert 'not an HTTP answer' in result['evidence_missing'][0][1]
    finally:
        stop()
        listener.close()


def test_capture_without_any_revocation_location(services, tmp_path):
    service = services(ocsp=False, crl=False)
    result = _run(service, tmp_path)
    assert result['evidence_missing'] == [('00000001-127.0.0.1.tst',
                                           'the TSA certificate names no OCSP responder or CRL')]


def test_capture_ignores_locations_that_are_not_plain_http(services, tmp_path):
    ldap = (x509.AuthorityInformationAccess([x509.AccessDescription(
        x509.oid.AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier('ldap://ca.example/'))]), False)
    service = services(ocsp=False, crl=False, extra=[ldap])
    assert tool._locations(service.tsa.cert) == ([], [])


def test_later_runs_fill_in_evidence_for_recent_published_tokens(services, tmp_path):
    service = services()
    pins = _pins(tmp_path, [1, 2, 3])
    by_seq = _read_pins(pins)
    published = tmp_path / 'published'
    published.mkdir()
    # Token 1: eight days old, so evidence made now comes too late for it. Token 2: an hour
    # old, no evidence yet (the responder was down). Token 3: already has published evidence.
    for seq, age in ((1, dt.timedelta(days=8)), (2, dt.timedelta(hours=1)), (3, dt.timedelta(hours=1))):
        digest = bytes.fromhex(by_seq[seq]['anchor_hash'])
        (published / f'{seq:08d}-127.0.0.1.tst').write_bytes(service.tsa.token(digest, gen_time=now() - age))
    have = [f'{s:08d}-127.0.0.1.tst' for s in (1, 2, 3)]
    result = _run(service, tmp_path, pins=pins, have=have, published_dir=published,
                  have_evidence=['00000003-127.0.0.1.ocsp'])
    assert result['tokens'] == [] and [e[0] for e in result['evidence']] == ['00000002-127.0.0.1.ocsp']
    assert sorted(p.name for p in (tmp_path / 'evidence').iterdir()) == ['00000002-127.0.0.1.ocsp']
    assert result['evidence_missing'] == []   # no later run could find any for token 1
    assert len(service.log) == len(set(service.log)), 'one answer serves both tokens'


def test_a_weekly_crl_reaches_every_token_made_before_it(services, tmp_path, monkeypatch):
    """DigiCert renews the CRL that is its evidence on Wednesdays. The first run after that
    fetches it once for the whole week, up to a token that is 7 days old by then."""
    service = services(ocsp=False)
    issued = service.tsa.crl(this_update=now() - dt.timedelta(hours=17))
    monkeypatch.setattr(service.tsa, 'crl', lambda: issued)
    published = tmp_path / 'published'
    published.mkdir()
    pins = _pins(tmp_path, range(1, 41))
    for seq, pin in _read_pins(pins).items():
        made = now() - dt.timedelta(days=7, minutes=1) + dt.timedelta(hours=4) * (seq - 1)
        (published / f'{seq:08d}-127.0.0.1.tst').write_bytes(
            service.tsa.token(bytes.fromhex(pin['anchor_hash']), gen_time=made))
    result = _run(service, tmp_path, pins=pins, have=[p.name for p in published.iterdir()], published_dir=published)
    assert sorted(e[0] for e in result['evidence']) == [f'{seq:08d}-127.0.0.1.crl' for seq in range(1, 39)]
    assert [name[:8] for name, _ in result['evidence_missing']] == ['00000040', '00000039']   # newer than the CRL
    assert service.log == [('GET', 'crl')]


def test_a_published_token_that_does_not_verify_is_reported(services, tmp_path):
    service = services()
    published = tmp_path / 'published'
    published.mkdir()
    (published / '00000001-127.0.0.1.tst').write_bytes(b'\x30\x00')
    result = _run(service, tmp_path, have=['00000001-127.0.0.1.tst'], published_dir=published)
    assert 'published token does not verify' in result['evidence_missing'][0][1]


def test_command_line_reports_evidence(services, tmp_path, capsys):
    service = services()
    roots = tmp_path / 'roots.pem'
    roots.write_bytes(service.tsa.roots_pem())
    args = ['--pins', str(_pins(tmp_path, [1])), '--out-dir', str(tmp_path / 'out'), '--tsa', service.url,
            '--roots', str(roots)]
    assert tool.main(args + ['--evidence-dir', str(tmp_path / 'ev')]) == 0
    out = capsys.readouterr().out
    assert re.search(r'^evidence: 00000001-127\.0\.0\.1\.ocsp \S+Z good$', out, re.M)
    assert 'evidence_new: 1' in out and 'evidence_missing: 0' in out
    fresh = ['--pins', args[1], '--out-dir', str(tmp_path / 'out2'), '--tsa', service.url, '--roots', str(roots)]
    assert tool.main(fresh) == 0
    assert 'evidence_new' not in capsys.readouterr().out          # off without --evidence-dir
    with pytest.raises(SystemExit):
        tool.main(args + ['--published-dir', str(tmp_path)])


# ------------------------------------------- hostile evidence (fixed fixtures) ---
# tests/data/revocation: one token and genuine OCSP responses and CRLs about it, from a
# throwaway PKI (generate.py). fuzz/fuzz_revocation.py fuzzes the same property for
# minutes; this runs a fixed sample of it everywhere the test suite runs.
FIXTURES = ROOT / 'tests' / 'data' / 'revocation'
FIXTURE_DIGEST = hashlib.sha256(b'rightsframes revocation evidence seed').digest()


def _fixtures():
    roots = ts.load_roots(str(FIXTURES / 'roots.pem'))
    token = (FIXTURES / 'token.tst').read_bytes()
    seeds = {f'{name}.{kind}': (kind, (FIXTURES / f'{name}.{kind}').read_bytes())
             for name, kind in (('good', 'ocsp'), ('delegated', 'ocsp'), ('revoked-after', 'ocsp'),
                                ('good', 'crl'), ('revoked-after', 'crl'))}
    return roots, token, seeds


def test_the_revocation_fixtures_verify_as_named():
    roots, token, seeds = _fixtures()
    for name, (kind, data) in seeds.items():
        revocation = ts.verify_token(token, FIXTURE_DIGEST, roots, **{kind: data})['revocation']
        assert revocation['kind'] == kind
        assert revocation['status'] == ('revoked-after' if name.startswith('revoked') else 'good'), name


def test_mutated_evidence_is_refused_cleanly_or_means_the_same():
    """Bit flips, truncations, insertions and splices of genuine evidence: the verifier
    raises only TimestampError, and accepts only evidence whose verdict is a genuine one."""
    import random
    roots, token, seeds = _fixtures()
    genuine = {tuple(sorted(ts.verify_token(token, FIXTURE_DIGEST, roots, **{kind: data})['revocation'].items()))
               for kind, data in seeds.values()}
    blobs = [data for _, data in seeds.values()]
    rng = random.Random(20261212)
    for _ in range(1500):
        data = bytearray(rng.choice(blobs))
        operation = rng.randrange(4)
        if operation == 0:
            for _ in range(rng.randint(1, 4)):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif operation == 1:
            del data[rng.randrange(len(data)):]
        elif operation == 2:
            at = rng.randrange(len(data))
            data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            other = rng.choice(blobs)
            cut = rng.randrange(1, min(len(data), len(other)))
            data = data[:cut] + other[cut:]
        for kind in ('ocsp', 'crl'):
            try:
                result = ts.verify_token(token, FIXTURE_DIGEST, roots, **{kind: bytes(data)})
            except ts.TimestampError:
                continue
            assert tuple(sorted(result['revocation'].items())) in genuine, (kind, bytes(data).hex())
