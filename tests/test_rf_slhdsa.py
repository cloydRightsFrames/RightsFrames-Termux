"""rightsframes_verify/rf_slhdsa.py implements SLH-DSA (NIST FIPS 205) exactly.

tests/data/slh-dsa/vectors.json is a subset of NIST's ACVP test vectors (see the README
there): key generation for every parameter set, signing in every group that is not
pre-hash (the expected signatures as SHA-256 digests), and full valid signatures to
verify, from which the tests derive invalid ones. Signing with the "small" (s)
parameter sets takes about a second each in pure Python, so by default only
SLH-DSA-SHA2-256s, the set rf.anchor.v6 uses, signs every group; RF_SLOW_TESTS=1 signs
them all.

RF_ACVP_DIR=<ACVP-Server>/gen-val/json-files runs every non-pre-hash vector NIST
publishes instead: 120 keyGen, 336 sigGen and 336 sigVer cases (several minutes).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / 'tests' / 'data' / 'slh-dsa' / 'vectors.json').read_text(encoding='utf-8'))
ACVP_DIR = os.environ.get('RF_ACVP_DIR')
SLOW = os.environ.get('RF_SLOW_TESTS') == '1'


def _load():
    spec = importlib.util.spec_from_file_location('rf_slhdsa_test', ROOT / 'rightsframes_verify' / 'rf_slhdsa.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


slh = _load()
H = bytes.fromhex
SHA2_256S = slh.PARAMETER_SETS['SLH-DSA-SHA2-256s']
SPKI = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
PKCS8 = (serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _case_id(case: dict) -> str:
    kind = case.get('interface', 'keygen')
    if 'deterministic' in case:
        kind += '-det' if case['deterministic'] else '-hedged'
    return f"{case['parameterSet']}-{kind}-{case['tcId']}"


def _sign(params, case: dict) -> bytes:
    message = H(case['message'])
    if case['interface'] == 'external':
        message = params._external(message, H(case['context']))
    addrnd = None if case['deterministic'] else H(case['additionalRandomness'])
    return params.sign_internal(message, H(case['sk']), addrnd)


def _verify(params, case: dict, signature: bytes, message: bytes | None = None) -> bool:
    message = H(case['message']) if message is None else message
    if case['interface'] == 'external':
        return params.verify(message, signature, H(case['pk']), H(case['context']))
    return params.verify_internal(message, signature, H(case['pk']))


def test_the_parameter_sets_are_those_of_fips_205():
    # (public key, private key, signature) bytes, FIPS 205 Table 2.
    sizes = {'128s': (32, 64, 7856), '128f': (32, 64, 17088), '192s': (48, 96, 16224),
             '192f': (48, 96, 35664), '256s': (64, 128, 29792), '256f': (64, 128, 49856)}
    assert len(slh.PARAMETER_SETS) == 12
    for name, params in slh.PARAMETER_SETS.items():
        assert (params.pk_bytes, params.sk_bytes, params.sig_bytes) == sizes[name[-4:]], name
        assert params.len == 2 * params.n + 3 and params.w == 16
    # NIST's object identifiers, as RFC 9909 assigns them: 2.16.840.1.101.3.4.3.20 to .31.
    assert [p.oid.rsplit('.', 1)[1] for p in slh.PARAMETER_SETS.values()] == [str(i) for i in range(20, 32)]
    assert SHA2_256S.algorithm_identifier.hex() == '300b0609608648016503040318'


@pytest.mark.parametrize('case', VECTORS['keyGen'], ids=_case_id)
def test_key_generation_matches_nist(case):
    params = slh.PARAMETER_SETS[case['parameterSet']]
    seeds = H(case['skSeed']), H(case['skPrf']), H(case['pkSeed'])
    sk, pk = params.keygen_internal(*seeds)
    assert pk == H(case['pk'])
    assert sk == b''.join(seeds) + pk[params.n:]


def _runs_by_default(case: dict) -> bool:
    return SLOW or case['parameterSet'] == 'SLH-DSA-SHA2-256s' or case['parameterSet'].endswith('f')


@pytest.mark.parametrize('case', VECTORS['sigGen'], ids=_case_id)
def test_signing_matches_nist(case):
    if not _runs_by_default(case):
        pytest.skip('a second per signature in pure Python; RF_SLOW_TESTS=1 runs it')
    params = slh.PARAMETER_SETS[case['parameterSet']]
    signature = _sign(params, case)
    assert len(signature) == case['signature_bytes'] == params.sig_bytes
    assert hashlib.sha256(signature).hexdigest() == case['signature_sha256']


def test_every_parameter_set_signs_in_every_group():
    groups = {(c['parameterSet'], c['interface'], c['deterministic']) for c in VECTORS['sigGen']}
    assert len(groups) == 12 * 4


@pytest.mark.parametrize('case', VECTORS['sigVer'], ids=_case_id)
def test_nist_signatures_verify_and_any_change_breaks_them(case):
    params = slh.PARAMETER_SETS[case['parameterSet']]
    signature, n = H(case['signature']), params.n
    assert _verify(params, case, signature)
    fors_end = n + params.k * (params.a + 1) * n
    # One bit flipped in the randomizer R, in the FORS signature and in the hypertree
    # signature (its first and its last layer), as ACVP's invalid cases do.
    for position in (0, n + 5, fors_end + 7, len(signature) - 1):
        changed = bytearray(signature)
        changed[position] ^= 0x10
        assert not _verify(params, case, bytes(changed)), position
    assert not _verify(params, case, signature[:-1])
    assert not _verify(params, case, signature + b'\x00')
    assert not _verify(params, case, signature, H(case['message']) + b'\x00')
    if case['interface'] == 'external':
        other = dict(case, context=(H(case['context']) + b'x').hex())
        assert not _verify(params, other, signature)
    wrong_key = bytearray(H(case['pk']))
    wrong_key[-1] ^= 1
    assert not _verify(params, dict(case, pk=bytes(wrong_key).hex()), signature)


def test_a_signature_is_bound_to_its_context():
    sk, pk = SHA2_256S.keygen_internal(bytes(32), bytes(range(32)), bytes(range(32, 64)))
    signature = SHA2_256S.sign(b'anchor hash', sk, b'rf.anchor.v6', deterministic=True)
    assert SHA2_256S.verify(b'anchor hash', signature, pk, b'rf.anchor.v6')
    assert not SHA2_256S.verify(b'anchor hash', signature, pk, b'rf.key-rotation.v1')
    assert not SHA2_256S.verify(b'anchor hash', signature, pk)
    # The pure interface prefixes 0x00 || len(ctx) || ctx, so it never equals the internal one.
    assert not SHA2_256S.verify_internal(b'anchor hash', signature, pk)
    with pytest.raises(ValueError, match='255 bytes'):
        SHA2_256S.sign(b'm', sk, bytes(256))
    assert not SHA2_256S.verify(b'm', signature, pk, bytes(256))


def test_hedged_signatures_differ_and_each_verifies():
    private = slh.SLHDSAPrivateKey.generate()
    public = private.public_key()
    first, second = private.sign(b'data', b'ctx'), private.sign(b'data', b'ctx')
    assert first != second and len(first) == SHA2_256S.sig_bytes
    public.verify(first, b'data', b'ctx')
    public.verify(second, b'data', b'ctx')
    with pytest.raises(InvalidSignature):
        public.verify(first, b'data', b'other')
    with pytest.raises(InvalidSignature):
        public.verify(first[:-1], b'data', b'ctx')


def test_keys_encode_as_rfc_9909_spki_and_pkcs8():
    seeds = bytes(range(96))
    sk, pk = SHA2_256S.keygen_internal(seeds[:32], seeds[32:64], seeds[64:])
    private = slh.SLHDSAPrivateKey(SHA2_256S, sk)
    spki = private.public_key().public_bytes(*SPKI)
    # SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.24 }, BIT STRING (0 unused bits) PK }
    assert spki == bytes.fromhex('3050300b0609608648016503040318034100') + pk
    pkcs8 = private.private_bytes(*PKCS8)
    # SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING SK }: the raw key, not wrapped again.
    assert pkcs8 == bytes.fromhex('308193' '020100' '300b0609608648016503040318' '048180') + sk
    pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert pem.startswith(b'-----BEGIN PUBLIC KEY-----\n')
    assert slh.load_pem_public_key(pem) == private.public_key()
    assert slh.public_key_from_der(spki).public_bytes_raw() == pk
    private_pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
    assert slh.load_pem_private_key(private_pem).private_bytes_raw() == sk
    assert private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == pk
    with pytest.raises(ValueError):
        private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.BestAvailableEncryption(b'a passphrase for the test'))


def test_malformed_keys_are_refused():
    sk, pk = SHA2_256S.keygen_internal(bytes(32), bytes(32), bytes(32))
    spki = slh.SLHDSAPublicKey(SHA2_256S, pk).public_bytes(*SPKI)
    for bad in (spki + b'\x00',                                         # trailing data
                spki[:-1],                                              # truncated
                spki.replace(b'\x03\x04\x03\x18', b'\x03\x04\x03\x12', 1),  # ML-DSA-65's OID
                spki.replace(b'\x03\x41\x00', b'\x03\x41\x01', 1),       # unused bits
                b'\x30\x81' + spki[1:]):                                 # non-minimal length
        with pytest.raises(ValueError):
            slh.public_key_from_der(bad)
    with pytest.raises(ValueError):
        slh.load_pem_public_key(b'-----BEGIN ' + b'PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n')
    damaged = bytearray(sk)
    damaged[-1] ^= 1  # PK.root no longer matches the seeds: the key must not sign
    with pytest.raises(ValueError, match='does not match'):
        slh.SLHDSAPrivateKey(SHA2_256S, bytes(damaged))
    with pytest.raises(ValueError):
        slh.SLHDSAPublicKey(SHA2_256S, pk[:-1])
    assert not SHA2_256S.verify_internal(b'm', bytes(SHA2_256S.sig_bytes), pk[:-1])


def _acvp(mode: str, name: str) -> dict:
    return json.loads((Path(ACVP_DIR) / f'SLH-DSA-{mode}-FIPS205' / name).read_text(encoding='utf-8'))


@pytest.mark.skipif(not ACVP_DIR, reason='set RF_ACVP_DIR to ACVP-Server/gen-val/json-files')
@pytest.mark.parametrize('mode', ['keyGen', 'sigGen', 'sigVer'])
def test_every_nist_acvp_vector(mode):
    prompt = _acvp(mode, 'prompt.json')
    expected = {(g['tgId'], t['tcId']): t for g in _acvp(mode, 'expectedResults.json')['testGroups']
                for t in g['tests']}
    checked = 0
    for group in prompt['testGroups']:
        if group.get('preHash') == 'preHash':
            continue  # HashSLH-DSA is not implemented
        params = slh.PARAMETER_SETS[group['parameterSet']]
        for test in group['tests']:
            result = expected[(group['tgId'], test['tcId'])]
            if mode == 'keyGen':
                assert params.keygen_internal(H(test['skSeed']), H(test['skPrf']), H(test['pkSeed'])) == \
                    (H(result['sk']), H(result['pk'])), test['tcId']
            elif mode == 'sigGen':
                case = dict(test, interface=group['signatureInterface'], deterministic=group['deterministic'])
                assert _sign(params, case) == H(result['signature']), test['tcId']
            else:
                case = dict(test, interface=group['signatureInterface'])
                assert _verify(params, case, H(test['signature'])) is result['testPassed'], test['tcId']
            checked += 1
    assert checked == {'keyGen': 120, 'sigGen': 336, 'sigVer': 336}[mode]
