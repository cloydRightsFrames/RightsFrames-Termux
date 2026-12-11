"""The cryptographic inventory (CBOM) matches the code, and the scanner sees every use."""
import datetime as dt
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('rf_cbom', ROOT / 'tools' / 'rf_cbom.py')
rf_cbom = importlib.util.module_from_spec(spec)
sys.modules['rf_cbom'] = rf_cbom
spec.loader.exec_module(rf_cbom)


def _algorithms(path, text):
    uses, unresolved = rf_cbom.scan_source(path, text)
    assert not unresolved, unresolved
    return {u.algorithm for u in uses}


def test_cbom_lists_every_algorithm_the_code_uses_and_where():
    problems = rf_cbom.check(ROOT)
    assert problems == [], '\n'.join(problems)


def test_cli_check_passes():
    assert rf_cbom.main(['check']) == 0


@pytest.mark.parametrize('path,source,expected', [
    ('a.py', 'import hashlib\nhashlib.md5(b"x")\n', {'md5'}),
    ('a.py', 'import hashlib as h\nh.new("sha1")\n', {'sha-1'}),
    ('a.py', 'from hashlib import sha3_256\nsha3_256(b"")\n', {'sha3-256'}),
    ('a.py', 'import uuid\nuuid.uuid3(uuid.NAMESPACE_DNS, "x")\n', {'md5'}),
    ('a.py', 'from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n'
             'ChaCha20Poly1305(b"k" * 32)\n', {'chacha20-poly1305'}),
    ('a.py', 'from cryptography.hazmat.primitives.asymmetric import x25519\n'
             'x25519.X25519PrivateKey.generate()\n', {'x25519'}),
    ('a.py', 'import importlib\nm = importlib.import_module("cryptography.hazmat.primitives.'
             'asymmetric.mldsa")\ngetattr(m, "MLDSA44PublicKey")\n', {'ml-dsa-44'}),
    ('a.py', 'from cryptography.hazmat.primitives import hashes\nhashes.SHA3_256()\n', {'sha3-256'}),
    ('a.py', 'from cryptography.hazmat.primitives.asymmetric import padding\npadding.PSS(None, 0)\n',
     {'rsassa-pss'}),
    ('a.py', 'from cryptography.hazmat.primitives.kdf.hkdf import HKDF\nHKDF(None, 32, None, None)\n',
     {'hkdf'}),
    ('a.py', 'from cryptography.hazmat.primitives.asymmetric import ec\n'
             'ec.generate_private_key(ec.SECP256R1())\n', {'ec-keygen'}),
    ('a.py', 'import nacl.signing\n', {'pynacl'}),
    ('a.py', 'from Crypto.Cipher import AES\n', {'pycryptodome'}),
    ('a.py', 'NAME = "sha512"\nimport hashlib\nhashlib.pbkdf2_hmac(NAME, b"p", b"s", 1)\n',
     {'pbkdf2-hmac-sha512'}),
    ('a.py', 'import secrets\nsecrets.token_bytes(16)\n', {'os-csprng'}),
    ('a.py', 'from cryptography.hazmat.primitives.asymmetric import ed25519\n', set()),
    ('a.py', 'x = "sha256"\nlabel = "ECDSA"\n', set()),
    ('a.sh', 'openssl genrsa 2048 > k.pem\n', {'openssl-genrsa'}),
    ('a.sh', 'md5sum file\n', {'md5'}),
    ('a.sh', '  # sha1sum appears only in a comment\n', set()),
    ('a.sh', 'openssl dgst -sha384 file\n', {'sha-384'}),
    ('a.ps1', 'Get-FileHash -Algorithm MD5 -LiteralPath $f\n', {'md5'}),
    ('a.ps1', '(Get-FileHash -LiteralPath $f).Hash\n', {'sha-256'}),
])
def test_scanner_detects_each_kind_of_use(path, source, expected):
    assert _algorithms(path, source) == expected


def test_the_rule_table_itself_is_not_a_use_but_its_code_is():
    text = (ROOT / 'tools' / 'rf_cbom.py').read_text(encoding='utf-8')
    uses = {u.algorithm for u in rf_cbom.scan_source('tools/rf_cbom.py', text)[0]}
    assert uses == {'sha-256'}
    assert 'chacha20-poly1305' in {u.algorithm for u in rf_cbom.scan_source('tools/other.py', text)[0]}


def test_an_unlisted_algorithm_fails_the_inventory():
    uses, unresolved = rf_cbom.scan(ROOT)
    extra, _ = rf_cbom.scan_source('core/new.py', 'import hashlib\nhashlib.md5(b"")\n')
    problems = rf_cbom.inventory_problems(uses + extra, unresolved)
    assert any(p.startswith("unlisted algorithm 'md5' used at core/new.py:2") for p in problems)


def test_a_listed_algorithm_that_is_no_longer_used_fails():
    uses, unresolved = rf_cbom.scan(ROOT)
    problems = rf_cbom.inventory_problems([u for u in uses if u.algorithm != 'scrypt'], unresolved)
    assert any("'scrypt' is no longer used" in p for p in problems)


def test_a_hash_name_that_cannot_be_resolved_is_refused():
    uses, unresolved = rf_cbom.scan_source('a.py', 'import hashlib\ndef f(n):\n    return hashlib.new(n)\n')
    assert unresolved and 'not a literal' in unresolved[0]


def test_moved_use_makes_the_committed_cbom_stale(tmp_path):
    doc = tmp_path / rf_cbom.DOC_PATH
    doc.parent.mkdir(parents=True)
    doc.write_text((ROOT / rf_cbom.DOC_PATH).read_text(encoding='utf-8'), encoding='utf-8')
    cbom = tmp_path / rf_cbom.CBOM_PATH
    cbom.parent.mkdir(parents=True)
    cbom.write_text((ROOT / rf_cbom.CBOM_PATH).read_text(encoding='utf-8'), encoding='utf-8')
    uses, _ = rf_cbom.scan(ROOT)
    moved = [u if u.path != 'core/rf_keyseal.py' else u.__class__(u.algorithm, 'core/elsewhere.py',
             u.symbol, u.line, u.provider) for u in uses]
    assert rf_cbom.render_cbom(rf_cbom.build_cbom(moved)) != cbom.read_text(encoding='utf-8')


def test_generation_is_deterministic_and_content_addressed():
    uses, _ = rf_cbom.scan(ROOT)
    first, second = rf_cbom.build_cbom(uses), rf_cbom.build_cbom(uses)
    assert first == second
    assert re.fullmatch(r'urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
                        first['serialNumber'])
    assert 'timestamp' not in first['metadata']


def test_cbom_structure_uses_cyclonedx_cryptographic_assets():
    doc = json.loads((ROOT / rf_cbom.CBOM_PATH).read_text(encoding='utf-8'))
    assert doc['bomFormat'] == 'CycloneDX' and doc['specVersion'] == '1.6'
    assets = [c for c in doc['components'] if c['type'] == 'cryptographic-asset']
    assert {a['bom-ref'] for a in assets} == {f'crypto/algorithm/{r}' for r in rf_cbom.ALGORITHMS}
    refs = {c['bom-ref'] for c in doc['components']}
    for asset in assets:
        props = asset['cryptoProperties']['algorithmProperties']
        assert asset['cryptoProperties']['assetType'] == 'algorithm'
        assert props['primitive'] in rf_cbom.PRIMITIVES
        assert set(props['cryptoFunctions']) <= rf_cbom.FUNCTIONS
        assert asset['evidence']['occurrences'], asset['name']
        names = {p['name'] for p in asset['properties']}
        assert {'rightsframes:cbom:nist-status', 'rightsframes:cbom:cnsa-2.0',
                'rightsframes:cbom:standard'} <= names
    provided = {ref for dep in doc['dependencies'] for ref in dep.get('provides', [])}
    assert provided == {a['bom-ref'] for a in assets}
    assert all(dep['ref'] in refs | {'rightsframes'} for dep in doc['dependencies'])


def test_standing_follows_nist_ir_8547_and_cnsa_2():
    a = rf_cbom.ALGORITHMS
    assert rf_cbom.standing(a['ed25519'], dt.date(2030, 12, 31)) == 'acceptable'
    assert rf_cbom.standing(a['ed25519'], dt.date(2031, 1, 1)) == 'deprecated'
    assert rf_cbom.standing(a['ed25519'], dt.date(2036, 1, 1)) == 'disallowed'
    assert rf_cbom.standing(a['ml-dsa-87'], dt.date(2099, 1, 1)) == 'acceptable'
    for ref in ('ed25519', 'rsassa-pkcs1-v1_5', 'ecdsa'):
        assert a[ref].quantum_vulnerable and (a[ref].deprecated_after, a[ref].disallowed_after) == (2030, 2035)
    assert a['ml-dsa-87'].cnsa2 == 'approved' and a['aes-256-gcm'].cnsa2.startswith('approved')
    assert a['sha-384'].cnsa2 == a['sha-512'].cnsa2 == 'approved'
    for ref in ('ml-dsa-65', 'slh-dsa-sha2-256s', 'sha-256', 'ed25519'):
        assert a[ref].cnsa2.startswith('not approved'), ref


def test_policy_today_2031_and_2036():
    errors, warnings = rf_cbom.policy(dt.date(2026, 12, 11))
    assert errors == [] and warnings == []
    errors, warnings = rf_cbom.policy(dt.date(2031, 1, 1))
    assert [e.split(':')[0] for e in errors] == ['SHA-1']
    assert {w.split(':')[0] for w in warnings} >= {'Ed25519', 'RSASSA-PKCS1-v1_5 (SHA-256/384/512)'}
    errors, warnings = rf_cbom.policy(dt.date(2036, 1, 1))
    assert {e.split(':')[0] for e in errors} == {'Ed25519', 'SHA-1'}
    assert all('legacy use' in w for w in warnings)


def test_cbom_is_valid_cyclonedx_1_6():
    pytest.importorskip('cyclonedx.validation.json')
    assert rf_cbom.validate((ROOT / rf_cbom.CBOM_PATH).read_text(encoding='utf-8')) is None
