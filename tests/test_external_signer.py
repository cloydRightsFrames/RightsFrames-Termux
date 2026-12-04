"""External signers: the node's private keys live in a device; the node verifies every signature.

The "device" here is a stub command holding the keys in its own directory. Its ML-DSA
side signs the precomputed external mu with cryptography's sign_mu, as a KMS in
external-mu mode does, so the mu the node computes is checked against the library's
own FIPS 204 implementation on every signature.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core, rf_signer  # noqa: E402

pytestmark = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA-65')

_spec = importlib.util.spec_from_file_location('rf_verify_signer_test', ROOT / 'verifier' / 'rf_verify.py')
verifier = importlib.util.module_from_spec(_spec)
sys.modules['rf_verify_signer_test'] = verifier
_spec.loader.exec_module(verifier)
_spec = importlib.util.spec_from_file_location('rf_export_signer_test', ROOT / 'tools' / 'rf_export_evidence.py')
exporter = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(exporter)

STUB = r'''
import base64, json, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
device, mode = Path(sys.argv[1]), sys.argv[2]
request = json.loads(sys.stdin.read())
assert request['schema'] == 'rf.sign-request.v1', request
message = base64.b64decode(request['message_b64'])
if mode == 'fail':
    sys.exit('device locked')
if mode == 'garbage':
    print('{"signature_b64": "not base64!"}')
    sys.exit(0)
if request['algorithm'] == 'ed25519':
    key = serialization.load_pem_private_key((device / 'signing_key.pem').read_bytes(), None)
    signature = key.sign(message if mode != 'wrong' else message + b'x')
else:
    key = serialization.load_pem_private_key((device / 'signing_key_mldsa65.pem').read_bytes(), None)
    mu = base64.b64decode(request['external_mu_b64'])
    signature = key.sign_mu(mu) if mode != 'wrong' else key.sign(message)
print(json.dumps({'signature_b64': base64.b64encode(signature).decode()}))
'''


def _point(mp, base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                        ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                        ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'),
                        ('KEY_ID_PATH', base / 'signing_key.id'),
                        ('ANCHOR_PATH', base / 'anchors.jsonl'),
                        ('LOCK_PATH', base / 'anchors.lock')):
        mp.setattr(rf_core, name, value)
    return base


@pytest.fixture
def device_node(tmp_path, monkeypatch):
    """A hybrid node whose private keys were moved into a 'device' after its first anchor."""
    monkeypatch.setenv('RF_PQ_SIGNING', 'on')
    monkeypatch.delenv('RF_KEY_PASSPHRASE', raising=False)
    for variable in rf_signer.COMMAND_VARIABLES.values():
        monkeypatch.delenv(variable, raising=False)
    base = _point(monkeypatch, tmp_path / 'data')
    rf_core.append_entry('evt', {'n': 0})
    rf_core.create_anchor()
    device = tmp_path / 'device'
    device.mkdir()
    for name in ('signing_key.pem', 'signing_key_mldsa65.pem'):
        shutil.move(base / name, device / name)
    stub = tmp_path / 'stub_signer.py'
    stub.write_text(STUB, encoding='utf-8')

    def use(mode: str = 'ok', roles=('ed25519', 'mldsa65')) -> None:
        for role in roles:
            monkeypatch.setenv(rf_signer.COMMAND_VARIABLES[role], f'"{sys.executable}" "{stub}" "{device}" {mode}')
    return {'base': base, 'tmp': tmp_path, 'device': device, 'use': use}


def test_external_mu_matches_the_fips_204_implementation():
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    key = MLDSA65PrivateKey.generate()
    public = key.public_key()
    raw = public.public_bytes_raw()
    for message, context in ((b'a' * 64, b'rf.anchor.v5'), (b'', b''), (b'x', b'c' * 255)):
        mu = rf_signer.external_mu(raw, message, context)
        assert len(mu) == 64
        # A signature over our mu verifies as a signature over (message, context), and the
        # library's own signature over (message, context) verifies against our mu.
        public.verify(key.sign_mu(mu), message, context)
        public.verify_mu(key.sign(message, context), mu)
    # The definition, spelled out: mu = SHAKE256(SHAKE256(pk, 64) || 0 || |ctx| || ctx || M, 64).
    tr = hashlib.shake_256(raw).digest(64)
    assert rf_signer.external_mu(raw, b'm', b'ctx') == hashlib.shake_256(tr + b'\x00\x03ctxm').digest(64)
    with pytest.raises(ValueError, match='at most 255'):
        rf_signer.external_mu(raw, b'm', b'c' * 256)


def test_anchors_signed_by_an_external_device_verify_everywhere(device_node):
    device_node['use']()
    custody = rf_core.key_custody()
    assert custody['ed25519'] == {'external_signer': Path(sys.executable).name}
    assert custody['mldsa65'] == {'external_signer': Path(sys.executable).name}
    rf_core.append_entry('evt', {'n': 1})
    anchor = rf_core.create_anchor()
    assert anchor['schema'] == 'rf.anchor.v4' and anchor['seq'] == 2
    assert rf_core.verify_anchors() == (True, 'verified 2 anchors')
    assert not (device_node['base'] / 'signing_key.pem').exists()
    bundle = device_node['tmp'] / 'b.zip'
    exporter.export_bundle(device_node['base'], bundle)
    report = verifier.verify_bundle(str(bundle), pin_anchors=[(2, anchor['anchor_hash'])], require_pq=True)
    assert report['status'] == 'VERIFIED' and report['trust_level'] == 'anchor_pinned'


@pytest.mark.parametrize('mode, message', [
    ('wrong', 'does not verify with'),
    ('garbage', 'malformed response'),
    ('fail', 'exited with status 1: device locked'),
])
@pytest.mark.parametrize('role', ['ed25519', 'mldsa65'])
def test_a_bad_device_signature_is_never_written(device_node, mode, message, role):
    device_node['use']()
    device_node['use'](mode, roles=(role,))
    before = (device_node['base'] / 'anchors.jsonl').read_bytes()
    rf_core.append_entry('evt', {'n': 1})
    with pytest.raises(rf_signer.SignerError, match=message):
        rf_core.create_anchor()
    assert (device_node['base'] / 'anchors.jsonl').read_bytes() == before
    assert rf_core.verify_anchors()[0]


def test_a_device_that_cannot_run_is_an_error(device_node, monkeypatch):
    device_node['use']()
    monkeypatch.setenv('RF_ED25519_SIGNER_COMMAND', str(device_node['tmp'] / 'no-such-signer'))
    with pytest.raises(rf_signer.SignerError, match='could not run'):
        rf_core.create_anchor()


def test_a_private_key_file_and_an_external_signer_are_ambiguous(device_node):
    device_node['use']()
    shutil.copy2(device_node['device'] / 'signing_key.pem', device_node['base'] / 'signing_key.pem')
    with pytest.raises(ValueError, match='remove one of them'):
        rf_core.create_anchor()


def test_the_public_key_must_be_exported_from_the_device(device_node):
    device_node['use']()
    (device_node['base'] / 'signing_key_mldsa65.pub.pem').unlink()
    with pytest.raises(ValueError, match='public key exported from the signer'):
        rf_core.create_anchor()


def test_a_device_key_that_is_not_the_ledger_key_is_refused(device_node):
    """A swapped device (or public key file) cannot continue someone else's ledger."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    device_node['use']()
    other = Ed25519PrivateKey.generate()
    (device_node['device'] / 'signing_key.pem').write_bytes(other.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (device_node['base'] / 'signing_key.pub.pem').write_bytes(other.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(ValueError, match='signing key identity mismatch'):
        rf_core.create_anchor()


def test_rotation_tools_refuse_external_signers_for_now(device_node):
    device_node['use']()
    with pytest.raises(ValueError, match='external signer'):
        rf_core.prepare_next_keys(device_node['tmp'] / 'kit')
    with pytest.raises(ValueError, match='external signer'):
        rf_core.rotate_keys(device_node['tmp'] / 'kit', device_node['tmp'] / 'kit2')


def test_the_signer_request_is_json_without_secrets(device_node, monkeypatch):
    device_node['use']()
    seen = device_node['tmp'] / 'request.json'
    script = device_node['tmp'] / 'record.py'
    script.write_text('import sys; open(sys.argv[1], "w").write(sys.stdin.read()); sys.exit(3)\n', encoding='utf-8')
    monkeypatch.setenv('RF_MLDSA65_SIGNER_COMMAND', f'"{sys.executable}" "{script}" "{seen}"')
    signer = rf_core.load_or_create_pq_keypair()[0]
    with pytest.raises(rf_signer.SignerError):
        signer.sign(b'h' * 64, b'rf.anchor.v4')
    request = json.loads(seen.read_text(encoding='utf-8'))
    assert set(request) == {'schema', 'algorithm', 'key_id', 'message_b64', 'context_b64', 'external_mu_b64'}
    assert request['algorithm'] == 'ml-dsa-65' and request['key_id'] == signer.key_id
