"""The PKCS#11 signer against a real PKCS#11 token (SoftHSM2), end to end.

A node moves its Ed25519 key into the token by a signed key rotation: the new key is
generated inside the token (sensitive, never extractable), the token proves it holds it,
signs the rotation anchor and every anchor after it through tools/rf_pkcs11_signer.py,
and the independent verifier accepts the result against a pin of the original key.

Skipped where SoftHSM2 or PyKCS11 is missing. CI runs it with RF_REQUIRE_SOFTHSM=1, which
turns a missing token into a failure.
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core, rf_signer  # noqa: E402

SIGNER = ROOT / 'tools' / 'rf_pkcs11_signer.py'
MODULE_CANDIDATES = ('/usr/lib/softhsm/libsofthsm2.so', '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so',
                     '/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so', '/usr/local/lib/softhsm/libsofthsm2.so',
                     '/opt/homebrew/lib/softhsm/libsofthsm2.so')
MODULE = next((path for path in MODULE_CANDIDATES if Path(path).exists()), None)
HAVE_PYKCS11 = importlib.util.find_spec('PyKCS11') is not None
AVAILABLE = bool(MODULE and shutil.which('softhsm2-util') and HAVE_PYKCS11 and rf_core.pq_available())

if os.environ.get('RF_REQUIRE_SOFTHSM') == '1' and not AVAILABLE:
    raise RuntimeError('RF_REQUIRE_SOFTHSM=1 but SoftHSM2, PyKCS11 or ML-DSA support is missing')
pytestmark = pytest.mark.skipif(not AVAILABLE, reason='needs SoftHSM2, PyKCS11 and ML-DSA-65')


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load('rf_verify_pkcs11_test', 'verifier/rf_verify.py')
exporter = _load('rf_export_pkcs11_test', 'tools/rf_export_evidence.py')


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
def token(tmp_path, monkeypatch):
    """A fresh SoftHSM2 token labelled rf-node, and the signer's configuration."""
    store = tmp_path / 'softhsm'
    (store / 'tokens').mkdir(parents=True)
    conf = store / 'softhsm2.conf'
    conf.write_text(f'directories.tokendir = {store / "tokens"}\nobjectstore.backend = file\n'
                    'log.level = ERROR\n', encoding='utf-8')
    monkeypatch.setenv('SOFTHSM2_CONF', str(conf))
    subprocess.run(['softhsm2-util', '--init-token', '--free', '--label', 'rf-node',
                    '--so-pin', '10293847', '--pin', '56473829'], check=True, capture_output=True)
    pin = tmp_path / 'pin'
    pin.write_text('56473829\n', encoding='utf-8')
    pin.chmod(0o600)
    monkeypatch.setenv('RF_PKCS11_MODULE', MODULE)
    monkeypatch.setenv('RF_PKCS11_TOKEN', 'rf-node')
    monkeypatch.setenv('RF_PKCS11_PIN_FILE', str(pin))
    return {'pin': pin}


def _tool(*args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SIGNER), *args], input=stdin, capture_output=True,
                          timeout=60, check=False)


def _generate(label: str, out: Path) -> str:
    out.parent.mkdir(parents=True, exist_ok=True)
    done = _tool('generate', '--label', label, '--out', str(out))
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)['key_id']


def test_a_node_moves_its_ed25519_key_into_a_pkcs11_token_by_rotation(token, tmp_path, monkeypatch):
    monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
    monkeypatch.delenv('RF_KEY_PASSPHRASE', raising=False)
    for variable in rf_signer.COMMAND_VARIABLES.values():
        monkeypatch.delenv(variable, raising=False)
    base = _point(monkeypatch, tmp_path / 'data')
    for n in range(2):
        rf_core.append_entry('evt', {'n': n})
    first = rf_core.create_anchor()
    command = f'"{sys.executable}" "{SIGNER}" sign'

    # The next Ed25519 key is born in the token; the ML-DSA-65 key stays a sealed file.
    kit1 = tmp_path / 'kit1'
    hsm_key = _generate('rf-ed25519-2', kit1 / 'signing_key.pub.pem')
    monkeypatch.setenv('RF_ED25519_SIGNER_COMMAND', command)  # for the token's proof of possession
    prepared = rf_core.prepare_next_keys(kit1, device_roles=('ed25519',))
    assert prepared['key_id'] == hsm_key
    assert prepared['custody'] == {'ed25519': 'device', 'mldsa65': 'file'}
    monkeypatch.delenv('RF_ED25519_SIGNER_COMMAND')
    committed = rf_core.create_anchor()
    assert committed['schema'] == 'rf.anchor.v5'

    monkeypatch.setenv('RF_ED25519_SIGNER_COMMAND', command)
    rotated = rf_core.rotate_keys(kit1, tmp_path / 'kit2')
    assert rotated['status'] == 'rotated' and rotated['key_id'] == hsm_key
    assert not (base / 'signing_key.pem').exists()  # the Ed25519 key now exists only in the token
    rf_core.append_entry('evt', {'n': 2})
    after = rf_core.create_anchor()  # signed by the token
    assert after['key_id'] == hsm_key
    assert rf_core.verify_anchors() == (True, f'verified {after["seq"]} anchors')

    bundle = tmp_path / 'bundle.zip'
    exporter.export_bundle(base, bundle)
    report = verifier.verify_bundle(str(bundle), require_pq=True, pin_key_id=first['key_id'],
                                    pin_anchors=[(committed['seq'], committed['anchor_hash'])])
    assert report['status'] == 'VERIFIED' and report['key_rotations'] == 1
    assert report['key_ids'][-1] == hsm_key

    # The token never lets the private key out.
    import PyKCS11
    lib = PyKCS11.PyKCS11Lib()
    lib.load(MODULE)
    slot = next(s for s in lib.getSlotList(tokenPresent=True) if lib.getTokenInfo(s).label.strip() == 'rf-node')
    session = lib.openSession(slot)
    session.login(token['pin'].read_text(encoding='utf-8').strip())
    try:
        privates = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY),
                                        (PyKCS11.CKA_LABEL, 'rf-ed25519-2')])
        assert len(privates) == 1
        extractable, sensitive = session.getAttributeValue(
            privates[0], [PyKCS11.CKA_EXTRACTABLE, PyKCS11.CKA_SENSITIVE])
        assert extractable is False and sensitive is True
    finally:
        session.logout()
        session.closeSession()


def test_the_signer_answers_only_requests_it_can_serve(token, tmp_path):
    key_id = _generate('rf-ed25519-1', tmp_path / 'one.pub.pem')
    listed = _tool('list')
    assert listed.returncode == 0 and json.loads(listed.stdout) == [{'key_id': key_id, 'label': 'rf-ed25519-1'}]
    exported = tmp_path / 'again.pub.pem'
    assert _tool('export', '--key-id', key_id, '--out', str(exported)).returncode == 0
    assert exported.read_bytes() == (tmp_path / 'one.pub.pem').read_bytes()

    request = {'schema': 'rf.sign-request.v1', 'algorithm': 'ed25519', 'key_id': key_id,
               'message_b64': 'aGVsbG8='}
    signed = _tool('sign', stdin=json.dumps(request).encode())
    assert signed.returncode == 0, signed.stderr
    public = serialization.load_pem_public_key((tmp_path / 'one.pub.pem').read_bytes())
    public.verify(base64.b64decode(json.loads(signed.stdout)['signature_b64']), b'hello')

    for change, message in (({'key_id': 'ed25519:' + '0' * 64}, 'holds no key'),
                            ({'algorithm': 'ml-dsa-65', 'key_id': 'mldsa65:' + '0' * 64}, 'not supported'),
                            ({'algorithm': 'ml-dsa-87', 'key_id': 'mldsa87:' + '0' * 64}, 'ML-DSA-87 over'),
                            ({'algorithm': 'slh-dsa-sha2-256s', 'key_id': 'slhdsa-sha2-256s:' + '0' * 64},
                             'SLH-DSA over PKCS#11 is not supported'),
                            ({'message_b64': 'aGVsbG8'}, 'not base64'),
                            ({'schema': 'other'}, 'is not rf.sign-request.v1')):
        refused = _tool('sign', stdin=json.dumps({**request, **change}).encode())
        assert refused.returncode == 1 and message in refused.stderr.decode()
    assert _tool('generate', '--label', 'rf-ed25519-1', '--out', str(tmp_path / 'dup.pem')).returncode == 1

    token['pin'].write_text('00000000\n', encoding='utf-8')
    refused = _tool('sign', stdin=json.dumps(request).encode())
    assert refused.returncode == 1 and 'login failed' in refused.stderr.decode()
    assert '00000000' not in refused.stderr.decode()
    if os.name == 'posix':
        token['pin'].chmod(0o644)
        refused = _tool('list')
        assert refused.returncode == 1 and 'owner only' in refused.stderr.decode()
