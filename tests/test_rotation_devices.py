"""Key rotation with keys held in a device (HSM, KMS): into, between and out of devices.

The "device" is a stub signer command that holds any number of keys and signs with the
one whose public key hashes to the requested key id, as a wrapper around a real HSM or
KMS does. Its ML-DSA side signs the precomputed external mu with cryptography's
sign_mu. Every ledger is also checked by the independent verifier.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_core, rf_signer  # noqa: E402


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load('rf_verify_rotation_devices_test', 'verifier/rf_verify.py')
exporter = _load('rf_export_rotation_devices_test', 'tools/rf_export_evidence.py')
rotate_tool = _load('rf_rotate_keys_devices_test', 'tools/rf_rotate_keys.py')

pytestmark = pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA-65')

DEVICE = r'''
import base64, hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
device = Path(sys.argv[1])
request = json.loads(sys.stdin.read())
assert request['schema'] == 'rf.sign-request.v1', request
with (device / 'requests.log').open('a', encoding='utf-8') as log:
    log.write(request['key_id'] + '\n')
if (device / 'LOCKED').exists():
    sys.exit('device locked')
prefix = 'ed25519:' if request['algorithm'] == 'ed25519' else 'mldsa65:'
for path in sorted(device.glob('*.key')):
    key = serialization.load_pem_private_key(path.read_bytes(), None)
    if (request['algorithm'] == 'ed25519') != isinstance(key, Ed25519PrivateKey):
        continue
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if prefix + hashlib.sha256(raw).hexdigest() == request['key_id']:
        break
else:
    sys.exit('this device holds no key ' + request['key_id'])
message = base64.b64decode(request['message_b64'])
if request['algorithm'] == 'ed25519':
    signature = key.sign(message)
else:
    signature = key.sign_mu(base64.b64decode(request['external_mu_b64']))
print(json.dumps({'signature_b64': base64.b64encode(signature).decode()}))
'''

PUBLIC_NAMES = {'ed25519': 'signing_key.pub.pem', 'mldsa65': 'signing_key_mldsa65.pub.pem'}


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


class World:
    """A hybrid node with key files and one v4 anchor, plus a device beside it."""

    def __init__(self, tmp: Path, monkeypatch):
        self.tmp, self.mp = tmp, monkeypatch
        monkeypatch.setenv('RF_PQ_SIGNING', 'auto')
        monkeypatch.delenv('RF_KEY_PASSPHRASE', raising=False)
        self.disconnect()
        self.base = _point(monkeypatch, tmp / 'data')
        self.n = 0
        self.first = self.grow(2)
        assert self.first['schema'] == 'rf.anchor.v4'
        self.device = tmp / 'device'
        self.device.mkdir()
        self.stub = tmp / 'device_signer.py'
        self.stub.write_text(DEVICE, encoding='utf-8')

    def grow(self, count: int = 1) -> dict:
        for _ in range(count):
            rf_core.append_entry('evt', {'n': self.n})
            self.n += 1
        return rf_core.create_anchor()

    def connect(self, roles=('ed25519', 'mldsa65')) -> None:
        for role in roles:
            self.mp.setenv(rf_signer.COMMAND_VARIABLES[role], f'"{sys.executable}" "{self.stub}" "{self.device}"')

    def disconnect(self, roles=('ed25519', 'mldsa65')) -> None:
        for role in roles:
            self.mp.delenv(rf_signer.COMMAND_VARIABLES[role], raising=False)

    def device_key(self, role: str, kit: Path, *, keep: bool = True) -> tuple[str, Path]:
        """Generate a key inside the device and export its public key into `kit`."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        key = Ed25519PrivateKey.generate() if role == 'ed25519' else MLDSA65PrivateKey.generate()
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        key_id = ('ed25519:' if role == 'ed25519' else 'mldsa65:') + hashlib.sha256(raw).hexdigest()
        held = self.device / f'{key_id.replace(":", "-")}.key'
        if keep:
            held.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        kit.mkdir(parents=True, exist_ok=True)
        (kit / PUBLIC_NAMES[role]).write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        return key_id, held

    def device_kit(self, name: str, roles=('ed25519', 'mldsa65')) -> tuple[Path, dict]:
        kit = self.tmp / name
        return kit, {role: self.device_key(role, kit) for role in roles}

    def requests(self) -> str:
        log = self.device / 'requests.log'
        return log.read_text(encoding='utf-8') if log.exists() else ''

    def bundle(self, **kwargs) -> dict:
        out = self.tmp / 'bundle.zip'
        out.unlink(missing_ok=True)
        exporter.export_bundle(self.base, out)
        return verifier.verify_bundle(str(out), require_pq=True, **kwargs)


@pytest.fixture
def world(tmp_path, monkeypatch) -> World:
    return World(tmp_path, monkeypatch)


def _healthy() -> None:
    assert rf_core.verify_chain()[0]
    ok, reason = rf_core.verify_anchors()
    assert ok, reason
    assert rf_core.verify_existing_ledger()[1][0]


def _migrate_into_device(world: World, next_in_device: bool = False) -> dict:
    """Key files -> device keys by a planned rotation; returns the steps' results."""
    kit1, _ = world.device_kit('kit1')
    world.connect()  # for the device's proof of possession; the node still signs with key files
    prepared = rf_core.prepare_next_keys(kit1, device_roles=('ed25519', 'mldsa65'))
    world.disconnect()
    committed = world.grow()
    world.connect()
    kit2 = world.tmp / 'kit2'
    roles = ()
    if next_in_device:
        kit2, _ = world.device_kit('kit2')
        roles = ('ed25519', 'mldsa65')
    rotated = rf_core.rotate_keys(kit1, kit2, new_device_roles=roles)
    return {'kit1': kit1, 'kit2': kit2, 'prepared': prepared, 'committed': committed, 'rotated': rotated}


def test_key_files_move_into_a_device_by_a_planned_rotation(world):
    steps = _migrate_into_device(world)
    prepared, committed, rotated = steps['prepared'], steps['committed'], steps['rotated']
    assert prepared['custody'] == {'ed25519': 'device', 'mldsa65': 'device'}
    # The kit holds public keys only, and the device proved it holds both private keys.
    assert sorted(p.name for p in steps['kit1'].iterdir()) == [
        'rf-next-key.json', 'signing_key.pub.pem', 'signing_key_mldsa65.pub.pem']
    log = world.requests()
    assert prepared['key_id'] in log and prepared['pq_key_id'] in log
    assert committed['schema'] == 'rf.anchor.v5' and committed['next_key_digest'] == prepared['next_key_digest']

    assert rotated['status'] == 'rotated' and rotated['mode'] == 'planned'
    assert rotated['committed_in_advance'] is True
    assert rotated['custody'] == {'ed25519': 'device', 'mldsa65': 'device'}
    assert rotated['new_kit_custody'] == {'ed25519': 'file', 'mldsa65': 'file'}
    assert rotated['notes'] == ['the ed25519 key is held in a device: keep RF_ED25519_SIGNER_COMMAND set for the node',
                                'the mldsa65 key is held in a device: keep RF_MLDSA65_SIGNER_COMMAND set for the node']
    # The retired key files are gone; only the device can sign as the node now.
    assert not (world.base / 'signing_key.pem').exists()
    assert not (world.base / 'signing_key_mldsa65.pem').exists()
    _healthy()
    after = world.grow()
    assert after['key_id'] == prepared['key_id'] and after['pq_key_id'] == prepared['pq_key_id']
    assert rf_core.key_status()['custody'] == {'ed25519': 'device', 'mldsa65': 'device'}
    report = world.bundle(pin_key_id=world.first['key_id'],
                          pin_anchors=[(committed['seq'], committed['anchor_hash'])])
    assert report['status'] == 'VERIFIED' and report['key_rotations'] == 1
    assert report['key_ids'][-1] == prepared['key_id']

    # Without its signer command the node refuses to sign, and never makes a key of its own.
    world.disconnect()
    rf_core.append_entry('evt', {'n': 'later'})
    with pytest.raises(ValueError, match='refusing to create a new key'):
        rf_core.create_anchor()
    assert not (world.base / 'signing_key.pem').exists()


def test_device_to_device_then_recovery_without_the_lost_device_keys_then_back_to_files(world):
    steps = _migrate_into_device(world, next_in_device=True)
    assert steps['rotated']['new_kit_custody'] == {'ed25519': 'device', 'mldsa65': 'device'}
    world.grow()

    # Device keys -> new device keys, planned: the device signs as both the old and the new keys.
    kit3, held3 = world.device_kit('kit3')
    before = world.requests().count('\n')
    second = rf_core.rotate_keys(steps['kit2'], kit3, new_device_roles=('ed25519', 'mldsa65'))
    assert second['mode'] == 'planned' and second['previous_key_id'] == steps['prepared']['key_id']
    asked = world.requests().splitlines()[before:]
    assert steps['prepared']['key_id'] in asked and second['key_id'] in asked  # old and new keys signed
    _healthy()
    world.grow()

    # The device loses the current keys (wiped, stolen): recover to the committed kit3 keys.
    current_ids = {second['key_id'], second['pq_key_id']}
    for path in world.device.glob('*.key'):
        if path.stem.replace('-', ':', 1) in current_ids:
            path.unlink()
    with pytest.raises(rf_signer.SignerError, match='holds no key'):
        rf_core.rotate_keys(kit3, world.tmp / 'kit4')  # planned needs the lost keys
    assert not (world.tmp / 'kit4' / 'rf-next-key.json').exists()  # the failed attempt left no kit
    recovered = rf_core.rotate_keys(kit3, world.tmp / 'kit4', recovery=True)
    assert recovered['mode'] == 'recovery' and recovered['custody'] == {'ed25519': 'device', 'mldsa65': 'device'}
    _healthy()
    world.grow()

    # Back to key files (kit4 was generated as files): the node must stop using the device.
    back = rf_core.rotate_keys(world.tmp / 'kit4', world.tmp / 'kit5')
    assert back['custody'] == {'ed25519': 'file', 'mldsa65': 'file'}
    assert back['notes'] == ['the ed25519 key is now a file in the data directory: unset RF_ED25519_SIGNER_COMMAND for the node',
                             'the mldsa65 key is now a file in the data directory: unset RF_MLDSA65_SIGNER_COMMAND for the node']
    assert (world.base / 'signing_key.pem').exists() and (world.base / 'signing_key_mldsa65.pem').exists()
    rf_core.append_entry('evt', {'n': 'x'})
    with pytest.raises(ValueError, match='remove one of them'):
        rf_core.create_anchor()  # a key file and a signer command are ambiguous
    world.disconnect()
    _healthy()
    world.grow()

    report = world.bundle(pin_key_id=world.first['key_id'],
                          pin_anchors=[(steps['committed']['seq'], steps['committed']['anchor_hash'])])
    assert report['status'] == 'VERIFIED' and report['key_rotations'] == 4
    assert [r['mode'] for r in rf_core.key_status()['rotations']] == ['planned', 'planned', 'recovery', 'planned']
    assert held3  # the kit3 keys stayed in the device throughout


def test_one_key_in_a_device_and_one_in_a_file(world):
    kit1 = world.tmp / 'kit1'
    world.device_key('mldsa65', kit1)
    world.connect(roles=('mldsa65',))
    prepared = rf_core.prepare_next_keys(kit1, device_roles=['mldsa65'])
    assert prepared['custody'] == {'ed25519': 'file', 'mldsa65': 'device'}
    assert (kit1 / 'signing_key.pem').exists() and not (kit1 / 'signing_key_mldsa65.pem').exists()
    world.disconnect()
    world.grow()
    world.connect(roles=('mldsa65',))
    rotated = rf_core.rotate_keys(kit1, world.tmp / 'kit2')
    assert rotated['custody'] == {'ed25519': 'file', 'mldsa65': 'device'}
    assert (world.base / 'signing_key.pem').exists() and not (world.base / 'signing_key_mldsa65.pem').exists()
    _healthy()
    world.grow()
    assert world.bundle(pin_key_id=world.first['key_id'])['status'] == 'VERIFIED'


def test_kits_made_before_keys_could_live_in_a_device_still_rotate(world):
    kit1 = world.tmp / 'kit1'
    rf_core.prepare_next_keys(kit1)
    manifest = kit1 / 'rf-next-key.json'
    record = json.loads(manifest.read_text(encoding='utf-8'))
    del record['custody']  # as written by v0.5.0
    manifest.write_text(json.dumps(record), encoding='utf-8')
    world.grow()
    assert rf_core.rotate_keys(kit1, world.tmp / 'kit2')['custody'] == {'ed25519': 'file', 'mldsa65': 'file'}
    _healthy()


def test_the_device_must_prove_it_holds_the_key_before_anything_is_committed(world):
    kit = world.tmp / 'kit1'
    world.device_key('ed25519', kit)
    world.device_key('mldsa65', kit, keep=False)  # a public key whose private key the device lacks
    world.connect()
    with pytest.raises(rf_signer.SignerError, match='holds no key'):
        rf_core.prepare_next_keys(kit, device_roles=('ed25519', 'mldsa65'))
    assert not (world.base / 'next_key.json').exists()
    assert not (kit / 'rf-next-key.json').exists()
    world.disconnect()
    assert world.grow()['schema'] == 'rf.anchor.v4'  # nothing was committed


def test_device_kit_refusals(world):
    kit = world.tmp / 'kit1'
    world.connect()
    with pytest.raises(ValueError, match='first export its public key'):
        rf_core.prepare_next_keys(kit, device_roles=('mldsa65',))
    world.device_key('mldsa65', kit)
    (kit / 'signing_key_mldsa65.pem').write_text('a private key next to a device key\n', encoding='utf-8')
    with pytest.raises(ValueError, match='holds only its public key'):
        rf_core.prepare_next_keys(kit, device_roles=('mldsa65',))
    (kit / 'signing_key_mldsa65.pem').unlink()
    with pytest.raises(ValueError, match='unknown key role'):
        rf_core.prepare_next_keys(kit, device_roles=('rsa',))
    # The node's own current key exported by mistake: committing to it would end rotation.
    reused = world.tmp / 'reused'
    reused.mkdir()
    (reused / 'signing_key_mldsa65.pub.pem').write_bytes((world.base / 'signing_key_mldsa65.pub.pem').read_bytes())
    with pytest.raises(ValueError, match='used before'):
        rf_core.prepare_next_keys(reused, device_roles=('mldsa65',))
    world.disconnect()
    with pytest.raises(ValueError, match='set RF_MLDSA65_SIGNER_COMMAND'):
        rf_core.prepare_next_keys(kit, device_roles=('mldsa65',))
    assert not (world.base / 'next_key.json').exists()


def test_a_device_failure_during_a_rotation_writes_nothing_and_the_same_command_works_later(world):
    kit1, _ = world.device_kit('kit1')
    world.connect()
    rf_core.prepare_next_keys(kit1, device_roles=('ed25519', 'mldsa65'))
    world.disconnect()
    world.grow()
    world.connect()
    anchors = (world.base / 'anchors.jsonl').read_bytes()
    (world.device / 'LOCKED').write_text('', encoding='utf-8')
    with pytest.raises(rf_signer.SignerError, match='device locked'):
        rf_core.rotate_keys(kit1, world.tmp / 'kit2')
    assert (world.base / 'anchors.jsonl').read_bytes() == anchors
    assert (world.base / 'signing_key.pem').exists()  # the old keys are untouched
    assert list((world.tmp / 'kit2').iterdir()) == []  # the new kit no anchor committed to is gone
    (world.device / 'LOCKED').unlink()
    assert rf_core.rotate_keys(kit1, world.tmp / 'kit2')['status'] == 'rotated'
    _healthy()


def test_a_public_key_without_its_private_key_is_never_replaced_by_a_new_key(world):
    (world.base / 'signing_key.pem').unlink()
    rf_core.append_entry('evt', {'n': 'x'})
    with pytest.raises(ValueError, match='set RF_ED25519_SIGNER_COMMAND'):
        rf_core.create_anchor()
    assert not (world.base / 'signing_key.pem').exists()


def test_the_command_line_tool_with_device_keys(world, capsys):
    data = ['--data-dir', str(world.base)]
    kit1, _ = world.device_kit('kit1')
    world.connect()
    assert rotate_tool.main(data + ['prepare', '--kit', str(kit1), '--device', 'ed25519',
                                    '--device', 'mldsa65']) == 0
    assert '"device"' in capsys.readouterr().out
    world.disconnect()
    world.grow()
    world.connect()
    (world.device / 'LOCKED').write_text('', encoding='utf-8')
    assert rotate_tool.main(data + ['rotate', '--kit', str(kit1), '--new-kit', str(world.tmp / 'kit2')]) == 1
    assert 'device locked' in capsys.readouterr().err
    (world.device / 'LOCKED').unlink()
    assert rotate_tool.main(data + ['rotate', '--kit', str(kit1), '--new-kit', str(world.tmp / 'kit2')]) == 0
    out = capsys.readouterr()
    assert '"status": "rotated"' in out.out
    assert 'keep RF_ED25519_SIGNER_COMMAND set for the node' in out.err
    assert rotate_tool.main(data + ['status']) == 0
    assert json.loads(capsys.readouterr().out)['custody'] == {'ed25519': 'device', 'mldsa65': 'device'}
