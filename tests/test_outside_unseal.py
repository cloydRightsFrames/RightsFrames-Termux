"""What the node seals with its passphrase, opened without any code of RightsFrames.

tests/outside/unseal is a small program in Go that was written from the descriptions of the two
formats: it opens signing keys and backups with Go's own cryptography. OpenSSL then says which
public key belongs to a key that was opened.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core import rf_backup, rf_keyseal  # noqa: E402
from outside_programs import find, needs, needs_openssl, openssl  # noqa: E402
from test_backup_engine import CHUNK, DAMAGE, NOW, PASSPHRASE, node, parts, run, version_1  # noqa: E402

pytestmark = needs('unseal')

KEYS = {'ed25519': ('signing_key.pem', 'signing_key.pub.pem'),
        'mldsa87': ('signing_key_mldsa87.pem', 'signing_key_mldsa87.pub.pem'),
        'slhdsa': ('signing_key_slhdsa.pem', 'signing_key_slhdsa.pub.pem')}
QUICK = {'ARGON2_DEFAULT': {'name': 'argon2id', 'memory_cost': 19456, 'iterations': 2, 'lanes': 1},
         'SCRYPT_DEFAULT': {'name': 'scrypt', 'n': 1 << 15, 'r': 8, 'p': 1}}


@pytest.fixture
def quick(monkeypatch):
    for name, cost in QUICK.items():
        monkeypatch.setattr(rf_keyseal, name, cost)


def unseal(*args: object, passphrase: bytes = PASSPHRASE) -> subprocess.CompletedProcess:
    return subprocess.run([find('unseal'), *map(str, args)], input=passphrase + b'\n', capture_output=True, timeout=120, check=False)


def tree(folder: Path) -> dict[str, bytes]:
    return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob('*') if path.is_file()}


# --- keys ---

@needs_openssl()
@pytest.mark.suite_v6
def test_every_sealed_key_of_a_node_opens_and_is_the_pair_of_its_public_key(tmp_path, monkeypatch):
    """With the cost that a node really uses."""
    monkeypatch.setenv('RF_KEY_PASSPHRASE', PASSPHRASE.decode())
    data = node(tmp_path).data
    for private, public in KEYS.values():
        assert (data / private).read_bytes().startswith(rf_keyseal.PEM_BEGIN)
        assert rf_keyseal.describe((data / private).read_bytes())['kdf'] == 'argon2id'
        done = unseal('key', data / private)
        assert done.returncode == 0, done.stderr
        said = subprocess.run([openssl(), 'pkey', '-inform', 'DER', '-pubout'], input=done.stdout, capture_output=True, check=True, timeout=60)
        assert said.stdout == (data / public).read_bytes()
        refused = unseal('key', data / private, passphrase=PASSPHRASE + b'!')
        assert refused.returncode == 1 and refused.stdout == b'' and b'authentication failed' in refused.stderr


@pytest.mark.parametrize('kdf', ['argon2id', 'scrypt'])
def test_a_sealed_key_that_was_changed_opens_nowhere(tmp_path, quick, kdf):
    secret, path = os.urandom(500), tmp_path / 'key.pem'
    sealed = rf_keyseal.seal_der(secret, PASSPHRASE, 'ed25519', kdf)
    path.write_bytes(sealed)
    assert unseal('key', path).stdout == secret == rf_keyseal.unseal_der(sealed, PASSPHRASE, 'ed25519')

    document = json.loads(base64.b64decode(b''.join(sealed.splitlines()[1:-1])))
    header = document['header']
    costs = {'argon2id': [('iterations', 3), ('lanes', 2), ('memory_cost', 20000)], 'scrypt': [('p', 2), ('n', 1 << 16), ('r', 9)]}
    changed = [{**header, 'role': 'mldsa87'}, {**header, 'nonce': base64.b64encode(os.urandom(12)).decode()},
               {**header, 'kdf': {**header['kdf'], 'salt': base64.b64encode(os.urandom(16)).decode()}},
               *({**header, 'kdf': {**header['kdf'], name: value}} for name, value in costs[kdf])]
    text = base64.b64decode(document['ciphertext'])
    documents = [{**document, 'header': other} for other in changed] + [
        {**document, 'ciphertext': base64.b64encode(other).decode()}
        for other in (bytes([text[0] ^ 1]) + text[1:], text[:-1] + bytes([text[-1] ^ 0x80]), text[:-1], text + b'\0', b'')]
    for other in documents:
        body = base64.encodebytes(rf_keyseal._canonical(other))
        path.write_bytes(rf_keyseal.PEM_BEGIN + b'\n' + body + rf_keyseal.PEM_END + b'\n')
        for role in ('ed25519', 'mldsa87'):
            with pytest.raises(rf_keyseal.SealedKeyError):
                rf_keyseal.unseal_der(path.read_bytes(), PASSPHRASE, role)
        assert unseal('key', path).returncode == 1


# --- backups ---

def test_a_backup_of_a_node_unpacks_to_the_same_files(tmp_path, monkeypatch):
    monkeypatch.setenv('RF_KEY_PASSPHRASE', PASSPHRASE.decode())
    here = node(tmp_path)
    (here.data / 'large.bin').write_bytes(os.urandom(5 * rf_backup.CHUNK_BYTES // 2))
    code, said = run(here, rf_backup.backup, tmp_path / 'pins', [str(tmp_path / 'target')])
    assert code == 0, said
    [made] = (tmp_path / 'target').iterdir()
    done = unseal('backup', made, tmp_path / 'out')
    assert done.returncode == 0, done.stderr
    rf_backup.unpack(made, PASSPHRASE, tmp_path / 'ours')
    found = tree(tmp_path / 'out')
    assert found == tree(tmp_path / 'ours') and done.stdout == b'%d files, each as the backup lists it\n' % len(found)
    assert {'data/ledger.db', 'data/anchors.jsonl', 'data/signing_key.pem', 'data/large.bin'} <= set(found)
    assert found['data/large.bin'] == (here.data / 'large.bin').read_bytes()
    assert unseal('backup', made, tmp_path / 'other', passphrase=b'another passphrase entirely').returncode == 1
    assert unseal('backup', made, tmp_path / 'out').returncode == 1, 'never into a folder that is there'


@pytest.fixture
def files() -> dict[str, bytes]:
    return {'data/ledger.db': os.urandom(3 * CHUNK), 'data/a/b.txt': b'', 'home/daily/run.log': os.urandom(CHUNK)}


def test_a_backup_that_is_not_whole_opens_nowhere(tmp_path, quick, monkeypatch, files):
    monkeypatch.setattr(rf_backup, 'CHUNK_BYTES', CHUNK)
    path = tmp_path / 'whole.rfb'
    rf_backup.pack(path, [rf_backup._File(name, len(data), data) for name, data in files.items()], PASSPHRASE, NOW, 'test')
    assert unseal('backup', path, tmp_path / 'whole').returncode == 0 and tree(tmp_path / 'whole') == files
    line, chunks = parts(path.read_bytes())
    assert len(chunks) > 4
    header = json.loads(base64.b64decode(line.split()[1]))
    lines = {'the size of the pieces': {'chunk': CHUNK - 1}, 'the nonce': {'nonce': base64.b64encode(os.urandom(7)).decode()},
             'the salt': {'kdf': {**header['kdf'], 'salt': base64.b64encode(os.urandom(16)).decode()}}}
    cases = {name: line + b''.join(damage(chunks)) for name, damage in DAMAGE.items()} | {
        name: b'rf.backup.v2 ' + base64.b64encode(rf_keyseal._canonical({**header, **change})) + b'\n' + b''.join(chunks)
        for name, change in lines.items()}
    for number, (name, blob) in enumerate(cases.items()):
        path.write_bytes(blob)
        with pytest.raises(rf_backup.BadBackup):
            rf_backup.unpack(path, PASSPHRASE, tmp_path / f'ours{number}')
        assert unseal('backup', path, tmp_path / f'out{number}').returncode == 1, name


def test_a_backup_of_the_releases_up_to_0_8_0(tmp_path, quick, files):
    path, blob = tmp_path / 'old.rfb', version_1(files)
    path.write_bytes(blob)
    assert unseal('backup', path, tmp_path / 'out').returncode == 0 and tree(tmp_path / 'out') == files
    path.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    assert unseal('backup', path, tmp_path / 'other').returncode == 1
