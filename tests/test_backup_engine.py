"""core/rf_backup.py: the format of a backup, what it takes from a node, and what it costs.

termux/rf-backup.sh, which most owners use, is tested in test_rf_backup.py, and the same with
the real rclone and servers of others in test_outside_backups.py.
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import errno
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core import rf_backup, rf_core, rf_keyseal, rf_private  # noqa: E402

PASSPHRASE = b'correct horse battery staple'
NOW = dt.datetime(2026, 12, 30, tzinfo=dt.timezone.utc)
CHUNK = 1000


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    """A cheap key derivation; what it costs is written into each file and tested elsewhere."""
    monkeypatch.setattr(rf_keyseal, 'ARGON2_DEFAULT', {'name': 'argon2id', 'memory_cost': 19456, 'iterations': 2, 'lanes': 1})
    monkeypatch.setattr(rf_keyseal, 'SCRYPT_DEFAULT', {'name': 'scrypt', 'n': 1 << 15, 'r': 8, 'p': 1})


# --- the file ---

def sealed(content: bytes) -> bytes:
    out = io.BytesIO()
    sealing = rf_backup._Sealing(out, PASSPHRASE)
    for begin in range(0, len(content), 700):
        sealing.write(content[begin:begin + 700])
    assert sealing.finish() == hashlib.sha256(out.getvalue()).hexdigest() and sealing.size == len(out.getvalue())
    return out.getvalue()


def opened(blob: bytes, passphrase: bytes = PASSPHRASE) -> bytes:
    return rf_backup._opened(io.BytesIO(blob), passphrase).read()


def parts(blob: bytes) -> tuple[bytes, list[bytes]]:
    """The first line, and the sealed chunks."""
    line, _, body = blob.partition(b'\n')
    size = CHUNK + rf_backup.TAG_BYTES
    return line + b'\n', [body[begin:begin + size] for begin in range(0, len(body), size)]


@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(rf_backup, 'CHUNK_BYTES', CHUNK)


@pytest.mark.parametrize('size', [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 7])
def test_what_was_sealed_opens_whatever_its_size(small, size):
    content = os.urandom(size)
    blob = sealed(content)
    assert opened(blob) == content
    assert blob != sealed(content), 'another salt, nonce and key each time'
    assert len(parts(blob)[1]) == max(1, -(-size // CHUNK))


DAMAGE = {
    'the end is missing': lambda chunks: chunks[:-1],
    'only the first chunk is there': lambda chunks: chunks[:1],
    'half of the last chunk is missing': lambda chunks: [*chunks[:-1], chunks[-1][:len(chunks[-1]) // 2]],
    'nothing is there': lambda chunks: [],
    'one is left out': lambda chunks: [chunks[0], *chunks[2:]],
    'two are swapped': lambda chunks: [chunks[0], chunks[2], chunks[1], chunks[3]],
    'one comes twice': lambda chunks: [chunks[0], chunks[1], *chunks[1:]],
    'something was added': lambda chunks: [*chunks, b'x'],
    'the end comes twice': lambda chunks: [*chunks, chunks[-1]],
    'one bit of the content changed': lambda chunks: [chunks[0], bytes([chunks[1][0] ^ 1]) + chunks[1][1:], *chunks[2:]],
    'one bit of a tag changed': lambda chunks: [chunks[0], chunks[1][:-1] + bytes([chunks[1][-1] ^ 1]), *chunks[2:]],
}


@pytest.mark.parametrize('damage', DAMAGE)
def test_a_file_that_is_not_whole_does_not_open(small, damage):
    line, chunks = parts(sealed(os.urandom(3 * CHUNK + 500)))
    with pytest.raises(rf_backup.BadBackup):
        opened(line + b''.join(DAMAGE[damage](chunks)))


def test_a_chunk_of_another_backup_does_not_fit(small):
    (line, mine), (_, theirs) = parts(sealed(b'a' * 3 * CHUNK)), parts(sealed(b'a' * 3 * CHUNK))
    with pytest.raises(rf_backup.BadBackup):
        opened(line + mine[0] + theirs[1] + mine[2])
    with pytest.raises(rf_backup.BadBackup, match='passphrase does not open it'):
        opened(line + b''.join(mine), b'another passphrase entirely')


@pytest.mark.parametrize('change', [
    {'chunk': CHUNK + 1}, {'chunk': 0}, {'chunk': 1 << 40}, {'chunk': True}, {'aead': 'AES-128-GCM'}, {'schema': 'rf.backup.v1'},
    {'nonce': 'AAAA'}, {'nonce': None}, {'kdf': {'name': 'none'}}, {'kdf': None}, {'more': 1}])
def test_the_first_line_cannot_be_changed(small, change):
    line, chunks = parts(sealed(b'x' * 2 * CHUNK))
    schema, encoded = line.split(b' ')
    header = {**json.loads(base64.b64decode(encoded)), **change}
    line = schema + b' ' + base64.b64encode(rf_keyseal._canonical(header)) + b'\n'
    with pytest.raises(rf_backup.BadBackup):
        opened(line + b''.join(chunks))
    for rest in (b'', b'rf.backup.v3 e30=\n', b'rf.backup.v2 !\n', b'rf.backup.v2 e30=\n', b'rf.backup.v2 ' + b'A' * 9000 + b'\n'):
        with pytest.raises(rf_backup.BadBackup):
            opened(rest + b''.join(chunks))


# --- the archive in it ---

def archive(tmp_path: Path, members: list[tarfile.TarInfo | tuple[str, bytes]], listed: dict | None = None, **manifest) -> Path:
    """A sealed archive with these members, as someone who has the passphrase could make it."""
    out, files = io.BytesIO(), {}
    with tarfile.open(fileobj=out, mode='w:gz') as tar:
        for member in members:
            if isinstance(member, tarfile.TarInfo):
                tar.addfile(member)
                continue
            name, data = member
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            files[name] = [len(data), hashlib.sha256(data).hexdigest()]
        about = json.dumps({'schema': 'rf.backup.v2', 'files': files if listed is None else listed, **manifest}).encode()
        info = tarfile.TarInfo(rf_backup.MANIFEST)
        info.size = len(about)
        tar.addfile(info, io.BytesIO(about))
    path = tmp_path / f'{len(list(tmp_path.iterdir()))}.rfb'
    path.write_bytes(sealed(out.getvalue()))
    return path


def link(name: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = tarfile.SYMTYPE, '/etc'
    return info


def test_an_archive_holds_exactly_what_its_manifest_lists(tmp_path):
    good, out = [('data/ledger.db', b'x'), ('home/daily/run.log', b'')], tmp_path / 'out'
    assert set(rf_backup.unpack(archive(tmp_path, good), PASSPHRASE, out)['files']) == {name for name, _ in good}
    assert (out / 'data' / 'ledger.db').read_bytes() == b'x'
    digest = hashlib.sha256(b'x').hexdigest()
    for listed in ({}, {'data/ledger.db': [1, digest]}, {'data/ledger.db': [1, digest], 'home/daily/run.log': [1, digest]}):
        with pytest.raises(rf_backup.BadBackup, match='exactly the files'):
            rf_backup.unpack(archive(tmp_path, good, listed), PASSPHRASE, tmp_path / f'bad{len(listed)}')
    with pytest.raises(rf_backup.BadBackup, match='exactly the files'):
        rf_backup.unpack(archive(tmp_path, good, schema='rf.backup.v9'), PASSPHRASE, tmp_path / 'other')


@pytest.mark.parametrize('member', [
    ('../evil', b'x'), ('data/../../evil', b'x'), ('/etc/evil', b'x'), ('data//evil', b'x'), ('other/evil', b'x'), ('data/a\nb', b'x'),
    ('data/ledger.db', b'twice'), ('MANIFEST.json', b'{}'), link('data/link')])
def test_a_member_that_does_not_belong_there_is_refused(tmp_path, member):
    path = archive(tmp_path, [('data/ledger.db', b'x'), member])
    with pytest.raises(rf_backup.BadBackup):
        rf_backup.unpack(path, PASSPHRASE, tmp_path / 'root' / 'out')
    assert not list(tmp_path.rglob('evil'))


# --- a node ---

def node(tmp_path: Path, entries: int = 3) -> rf_backup.Settings:
    """A small node with one anchor, made by the node's own code in a process of its own."""
    data = tmp_path / 'data'
    script = ('import sys; sys.path.insert(0, "."); from core import rf_core; rf_core.init_db()\n'
              f'for n in range({entries}): rf_core.append_entry("test.event", {{"n": n}})\n'
              'rf_core.create_anchor()')
    subprocess.run([sys.executable, '-c', script], cwd=ROOT, env={**os.environ, 'RF_DATA_DIR': str(data)}, check=True, timeout=120)
    (tmp_path / 'tmp').mkdir()
    (tmp_path / 'pins').write_text('')
    return rf_backup.Settings(data=data, record=False, temp=str(tmp_path / 'tmp'), keep=2, months=1)


@pytest.fixture
def here(tmp_path, monkeypatch):
    monkeypatch.setenv('RF_KEY_PASSPHRASE', PASSPHRASE.decode())
    return node(tmp_path)


@pytest.fixture
def ledger(here, monkeypatch):
    """The node's own code in this process, working on that node."""
    for name, leaf in (('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'), ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'),
                       ('KEY_ID_PATH', 'signing_key.id'), ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, here.data / leaf)
    monkeypatch.setattr(rf_core, 'DATA_DIR', here.data)
    return rf_core


def run(settings: rf_backup.Settings, command, *args) -> tuple[int, str]:
    said: list[str] = []
    code = command(settings, *args, lambda *line: said.append(' '.join(line)))
    return getattr(code, 'code', code), '\n'.join(said)


def rows(path: Path) -> list[tuple]:
    with contextlib.closing(sqlite3.connect(path)) as conn:
        return conn.execute('SELECT * FROM ledger_entries ORDER BY id').fetchall()


def test_a_backup_restores_on_any_system(tmp_path, here):
    code, said = run(here, rf_backup.backup, tmp_path / 'pins', [str(tmp_path / 'target')])
    assert code == 0 and 'passes the independent verifier: 3 entries, anchors to #1' in said, said
    [made] = (tmp_path / 'target').iterdir()
    assert made.name.endswith('-a00000001.rfb') and made.read_bytes().startswith(b'rf.backup.v2 ')
    assert not list((tmp_path / 'tmp').iterdir()), 'the copies it worked with are gone'
    code, said = run(here, rf_backup.drill, tmp_path / 'pins', [str(tmp_path / 'target')])
    assert code == 0 and 'fetched and restored in' in said, said
    before = {path.name: path.read_bytes() for path in here.data.glob('*.pem')}
    kept = rows(here.data / 'ledger.db')
    shutil.move(here.data, tmp_path / 'lost')
    code, said = run(here, lambda settings, tell: rf_backup.restore(settings, str(tmp_path / 'target'), tmp_path / 'pins', tell,
                                                                    str(tmp_path / 'restored')))
    assert code == 0 and rows(here.data / 'ledger.db') == kept, said
    assert before and {path.name: path.read_bytes() for path in here.data.glob('*.pem')} == before
    assert not (tmp_path / 'restored').exists()


def version_1(files: dict[str, bytes]) -> bytes:
    """An archive as the releases up to 0.8.0 wrote it."""
    listed = {name: [len(data), hashlib.sha256(data).hexdigest()] for name, data in files.items()}
    manifest = json.dumps({'schema': 'rf.backup.v1', 'rf_backup_version': '1.3.0', 'created_at': '2026-12-29T00:00:00Z',
                           'files': listed}).encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
        for name, data in [(rf_backup.MANIFEST, manifest), *files.items()]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    salt, nonce = os.urandom(16), os.urandom(12)
    kdf = {**rf_keyseal.SCRYPT_DEFAULT, 'salt': base64.b64encode(salt).decode()}
    header = rf_keyseal._canonical({'schema': 'rf.backup.v1', 'kdf': kdf, 'aead': 'AES-256-GCM', 'nonce': base64.b64encode(nonce).decode()})
    body = AESGCM(rf_keyseal._derive(PASSPHRASE, kdf, salt)).encrypt(nonce, out.getvalue(), header)
    return b'rf.backup.v1 ' + base64.b64encode(header) + b'\n' + body


def test_a_backup_of_an_older_release_restores(tmp_path, here):
    with contextlib.closing(sqlite3.connect(here.data / 'ledger.db')) as conn:
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    kept = rows(here.data / 'ledger.db')
    blob = version_1({f'data/{path.name}': path.read_bytes() for path in here.data.iterdir()
                      if path.is_file() and not rf_backup.SKIP.search(f'data/{path.name}')})
    old = tmp_path / 'rf-backup-20261229T000000Z-a00000001.rfb'
    shutil.move(here.data, tmp_path / 'lost')

    def restore(settings, tell):
        return rf_backup.restore(settings, str(old), tmp_path / 'pins', tell, str(tmp_path / 'restored'))

    old.write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    with pytest.raises(rf_backup.BadBackup):
        run(here, restore)
    assert not here.data.exists() and not (tmp_path / 'restored').exists()
    old.write_bytes(blob)
    code, said = run(here, restore)
    assert code == 0 and rows(here.data / 'ledger.db') == kept, said


def test_a_backup_is_the_node_of_one_moment_while_entries_and_anchors_are_written(tmp_path, here, ledger):
    """The copies are made after the lock is free: nobody waits, and nothing newer comes along."""
    stop, written = threading.Event(), []

    def write():
        while not stop.is_set():
            written.append(ledger.append_entry('test.meanwhile', {'n': len(written)})['id'])
            if len(written) % 5 == 0:
                ledger.create_anchor()

    (tmp_path / 'copies').mkdir()
    writer = threading.Thread(target=write)
    with rf_backup.snapshot(here, tmp_path / 'copies') as taken:
        writer.start()
        while len(written) < 12:  # an anchor and entries after the moment of the backup
            time.sleep(0.01)
        path = tmp_path / f'rf-backup-20261230T000000Z-a{taken.anchor:08d}.rfb'
        rf_backup.pack(path, taken.files, PASSPHRASE, NOW, 'test')
    stop.set()
    writer.join()
    assert len(rows(here.data / 'ledger.db')) > 14
    manifest = rf_backup.unpack(path, PASSPHRASE, tmp_path / 'out')
    report = rf_backup.check(tmp_path / 'out', PASSPHRASE, None, tmp_path)
    assert (report.entries, report.anchors, taken.anchor) == (3, 1, 1) and 'data/ledger.db' in manifest['files']


def test_what_is_only_there_for_a_while_is_not_saved(tmp_path, here):
    for name in ('exports/bundle.zip', 'tmp/x/copy.db', 'x.part'):
        (here.data / name).parent.mkdir(parents=True, exist_ok=True)
        (here.data / name).write_text('x')
    (here.data / 'witnesses.conf').write_text('# mine\n')
    (tmp_path / 'copies').mkdir()
    with rf_backup.snapshot(here, tmp_path / 'copies') as taken:
        names = {file.name for file in taken.files}
    assert {'data/ledger.db', 'data/anchors.jsonl', 'data/signing_key.pem', 'data/witnesses.conf'} <= names
    assert not {name for name in names if 'exports' in name or '/tmp/' in name or name.endswith(('.part', '.lock', '-wal', '-shm'))}


@pytest.mark.usefixtures('ledger')
def test_a_damaged_private_part_is_reported_and_keeps_nothing_from_being_saved(tmp_path, here):
    entry = rf_private.append('test.private', {}, {'name': 'Ada'})
    with contextlib.closing(sqlite3.connect(here.data / 'ledger.db')) as conn, conn:
        conn.execute("UPDATE private_parts SET content = replace(content, 'Ada', 'Eve')")
    code, said = run(here, rf_backup.backup, tmp_path / 'pins', [str(tmp_path / 'target')])
    assert code == 4 and f'entry {entry["id"]}' in said and 'copy read back byte for byte' in said, said


@pytest.mark.parametrize('keep, months, expected', [
    (2, 0, [7, 8, 9]), (2, 1, [4, 7, 8, 9]), (1, 9, [0, 2, 4, 9]), (3, 2, [2, 4, 6, 7, 8, 9])])
def test_which_backups_stay(keep, months, expected):
    """The newest, the last of each day, the first of each month: here ten backups of three months."""
    days = ['20261010T01', '20261010T09', '20261111T01', '20261111T09', '20261201T01', '20261201T09', '20261202T01', '20261203T01',
            '20261204T01', '20261204T09']
    names = [f'rf-backup-{day}0000Z-a00000001.rfb' for day in days]
    assert [names.index(name) for name in sorted(rf_backup.kept(names, keep, months))] == expected


# --- what it costs, and what a run that broke off leaves ---

@pytest.mark.skipif(sys.platform != 'linux', reason='limits a process as Linux does')
def test_a_record_larger_than_the_memory_is_saved_and_restored(tmp_path):
    settings = node(tmp_path)
    with open(settings.data / 'large.bin', 'wb') as handle:
        handle.truncate(1 << 30)
    # A gigabyte is more than either process may use altogether, and the proof reads all of it.
    limited = ('import resource, runpy, sys; resource.setrlimit(resource.RLIMIT_AS, (700 << 20, 700 << 20)); '
               'sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name="__main__")')
    env = {**os.environ, 'RF_DATA_DIR': str(settings.data), 'RF_KEY_PASSPHRASE': PASSPHRASE.decode(), 'RF_BACKUP_TMP': settings.temp,
           'RF_BACKUP_RECORD': '0'}
    done = subprocess.run([sys.executable, '-c', limited, str(ROOT / 'tools' / 'rf_backup.py'), 'backup', str(tmp_path / 'pins'),
                           str(tmp_path / 'target')], env=env, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0 and 'copy read back byte for byte' in done.stdout, done.stdout + done.stderr


@pytest.mark.skipif(rf_backup.fcntl is None, reason='without locks, only what is a day old goes')
def test_the_next_run_deletes_the_copies_of_one_that_was_killed(tmp_path, here):
    base = tmp_path / 'tmp'
    killed, running, fresh, other = (base / name for name in ('rf-backup-killed', 'rf-backup-running', 'rf-backup-fresh', 'mine'))
    for folder in (killed, running, fresh, other):
        folder.mkdir()
        (folder / 'ledger.db').write_text('x')
    with rf_backup._hold(running):
        for folder in (killed, running, other):
            os.utime(folder, (time.time() - 3600,) * 2)
        with rf_backup._workspace(here) as mine:
            assert sorted(base.iterdir()) == sorted([mine, running, fresh, other])
    assert sorted(base.iterdir()) == sorted([running, fresh, other])


@pytest.mark.skipif(os.name == 'nt' or shutil.which('timeout') is None, reason='needs the timeout command; Windows ends a process '
                                                                                'without telling it')
def test_a_run_that_is_told_to_stop_leaves_no_copies(tmp_path, here):
    with open(here.data / 'large.bin', 'wb') as handle:
        handle.truncate(1 << 30)  # so that it is still at work when it is stopped
    env = {**os.environ, 'RF_DATA_DIR': str(here.data), 'RF_BACKUP_TMP': here.temp, 'RF_BACKUP_RECORD': '0'}
    command = [sys.executable, str(ROOT / 'tools' / 'rf_backup.py'), 'backup', str(tmp_path / 'pins'), str(tmp_path / 'target')]
    done = subprocess.run(['timeout', '-s', 'TERM', '1.5', *command], env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode == 124, done.stdout + done.stderr
    assert not (tmp_path / 'target').exists() and not list((tmp_path / 'tmp').iterdir())


def test_a_disk_that_is_full_says_what_is_needed(tmp_path, here, monkeypatch):
    def full(path, *_):
        raise OSError(errno.ENOSPC, 'No space left on device', str(path))

    monkeypatch.setattr(rf_backup, 'pack', full)
    with pytest.raises(rf_backup.BadBackup, match='about twice the size of the data directory'):
        run(here, rf_backup.backup, tmp_path / 'pins', [str(tmp_path / 'target')])
    monkeypatch.undo()
    monkeypatch.setenv('RF_KEY_PASSPHRASE', PASSPHRASE.decode())
    # A full target is another matter: the others get their copy.
    monkeypatch.setattr(rf_backup.os, 'replace', lambda part, name: full(name))
    code, said = run(here, rf_backup.backup, tmp_path / 'pins', [str(tmp_path / 'target')])
    assert code == 2 and 'not backed up: ' in said and 'No space left on device' in said, said
