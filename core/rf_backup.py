"""Backups of a node that are proven to restore: the engine of termux/rf-backup.sh and of the
server edition.

A backup is one file, rf-backup-<UTC time>-a<newest anchor>.rfb: the data directory and, on a
phone, the node's own records, as of one moment, sealed with the key passphrase. Before it is
sent it is opened, unpacked into an empty folder and checked there: every signing key opens and
is the pair of its public key, and the independent verifier accepts the ledger with every public
pin. Each copy is read back and compared. Nothing is ever held in memory as a whole, so that a
record of any size can be saved.

The file (rf.backup.v2) is one line and then chunks:

    rf.backup.v2 BASE64(header) LF
    header   canonical JSON: schema; kdf (the name, cost and salt of Argon2id or scrypt, as in a
             sealed key); aead, AES-256-GCM; nonce, 7 random bytes; chunk, a size in bytes
    chunk i  AES-256-GCM over the next `chunk` bytes of the content (the last one may be shorter),
             with the nonce  nonce || i, 4 bytes, big-endian || 1 for the last chunk, else 0
             and the header as associated data

This construction is STREAM (Hoang, Reyhanitabar, Rogaway and Vizar, 2015), as Tink and age use
it: a chunk that was changed, moved, added or left out does not open, and nor does a file that
ends too early. The content is a gzip tar of the files under data/ and home/, and at its end
MANIFEST.json with the size and the SHA-256 of each.

Releases up to 0.8.0 wrote rf.backup.v1: the whole content as one AES-256-GCM message, with the
manifest first. It can still be restored.
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import errno
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import shlex
import shutil
import sqlite3
import stat
import subprocess  # nosec B404 - rclone and this repository's own check, never through a shell
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any, BinaryIO, NamedTuple

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:  # imported as core.rf_backup (package) or as rf_backup (core/ on sys.path)
    from . import rf_anchorlog, rf_filelock, rf_private
    from . import rf_durable as _durable
    from . import rf_keys as _keys
    from . import rf_keyseal as _seal
except ImportError:
    import rf_anchorlog
    import rf_durable as _durable
    import rf_filelock
    import rf_keys as _keys
    import rf_keyseal as _seal
    import rf_private

ROOT = Path(__file__).resolve().parents[1]
SCHEMA, SCHEMA_V1 = 'rf.backup.v2', 'rf.backup.v1'
AEAD, TAG_BYTES, NONCE_BYTES = 'AES-256-GCM', 16, 7
CHUNK_BYTES = 1024 * 1024
MAX_CHUNK_BYTES = 64 * 1024 * 1024
MAX_HEADER_BYTES = 4096
MANIFEST = 'MANIFEST.json'
SQLITE_MAGIC = b'SQLite format 3\x00'
NAME = re.compile(r'rf-backup-(\d{8}T\d{6}Z)-a(\d{8,})\.rfb')
# No absolute path, no .., no control characters.
MEMBER = re.compile(r'(data|home)(/(?!\.\.?(/|$))[^/\x00-\x1f\x7f]+)+')
# Never in a backup: the passphrase, what rf-backup keeps for itself except the list of what else to
# take, locks and files half written, SQLite's side files (its databases are copied as a whole),
# bundles that a client is still fetching, and what lies in the data directory only for a while.
# On a server, ledger.db is a link into data/ledger (core/operate.py) and is saved under its own name.
SKIP = re.compile(r'^home/(secrets|backup(?!/also$)|pinnacle)/|^data/(exports|ledger|tmp)/|\.(lock|part|append)$'
                  r'|-(wal|shm|journal)$')
# What the node's own tools keep in ~/.rightsframes. Another tool's folders there (archives, virtual
# environments, a database server) stay out: they are not the node's, and must never keep the ledger
# from being saved.
STATE = ('attest', 'backup', 'daily', 'legal', 'node-pins.jsonl', 'oversight', 'rf', 'rf-kit-rekeyed',
         'rf-kit-sending', 'sync')
KEYLIKE = re.compile(r'key|sign|secret|wallet|seed|^id_|\.(pem|p12|pfx|gpg|asc)$', re.I)
KEYS = {**_keys.KEY_FILES, 'checkpoint': ('checkpoint_key.pem', 'checkpoint_key.pub.pem')}
SMALL_BYTES, SMALL_TOTAL_BYTES, MAX_OPEN_FILES = 1024 * 1024, 64 * 1024 * 1024, 200

Tell = Callable[[str, str, str], None]  # kind (ok, note, warn, bad), label, text


class BadBackup(Exception):
    """An archive, a copy or a ledger that fails its proof."""


class Unreachable(Exception):
    """A target that cannot be written or read right now."""


class Settings(NamedTuple):
    data: Path                    # the data directory: ledger, anchors, keys
    home: Path | None = None      # the node's own records (~/.rightsframes on a phone)
    own: Path | None = None       # what rf-backup keeps for itself
    also: tuple[str, ...] = ()    # more names in `home` to take
    state_bytes: int = 512 << 20  # the most of `home`; the data directory always goes, whatever its size
    keep: int = 14                # the newest backups that stay, and the days that keep their last one
    months: int = 12              # the months that keep their first one
    max_age_hours: float = 48
    record: bool = True           # a node.backup entry in the ledger
    version: str = ''             # of the program that asked for it
    temp: str | None = None       # for the copies that a backup needs, twice the size of the record

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        home = Path(env['RF_STATE_DIR']) if env.get('RF_STATE_DIR') else None
        also = env.get('RF_BACKUP_ALSO', '')
        return cls(
            data=Path(env['RF_DATA_DIR']), home=home,
            own=Path(env['RF_BACKUP_HOME']) if env.get('RF_BACKUP_HOME') else None,
            also=(*also.split(), *also.splitlines()),
            state_bytes=int(env.get('RF_BACKUP_MAX_MB') or 512) << 20,
            keep=int(env.get('RF_BACKUP_KEEP') or 14), months=int(env.get('RF_BACKUP_MONTHS') or 12),
            max_age_hours=float(env.get('RF_BACKUP_MAX_AGE_HOURS') or 48),
            record=env.get('RF_BACKUP_RECORD') != '0', version=env.get('RF_BACKUP_VERSION', ''),
            temp=env.get('RF_BACKUP_TMP') or None)


def _blocks(handle: BinaryIO | gzip.GzipFile, size: int | None = None) -> Iterator[bytes]:
    """The bytes from here to the end, or exactly the next `size`."""
    left = size
    while left is None or left > 0:
        block = handle.read(CHUNK_BYTES if left is None else min(CHUNK_BYTES, left))
        if not block:
            if left:
                raise BadBackup('a file became shorter while it was read')
            return
        if left is not None:
            left -= len(block)
        yield block


def _create(path: Path) -> BinaryIO:
    """A new file, never another one that is there, for this user alone."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    return os.fdopen(os.open(path, flags, 0o600), 'wb')


def sha256_of(path: Path) -> str:
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


# --- the file: a header and sealed chunks ---

def _nonce(prefix: bytes, number: int, last: bool) -> bytes:
    return prefix + number.to_bytes(4, 'big') + bytes([last])


class _Sealing(io.RawIOBase):
    """Whatever is written here goes to `out` in sealed chunks. finish() ends the file."""

    def __init__(self, out: BinaryIO, passphrase: bytes) -> None:
        salt, self._prefix = secrets.token_bytes(16), secrets.token_bytes(NONCE_BYTES)
        cost = _seal.ARGON2_DEFAULT if _seal.argon2_available() else _seal.SCRYPT_DEFAULT
        kdf = {**cost, 'salt': _seal._b64(salt)}
        self._header = _seal._canonical({'schema': SCHEMA, 'kdf': kdf, 'aead': AEAD, 'chunk': CHUNK_BYTES,
                                         'nonce': _seal._b64(self._prefix)})
        self._key = AESGCM(_seal._derive(passphrase, kdf, salt))
        self._out, self._sha, self._pending, self._number, self.size = out, hashlib.sha256(), bytearray(), 0, 0
        self._put(SCHEMA.encode() + b' ' + base64.b64encode(self._header) + b'\n')

    def writable(self) -> bool:
        return True

    def _put(self, data: bytes) -> None:
        self._out.write(data)
        self._sha.update(data)
        self.size += len(data)

    def _chunk(self, content: bytes, last: bool) -> None:
        self._put(self._key.encrypt(_nonce(self._prefix, self._number, last), content, self._header))
        self._number += 1

    def write(self, data: Any) -> int:
        self._pending += data
        # A chunk goes out once there is more: only finish() knows which one is the last.
        while len(self._pending) > CHUNK_BYTES:
            self._chunk(bytes(self._pending[:CHUNK_BYTES]), last=False)
            del self._pending[:CHUNK_BYTES]
        return len(data)

    def finish(self) -> str:
        """Write the last chunk; the SHA-256 of the whole file."""
        self._chunk(bytes(self._pending), last=True)
        self._pending.clear()
        return self._sha.hexdigest()


class _Opening(io.RawIOBase):
    """The content of a sealed file, chunk by chunk, each only after it has proven intact."""

    def __init__(self, handle: BinaryIO, passphrase: bytes, header: bytes, meta: dict[str, Any]) -> None:
        kdf = _seal._validate_kdf(meta['kdf'])
        self._prefix = _seal._unb64(meta['nonce'], 'nonce')
        self._size = meta['chunk']
        if len(self._prefix) != NONCE_BYTES or type(self._size) is not int or not 1 <= self._size <= MAX_CHUNK_BYTES:
            raise ValueError('nonce or chunk')
        self._handle, self._header, self._number, self._ready = handle, header, 0, b''
        self._key = AESGCM(_seal._derive(passphrase, kdf, _seal._unb64(kdf['salt'], 'salt')))
        self._next = handle.read(self._size + TAG_BYTES)
        if not self._next:
            raise ValueError('no chunk')

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        while not self._ready:
            if not self._next:
                return 0
            sealed, self._next = self._next, self._handle.read(self._size + TAG_BYTES)
            nonce = _nonce(self._prefix, self._number, last=not self._next)
            try:
                self._ready = self._key.decrypt(nonce, sealed, self._header)
            except (InvalidTag, ValueError):
                raise BadBackup('it was changed, or its end is missing' if self._number else
                                'the key passphrase does not open it, or it was changed') from None
            self._number += 1
        count = min(len(buffer), len(self._ready))
        buffer[:count], self._ready = self._ready[:count], self._ready[count:]
        return count


def _opened(handle: BinaryIO, passphrase: bytes) -> BinaryIO:
    """The content of a backup, of either format: checked as it is read, so that it counts only
    once it was read to its end."""
    line = handle.readline(MAX_HEADER_BYTES + len(SCHEMA) + 2)
    schema, _, encoded = line.partition(b' ')
    try:
        if schema not in (SCHEMA.encode(), SCHEMA_V1.encode()) or not encoded.endswith(b'\n'):
            raise ValueError('schema')
        header = base64.b64decode(encoded[:-1], validate=True)
        meta = json.loads(header)
        fields = {'schema', 'kdf', 'aead', 'nonce'} | ({'chunk'} if schema == SCHEMA.encode() else set())
        if not isinstance(meta, dict) or set(meta) != fields or (meta['schema'].encode(), meta['aead']) != (schema, AEAD):
            raise ValueError('header')
        if 'chunk' in fields:
            return io.BufferedReader(_Opening(handle, passphrase, header, meta), CHUNK_BYTES)
        kdf, nonce = _seal._validate_kdf(meta['kdf']), _seal._unb64(meta['nonce'], 'nonce')
        if len(nonce) != 12:
            raise ValueError('nonce')
        key = AESGCM(_seal._derive(passphrase, kdf, _seal._unb64(kdf['salt'], 'salt')))
    except (ValueError, TypeError, AttributeError, RecursionError) as exc:
        raise BadBackup('not an rf-backup archive, or a damaged one') from exc
    try:
        return io.BytesIO(key.decrypt(nonce, handle.read(), header))
    except InvalidTag:
        raise BadBackup('the key passphrase does not open it, or it was changed') from None


# --- what goes into it ---

class _File(NamedTuple):
    name: str
    size: int
    source: bytes | BinaryIO | Path

    def blocks(self) -> Iterator[bytes]:
        if isinstance(self.source, bytes):
            yield self.source
        elif isinstance(self.source, Path):
            with self.source.open('rb') as handle:
                yield from _blocks(handle, self.size)
        else:
            self.source.seek(0)
            yield from _blocks(self.source, self.size)


class Snapshot(NamedTuple):
    files: list[_File]
    left_out: dict[str, int]   # the records that gave way to the limit, with their sizes
    others: list[str]          # another tool's, in `home`
    anchor: int                # the newest one in it, 0 before the first


def _largest(sizes: dict[str, int]) -> str:
    return ', '.join(f'{name} ({sizes[name] >> 20} MB)' for name in sorted(sizes, key=lambda n: sizes[n], reverse=True)[:3])


def _names(settings: Settings, roots: dict[str, str]) -> Iterator[tuple[str, str, int]]:
    """Every file to save: its name in the archive, its path and its size."""
    state = {*STATE, *settings.also}
    hidden = os.path.realpath(os.environ.get('RF_KEY_PASSPHRASE_FILE') or os.devnull)  # wherever it is kept
    for top, root in roots.items():
        for folder, dirs, names in os.walk(root):
            if top == 'home' and folder == root:
                dirs[:], names = [d for d in dirs if d in state], [n for n in names if n in state]
            dirs[:] = sorted(d for d in dirs if os.path.join(folder, d) not in roots.values())  # each root once
            for path in sorted(os.path.join(folder, name) for name in names):
                name = f'{top}/{os.path.relpath(path, root)}'.replace(os.sep, '/')
                try:
                    status = os.stat(path) if name == 'data/ledger.db' else os.lstat(path)
                except FileNotFoundError:
                    continue
                if SKIP.search(name) or os.path.realpath(path) == hidden or not stat.S_ISREG(status.st_mode):
                    continue
                if not MEMBER.fullmatch(name):
                    raise BadBackup(f'{path!r} has a name a backup cannot hold: rename it')
                yield name, path, status.st_size


def _give_way(sizes: dict[str, int], limit: int) -> dict[str, int]:
    """The node's records to leave out, the largest first, so that the others fit in `limit`: a run
    log of gigabytes must not keep the ledger from being saved."""
    records = {name: size for name, size in sizes.items() if name.startswith('home/')}
    big: dict[str, int] = {}
    total = sum(records.values())
    for name in sorted(records, key=lambda n: records[n], reverse=True):
        if total <= limit:
            break
        big[name] = records[name]
        total -= records[name]
    return big


@contextlib.contextmanager
def snapshot(settings: Settings, temp: Path) -> Iterator[Snapshot]:
    """The node as of one moment. Anchors wait only until every file is open and every database
    has a read transaction, not while a large record is copied."""
    roots = {'data': os.path.realpath(settings.data)}
    if settings.home is not None and settings.home.is_dir():
        roots['home'] = os.path.realpath(settings.home)
    with contextlib.ExitStack() as opened:
        files: dict[str, _File] = {}
        databases: dict[str, sqlite3.Connection] = {}
        small, handles = 0, 0
        with rf_filelock.exclusive_file_lock(Path(roots['data'], 'anchors.lock')):
            found = list(_names(settings, roots))
            sizes = {name: size for name, _path, size in found}
            if 'data/ledger.db' not in sizes:
                raise BadBackup(f'no ledger.db in {roots["data"]}')
            big = _give_way(sizes, settings.state_bytes)
            anchors = rf_anchorlog.AnchorLog(Path(roots['data'], 'anchors.jsonl'))
            anchor = int(anchors[-1].get('seq', 0)) if len(anchors) else 0
            for name, path, _size in found:
                if name in big:
                    continue
                try:
                    handle = open(path, 'rb')  # noqa: SIM115 - closed right below
                except FileNotFoundError:
                    continue  # a log that was rotated away meanwhile
                with handle:
                    size = os.fstat(handle.fileno()).st_size
                    if handle.read(len(SQLITE_MAGIC)) == SQLITE_MAGIC:
                        live = opened.enter_context(contextlib.closing(sqlite3.connect(
                            Path(path).as_uri() + '?mode=ro', uri=True, timeout=60, isolation_level=None)))
                        live.execute('BEGIN')
                        live.execute('SELECT COUNT(*) FROM sqlite_master').fetchone()
                        databases[name] = live
                    elif size <= SMALL_BYTES and small + size <= SMALL_TOTAL_BYTES:
                        handle.seek(0)
                        data = handle.read()
                        files[name], small = _File(name, len(data), data), small + len(data)
                    elif handles < MAX_OPEN_FILES:  # this very file, whatever takes its name meanwhile
                        kept = opened.enter_context(os.fdopen(os.dup(handle.fileno()), 'rb'))
                        files[name], handles = _File(name, size, kept), handles + 1
                    else:
                        files[name] = _File(name, size, Path(path))
        for number, (name, live) in enumerate(databases.items()):
            copy = temp / f'{number}.db'
            with contextlib.closing(sqlite3.connect(copy)) as target:
                live.backup(target)  # by SQLite itself, of the state that the transaction above sees
            live.close()
            files[name] = _File(name, copy.stat().st_size, copy)
        others = [] if 'home' not in roots else sorted(
            name for name in os.listdir(roots['home']) if name not in {*STATE, *settings.also}
            and not SKIP.search(f'home/{name}') and not SKIP.search(f'home/{name}/')
            and os.path.join(roots['home'], name) not in roots.values())
        yield Snapshot([files[name] for name in sorted(files)], big, others, anchor)


class _Counted(io.RawIOBase):
    """The blocks of one file for tarfile, counted and hashed on their way."""

    def __init__(self, blocks: Iterator[bytes]) -> None:
        self._blocks, self._rest, self.sha = blocks, b'', hashlib.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        while not self._rest:
            block = next(self._blocks, None)
            if block is None:
                return 0
            self._rest = block
            self.sha.update(block)
        count = min(len(buffer), len(self._rest))
        buffer[:count], self._rest = self._rest[:count], self._rest[count:]
        return count


def pack(path: Path, files: Iterable[_File], passphrase: bytes, created: dt.datetime, version: str) -> tuple[str, int]:
    """Write the backup to `path`: its SHA-256 and its size."""
    listed: dict[str, list[Any]] = {}
    with _create(path) as out:
        sealing = _Sealing(out, passphrase)
        with gzip.GzipFile(filename='', fileobj=sealing, mode='wb', compresslevel=6, mtime=0) as packed, \
                tarfile.open(fileobj=packed, mode='w|', format=tarfile.PAX_FORMAT,  # type: ignore[call-overload]
                             bufsize=CHUNK_BYTES, copybufsize=CHUNK_BYTES) as tar:  # not in mypy's stubs
            def add(file: _File) -> str:
                info = tarfile.TarInfo(file.name)
                info.size, info.mtime, info.mode = file.size, int(created.timestamp()), 0o600
                counted = _Counted(file.blocks())
                tar.addfile(info, io.BufferedReader(counted, CHUNK_BYTES))
                return counted.sha.hexdigest()

            for file in files:
                listed[file.name] = [file.size, add(file)]
            manifest = json.dumps({'schema': SCHEMA, 'rf_backup_version': version,
                                   'created_at': f'{created:%Y-%m-%dT%H:%M:%SZ}', 'files': listed}, sort_keys=True).encode()
            add(_File(MANIFEST, len(manifest), manifest))
        digest = sealing.finish()
        out.flush()
        os.fsync(out.fileno())
        return digest, sealing.size


def unpack(path: Path, passphrase: bytes, root: Path) -> dict[str, Any]:
    """Unpack a backup into the empty folder `root`, and return its manifest: once it was read to
    its end and holds exactly the files that the manifest lists. After a BadBackup, `root` has
    what came before the damage, and none of it counts."""
    found: dict[str, list[Any]] = {}
    manifest: Any = None
    with path.open('rb') as handle, _opened(handle, passphrase) as content:
        try:
            with gzip.GzipFile(fileobj=content, mode='rb') as packed:
                with tarfile.open(fileobj=packed, mode='r|', bufsize=CHUNK_BYTES) as tar:
                    for info in tar:
                        if info.name == MANIFEST and manifest is None and info.isfile():
                            manifest = json.loads(_member(tar, info).read())
                            continue
                        if not info.isfile() or info.name in found or not MEMBER.fullmatch(info.name):
                            raise BadBackup(f'unexpected member {info.name[:60]!r} in the archive')
                        found[info.name] = [info.size, _place(_member(tar, info), root / info.name)]
                for _ in _blocks(packed):  # to the end: only then nothing is missing
                    pass
        except (tarfile.TarError, EOFError, gzip.BadGzipFile, ValueError) as exc:
            raise BadBackup(f'the archive cannot be unpacked: {exc}') from exc
    if not isinstance(manifest, dict) or manifest.get('schema') not in (SCHEMA, SCHEMA_V1) or manifest.get('files') != found:
        raise BadBackup('the archive does not hold exactly the files its manifest lists')
    return manifest


def _member(tar: tarfile.TarFile, info: tarfile.TarInfo) -> BinaryIO:
    handle = tar.extractfile(info)
    if handle is None:
        raise BadBackup(f'{info.name[:60]!r} is no file')
    return handle  # type: ignore[return-value]


def _place(source: BinaryIO, path: Path) -> str:
    """Write a new file, never over another one; the SHA-256 of what was written."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    sha = hashlib.sha256()
    with _create(path) as handle:
        for block in _blocks(source):
            handle.write(block)
            sha.update(block)
    return sha.hexdigest()


# --- the proof ---

class Report(NamedTuple):
    entries: int
    head: str
    anchors: int
    pins: int            # public pins that it matched
    behind: int          # public anchors that it does not have
    keys: list[str]      # that the passphrase opened
    damaged: list[str]   # private parts that are not what their entry committed to

    def words(self, name: str, files: int, size: int) -> str:
        return (f'{name}: {files} files, {size / 1e6:.1f} MB sealed; it opens, restores and passes the independent '
                f'verifier: {self.entries} entries, anchors to #{self.anchors}, {self.pins} public pin(s) matched, '
                f'keys open: {", ".join(self.keys) or "none here"}')


def _open_keys(data: Path, passphrase: bytes) -> list[str]:
    """Every private key opens with the passphrase and is the pair of its public key."""
    found = []
    for role, (private, public) in KEYS.items():
        if not (data / public).exists():
            continue
        if not (data / private).exists():
            found.append(f'{role} (in a device)')
            continue
        try:
            key = _seal.load_private_key((data / private).read_bytes(), role, passphrase,
                                         _keys.load_private_der, _keys.load_private_pem)
            theirs = _keys.load_public_pem(_keys.ALGORITHMS.get(role, _keys.ED25519), (data / public).read_bytes())
            pair = _keys.raw_public(key.public_key()) == _keys.raw_public(theirs)
        except (ValueError, TypeError) as exc:
            raise BadBackup(f'{private} does not open with the key passphrase: {exc}') from None
        if not pair:
            raise BadBackup(f'{private} is not the private key of {public}')
        found.append(role)
    return found


def _private_parts(ledger: Path) -> list[str]:
    with contextlib.closing(sqlite3.connect(ledger)) as conn:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'private_parts'").fetchone() is None:
            return []
        return list(rf_private.damaged(conn))


def check(root: Path, passphrase: bytes, pins_path: Path | None, temp: Path) -> Report:
    """Check an unpacked backup as a buyer would, with the independent verifier."""
    data = root / 'data'
    pins = [] if pins_path is None else [
        json.loads(line) for line in pins_path.read_text(encoding='utf-8').splitlines() if line.strip()]
    log = rf_anchorlog.AnchorLog(data / 'anchors.jsonl')
    anchors = int(log[-1].get('seq', 0)) if len(log) else 0
    keys = _open_keys(data, passphrase)
    could = temp / 'pins'  # those that it can hold
    could.write_text(''.join(json.dumps(pin) + '\n' for pin in pins if pin['seq'] <= anchors), encoding='utf-8')
    env = {name: value for name, value in os.environ.items() if not name.startswith('RF_KEY_PASSPHRASE')}
    env.update({'RF_DATA_DIR': str(data), 'TMPDIR': str(temp)})
    done = subprocess.run(  # nosec B603 - this repository's own tool
        [sys.executable, '-I', str(ROOT / 'tools' / 'rf_pin_anchor.py'), 'check', '--pins', str(could)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=86400, check=False)
    if done.returncode not in (0, 10):  # 10: verified, but no pin covers it yet
        lines = (done.stderr or done.stdout).strip().splitlines() or ['?']
        raise BadBackup('the independent verifier rejects it: ' + lines[-1].removeprefix('FAILED: '))
    said = dict(line.split(': ', 1) for line in done.stdout.splitlines() if ': ' in line and not line.startswith('WARNING'))
    return Report(int(said['ledger_entries']), said['ledger_head'], anchors, int(said['pins']),
                  max([pin['seq'] for pin in pins], default=0) - anchors, keys, _private_parts(data / 'ledger.db'))


# --- where it goes: a folder, or an rclone remote ---

def is_remote(target: str) -> bool:
    """An rclone remote such as gdrive:Backups, not a folder."""
    return ':' in target.split('/')[0] and not re.match(r'[A-Za-z]:[\\/]', target)


def _rclone(*args: str, into: Path | None = None, limit: float = 3600, missing: bool = False) -> str:
    command = ['rclone', '--ask-password=false', '--contimeout=30s', '--retries=2', *args]
    env = {name: value for name, value in os.environ.items() if name != 'RF_KEY_PASSPHRASE'}
    with contextlib.ExitStack() as opened:
        out: Any = subprocess.PIPE if into is None else opened.enter_context(into.open('wb'))
        try:
            done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.PIPE,  # nosec B603
                                  env=env, timeout=limit, check=True)
        except FileNotFoundError:
            raise Unreachable('rclone is not installed' + (': pkg install rclone' if 'com.termux' in sys.prefix else '')) from None
        except subprocess.TimeoutExpired:
            raise Unreachable('rclone took too long') from None
        except subprocess.CalledProcessError as exc:
            if missing and exc.returncode == 3:
                return ''  # the folder is not there yet
            said = (exc.stderr or b'').decode(errors='replace').strip().splitlines()
            raise Unreachable((said or [f'rclone exit {exc.returncode}'])[-1][-200:]) from None
    return '' if into is not None else done.stdout.decode()


def _patience(size: int) -> float:
    """How long a copy of that size may take, in seconds: an hour, and more below 50 kB a second.
    A connection that has stopped is given up by rclone itself, after five minutes."""
    return 3600 + size / 50_000


def _folder(target: str) -> Path:
    path = Path(target).expanduser()
    if not path.parent.is_dir():
        raise Unreachable(f'{path.parent} is not there: is the card or drive in?')
    return path


def _at(target: str, name: str) -> str:
    return target + name if target.endswith(':') else f'{target.rstrip("/")}/{name}'  # gdrive:x, or pc: (its home)


def _put(target: str, name: str, path: Path) -> None:
    if is_remote(target):
        _rclone('copyto', str(path), _at(target, name), limit=_patience(path.stat().st_size))
        return
    folder = _folder(target)
    _durable.make_folder(folder, 0o700)
    for left in folder.glob('.rf-backup-*.rfb.part'):  # by a run that broke off
        left.unlink(missing_ok=True)
    part = folder / f'.{name}.part'
    with path.open('rb') as source, _create(part) as handle:
        shutil.copyfileobj(source, handle, CHUNK_BYTES)
        handle.flush()
        os.fsync(handle.fileno())
        if hasattr(os, 'posix_fadvise'):  # so that it is read back from the card, not from memory
            with contextlib.suppress(OSError):
                os.posix_fadvise(handle.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    os.replace(part, folder / name)
    _durable.sync_folder(folder)  # it is there after a power loss too, and only then may an older one go


def _get(target: str, name: str, into: Path, size: int | None = None) -> Path:
    """Fetch a backup: the path where it can be read."""
    if not is_remote(target):
        return _folder(target) / name
    _rclone('cat', _at(target, name), into=into, limit=86400 if size is None else _patience(size))
    return into


def _drop(target: str, name: str) -> None:
    if is_remote(target):
        _rclone('deletefile', _at(target, name))
    else:
        (_folder(target) / name).unlink()


def listing(target: str) -> list[str]:
    """The backups on a target, oldest first."""
    if is_remote(target):
        names = _rclone('lsf', '--files-only', target, missing=True).split()
    else:
        folder = _folder(target)
        names = os.listdir(folder) if folder.is_dir() else []
    return sorted(name for name in names if NAME.fullmatch(name))


def kept(names: Sequence[str], keep: int, months: int) -> set[str]:
    """Which of these backups, oldest first, stay: the newest `keep`, the last one of each of as
    many days, and the first of each of `months` months."""
    firsts: dict[str, str] = {}
    for name in names:
        firsts.setdefault(name[10:16], name)
    lasts = {name[10:18]: name for name in names}
    return {*names[-keep:], *list(lasts.values())[-keep:], *(list(firsts.values())[-months:] if months else ())}


def _prune(target: str, settings: Settings) -> int:
    names = listing(target)
    gone = [name for name in names if name not in kept(names, settings.keep, settings.months)]
    for name in gone:
        _drop(target, name)
    return len(gone)


# --- the commands ---

def _hold(folder: Path) -> BinaryIO | None:
    """Lock a workspace for as long as the file that this returns is open; None: another process
    works in it."""
    held = open(folder / 'in-use', 'ab')  # noqa: SIM115 - whoever asked closes it
    try:
        if fcntl is not None:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        held.close()
        return None
    return held


def _clear_what_was_left(base: Path) -> None:
    """Delete the workspaces of runs that were killed: they hold copies of the ledger."""
    for old in base.glob('rf-backup-*'):
        with contextlib.suppress(OSError):
            status = old.lstat()
            if not stat.S_ISDIR(status.st_mode) or (os.name == 'posix' and status.st_uid != os.getuid()) \
                    or time.time() - status.st_mtime < (60 if fcntl is not None else 86400):  # it may be just being made
                continue
            if held := _hold(old):
                shutil.rmtree(old, ignore_errors=True)
                held.close()


@contextlib.contextmanager
def _workspace(settings: Settings) -> Iterator[Path]:
    """A folder of its own for the copies that a backup needs, gone when the backup ends."""
    base = Path(settings.temp or tempfile.gettempdir())
    if settings.temp:
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
    _clear_what_was_left(base)
    try:
        with tempfile.TemporaryDirectory(prefix='rf-backup-', dir=base) as folder, _hold(Path(folder)) as _held:  # type: ignore[union-attr]
            yield Path(folder)
    except OSError as exc:
        if exc.errno == errno.ENOSPC and str(exc.filename or base).startswith(str(base)):
            raise BadBackup(f'no space left in {base}: a backup needs about twice the size of the data directory there '
                            '(RF_BACKUP_TMP names another folder)') from exc
        raise


def _passphrase() -> bytes:
    passphrase = _seal.passphrase_from_env()
    if passphrase is None:
        raise BadBackup('no key passphrase (RF_KEY_PASSPHRASE_FILE): the archives are sealed with it')
    return passphrase


def _append(settings: Settings, entry_type: str, payload: dict[str, Any], tell: Tell, what: str) -> None:
    if not settings.record or not (settings.data / 'ledger.db').is_file():
        return
    try:
        from . import rf_core
    except ImportError:
        import rf_core
    entry = rf_core.append_entry(entry_type, payload)  # the ledger in RF_DATA_DIR
    tell('ok', 'ledger', f'entry {entry["id"]} records the {what}')


def _tell_what_is_left_out(settings: Settings, taken: Snapshot, tell: Tell) -> None:
    others = taken.others
    if settings.own is not None and settings.home is not None:
        with contextlib.suppress(OSError):
            (settings.own / 'left-out').write_bytes(b''.join(os.fsencode(other) + b'\n' for other in others))
        if others:
            tell('note', 'left out', f"another tool's, in {settings.home}: {', '.join(others[:12])}" + (
                f' and {len(others) - 12} more, all listed in {settings.own}/left-out' if others[12:] else ''))
        if found := [other for other in others if KEYLIKE.search(other)]:
            tell('warn', 'keys', f'left out, and by the name {len(found)} of them may be keys or signatures: {", ".join(found)}. '
                 f"If they are only on this phone, add them: printf '%s\\n' {shlex.join(found)} "
                 f'>>{shlex.quote(f"{settings.own}/also")}')
    if taken.left_out:
        tell('warn', 'left out', f'{len(taken.left_out)} file(s), to stay within RF_BACKUP_MAX_MB '
             f'({settings.state_bytes >> 20} MB): {_largest(taken.left_out)}')


def _send(target: str, name: str, archive: Path, digest: str, work: Path) -> None:
    """A copy on this target, read back. BadBackup if it differs from what was sent."""
    _put(target, name, archive)
    back = _get(target, name, work / 'back.rfb', archive.stat().st_size)
    if sha256_of(back) != digest:
        with contextlib.suppress(Unreachable, OSError):
            _drop(target, name)
        raise BadBackup('the copy read back differs from what was sent, and was deleted')


class Outcome(NamedTuple):
    code: int           # 0 done, 2 a target was out of reach, 4 needs attention
    anchor: int         # the newest anchor in the backup
    proven: list[str]   # the targets with a proven copy


def backup(settings: Settings, pins_path: Path | None, targets: Sequence[str], tell: Tell) -> Outcome:
    """Back up now and prove every copy."""
    passphrase, created = _passphrase(), dt.datetime.now(dt.timezone.utc)
    with _workspace(settings) as work:
        (work / 'copies').mkdir()
        with snapshot(settings, work / 'copies') as taken:
            name = f'rf-backup-{created:%Y%m%dT%H%M%SZ}-a{taken.anchor:08d}.rfb'
            archive = work / name
            digest, size = pack(archive, taken.files, passphrase, created, settings.version)
        shutil.rmtree(work / 'copies')  # before the proof needs the same room
        (work / 'proof').mkdir()
        files = len(unpack(archive, passphrase, work / 'proof')['files'])
        report = check(work / 'proof', passphrase, pins_path, work)
        shutil.rmtree(work / 'proof')
        if report.behind > 0:
            raise BadBackup(f'the ledger ends at anchor #{report.anchors}, {report.behind} behind the public pins: '
                            'this node lost anchors, or the pins are not its own')
        tell('ok', 'archive', report.words(name, files, size))
        _tell_what_is_left_out(settings, taken, tell)
        if not report.pins:
            tell('warn', 'pins', 'no public pin covers this ledger yet: it verifies, but only against itself')
        for line in report.damaged[:3]:
            tell('warn', 'private', line)
        code, outcome = 4 if taken.left_out or report.damaged else 0, {}
        for target in targets:
            try:
                _send(target, name, archive, digest, work)
                gone, outcome[target] = _prune(target, settings), 'proven'
                tell('ok', target, 'copy read back byte for byte' + (f'; {gone} older backup(s) pruned' if gone else ''))
            except (Unreachable, OSError) as exc:
                code, outcome[target] = max(code, 2), 'unreachable'
                tell('warn', target, f'not backed up: {exc}; the next run retries')
            except BadBackup as exc:
                code, outcome[target] = 4, 'failed'
                tell('bad', target, str(exc))
    if settings.own is not None:
        with contextlib.suppress(OSError), (settings.own / 'unreached').open('a', encoding='utf-8') as away:  # for catch-up
            away.writelines(f'{target}\n' for target in targets if outcome[target] == 'unreachable')
    proven = [target for target in targets if outcome[target] == 'proven']
    if proven:
        _append(settings, 'node.backup', {
            'schema': SCHEMA, 'rf_backup_version': settings.version, 'archive': name, 'archive_sha256': digest,
            'archive_bytes': size, 'files': files, 'left_out': len(taken.left_out), 'entries': report.entries,
            'ledger_head': report.head, 'anchors': report.anchors, 'pins_matched': report.pins,
            'keys_open': report.keys, 'targets': outcome}, tell, 'proven backup')
    return Outcome(code, report.anchors, proven)


def _newest_here(settings: Settings) -> int:
    """The number of this node's newest whole anchor, 0 before the first."""
    anchors = rf_anchorlog.AnchorLog(settings.data / 'anchors.jsonl')
    return len(anchors)


def status(settings: Settings, targets: Sequence[str], tell: Tell) -> int:
    code, anchors = 0, _newest_here(settings)
    for target in targets:
        try:
            found = listing(target)
        except (Unreachable, OSError) as exc:
            code = max(code, 2)
            tell('warn', target, f'not reachable: {exc}')
            continue
        if not found:
            code = 4
            tell('bad', target, 'no backup here yet')
            continue
        made, held = NAME.fullmatch(found[-1]).groups()  # type: ignore[union-attr]
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.strptime(made, '%Y%m%dT%H%M%SZ').replace(tzinfo=dt.timezone.utc)
        hours = age.total_seconds() / 3600
        late = hours > settings.max_age_hours
        code = max(code, 4 if late else 0)
        tell('bad' if late else 'ok', target, f'{len(found)} backup(s); newest {found[-1]}, {hours:.0f} h old, anchors to '
             f'#{int(held)}' + (f' of #{anchors}' if anchors > int(held) else ''))
    return code


def _hash_here(settings: Settings, count: int) -> str | None:
    """The hash of this node's entry number `count`; None without a ledger here."""
    path = settings.data / 'ledger.db'
    if not path.is_file():
        return None
    with contextlib.closing(sqlite3.connect(path.absolute().as_uri() + '?mode=ro', uri=True, timeout=60)) as live:
        row = live.execute('SELECT entry_hash FROM ledger_entries WHERE id = ?', (count,)).fetchone()
        return 'none' if row is None else str(row[0])


def drill(settings: Settings, pins_path: Path | None, targets: Sequence[str], tell: Tell) -> int:
    """What a new phone would do with each target, in a folder that is thrown away."""
    passphrase, code, outcome = _passphrase(), 0, {}
    for target in targets:
        begun = time.monotonic()
        try:
            if not (found := listing(target)):
                raise BadBackup('no backup here yet')
            with _workspace(settings) as work:
                (work / 'proof').mkdir()
                archive = _get(target, found[-1], work / found[-1])
                manifest = unpack(archive, passphrase, work / 'proof')
                report = check(work / 'proof', passphrase, pins_path, work)
                digest, size = sha256_of(archive), archive.stat().st_size
            if _hash_here(settings, report.entries) not in (None, report.head):
                raise BadBackup(f'{found[-1]} holds another history than the ledger of this node')
            took = time.monotonic() - begun
            outcome[target] = {'result': 'restored', 'archive': found[-1], 'archive_sha256': digest,
                               'made_at': manifest['created_at'], 'entries': report.entries, 'anchors': report.anchors,
                               'keys_open': report.keys, 'seconds': round(took)}
            tell('ok', target, report.words(found[-1], len(manifest['files']), size) + f'; fetched and restored in {took:.0f} s')
        except (Unreachable, OSError) as exc:
            code, outcome[target] = max(code, 2), {'result': 'unreachable'}
            tell('warn', target, f'not reachable: {exc}')
        except BadBackup as exc:
            code, outcome[target] = 4, {'result': 'failed'}
            tell('bad', target, str(exc))
    _append(settings, 'node.backup.drill', {'schema': 'rf.backup-drill.v1', 'rf_backup_version': settings.version,
                                            'targets': outcome}, tell, 'drill')
    return code


def _source(source: str, work: Path) -> tuple[str, Path]:
    """The backup to restore: the newest one on a target, or this very file."""
    if is_remote(source):
        where, _, last = source.rpartition('/')
        if not where:
            drive, _, last = source.partition(':')
            where = drive + ':'
        if NAME.fullmatch(last):
            return last, _get(where, last, work / last)
    elif Path(source).expanduser().is_file():
        return Path(source).name, Path(source).expanduser()
    if not (found := listing(source)):
        raise BadBackup(f'no backup on {source}')
    return found[-1], _get(source, found[-1], work / found[-1])


def restore(settings: Settings, source: str, pins_path: Path | None, tell: Tell, destination: str = '',
            ask: Callable[[], bytes] | None = None) -> int:
    """Restore a proven backup: data directory and records each only where nothing is yet."""
    root = Path(destination or f'~/rightsframes-restore-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}').expanduser()
    if root.exists():
        raise BadBackup(f'{root} is already there: name a new folder')
    with _workspace(settings) as work:
        name, archive = _source(source, work)
        passphrase = _seal.passphrase_from_env()
        typed = passphrase is None and ask is not None
        if typed:
            passphrase = _seal._check_passphrase(ask())  # type: ignore[misc]
        if passphrase is None:
            raise BadBackup('no key passphrase (RF_KEY_PASSPHRASE_FILE): the archives are sealed with it')
        root.mkdir(mode=0o700, parents=True)
        try:
            manifest = unpack(archive, passphrase, root)
            report = check(root, passphrase, pins_path, work)
        except BaseException:
            shutil.rmtree(root, ignore_errors=True)  # none of it counts
            raise
        size = archive.stat().st_size
    tell('ok', 'archive', report.words(name, len(manifest['files']), size) + f'; made {manifest["created_at"]}')
    for line in report.damaged[:3]:
        tell('warn', 'private', line)
    ready = _put_back(settings, root, passphrase if typed else None, tell)
    if settings.home is not None:
        checkout = os.environ.get('RF_REPO_DIR') or ROOT
        tell('note', 'next', (f'bash {checkout}/termux/rf.sh install' if ready else
                              f'put the key passphrase file back ({settings.home}/secrets/rf_key_passphrase, mode 600)')
             + ', then rf doctor')
    if report.behind > 0:  # rf-daily refuses to anchor a ledger behind its pins: no fork of the record
        tell('bad', 'record', f'this backup ends {report.behind} anchor(s) behind the public pins: restore a newer one if '
             'there is one (docs/CONTINUITY.md says what to do if there is none)')
        return 4
    return 0


_NOBODYS = {'lost+found', 'tmp'}  # a volume has the one, and in the other a restore works


def _is_new(data: Path) -> bool:
    """Whether nothing is there to keep: no folder, an empty one, or a part of a restore that broke off."""
    if not data.exists():
        return True
    return data.is_dir() and ((data / _durable.UNFINISHED).exists() or {path.name for path in data.iterdir()} <= _NOBODYS)


def _move_in(source: Path, data: Path) -> None:
    """Make `source`, whose content is on the disk, the data directory: all of it, or nobody takes
    what is there for a node."""
    _durable.make_folder(data.parent)
    try:
        if data.exists():
            data.rmdir()
        os.rename(source, data)  # all of it at once
    except OSError:  # a volume, which stays, or another file system
        _durable.make_folder(data, 0o700)
        unfinished = data / _durable.UNFINISHED
        unfinished.touch(mode=0o600)
        _durable.sync_folder(data)
        for left in [path for path in data.iterdir() if path.name not in {*_NOBODYS, unfinished.name}]:  # by the last try
            shutil.rmtree(left) if left.is_dir() and not left.is_symlink() else left.unlink()
        for path in sorted(source.iterdir()):
            place = data / path.name
            if path.is_dir():
                shutil.move(path, place)
                _durable.sync_tree(place)
            else:
                _durable.move_file(path, place)
        _durable.sync_folder(data)
        unfinished.unlink()
        _durable.sync_folder(data)
    _durable.sync_folder(data.parent)


def _put_back(settings: Settings, root: Path, typed: bytes | None, tell: Tell) -> bool:
    """Move what was unpacked and proven to its place, over nothing that is there. Whether the
    node has its passphrase."""
    data, home, ready = settings.data, settings.home, typed is None
    _durable.sync_tree(root)  # a file has its place only once its content is on the disk
    if _is_new(data):
        if typed is not None and home is not None and not (keep := home / 'secrets' / 'rf_key_passphrase').exists():
            _durable.make_folder(keep.parent, 0o700)
            with _create(keep) as handle:  # the node signs with it from now on
                handle.write(typed + b'\n')
            _durable.sync_file(keep)
            _durable.sync_folder(keep.parent)
            tell('ok', 'passphrase', f'it opened the backup: kept for this node in {keep} (mode 600)')
            ready = True
        _move_in(root / 'data', data)
        tell('ok', 'data', f'restored to {data}')
    else:
        tell('warn', 'data', f'{data} is already there and was left as it is; the backup is in {root / "data"}')
    moved = left = 0
    if home is not None:
        folders = set()
        for path in sorted(p for p in (root / 'home').rglob('*') if p.is_file()):
            place = home / path.relative_to(root / 'home')
            if place.exists():
                left += 1
                continue
            _durable.make_folder(place.parent, 0o700)
            _durable.move_file(path, place)
            folders.add(place.parent)
            moved += 1
        for folder in folders:
            _durable.sync_folder(folder)
    for path in sorted([root, *root.rglob('*')], reverse=True):  # of what was put back, only empty folders are left
        with contextlib.suppress(OSError):
            path.rmdir()
    if home is not None:
        tell('ok', 'state', f'{moved} file(s) restored to {home}'
             + (f'; {left} already there, left in {root / "home"}' if left else ''))
    return ready
