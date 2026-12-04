#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""Reference C2SP witness, and the witnessed-checkpoint checks of the RightsFrames verifier.

A witness keeps, for each log it is configured with, the newest checkpoint it cosigned.
It cosigns a new checkpoint of that log only if the log signed it and a Merkle
consistency proof shows it extends the stored one, so no two diverging histories of one
log ever both carry its cosignature. Anyone can run this one: a trusted second party, an
auditor or a buyer. It speaks the C2SP protocol, so a RightsFrames node can use it and
any other C2SP witness interchangeably, and other C2SP logs can use it too:

  c2sp.org/signed-note       notes, Ed25519 note signatures (type 0x01), verifier keys
  c2sp.org/tlog-checkpoint   origin, tree size, base64 RFC 6962 root, extension lines
  c2sp.org/tlog-cosignature  cosignature/v1, Ed25519 (type 0x04): "cosignature/v1",
                             "time <unix seconds>", then the checkpoint text; the signature
                             line carries key ID || 8-byte big-endian time || signature
  c2sp.org/tlog-witness      POST <prefix>/add-checkpoint ("old N", proof lines, blank
                             line, checkpoint): 200 cosignature line(s), 400 malformed,
                             403 bad or untrusted log signature, 404 unknown origin, 409
                             old size is not the stored size (body: stored size,
                             text/x.tlog.size), 422 not consistent; and GET
                             <prefix>/<sha256 hex of origin>/checkpoint (monitoring)

Run it:

    python verifier/rf_witness.py init --dir ~/rf-witness --name witness.example.org/w1
    python verifier/rf_witness.py add-log --dir ~/rf-witness --vkey 'LOG_VERIFIER_KEY'
    python verifier/rf_witness.py serve --dir ~/rf-witness --listen 127.0.0.1:8080

`init` prints the witness verifier key: give it to the log operator and to everyone who
relies on the log. `serve` listens on plain HTTP; put a TLS reverse proxy (Caddy, nginx)
in front of it for the internet. The private key (witness_key.pem, owner-only) is
encrypted at rest when RF_WITNESS_PASSPHRASE_FILE names a passphrase file. The state is
written atomically and fsynced before a cosignature is returned, and a request that
fails the consistency check with a valid log signature is kept in evidence/ as proof of
a fork. Only Python 3.10+ and the `cryptography` package are needed.

The second half is what verifier/rf_verify.py uses to check a RightsFrames witnessed
checkpoint: the origin is the node's genesis anchor ("rightsframes/anchor-log/" + the
anchor_hash of anchor 1), the tree is RFC 6962 over the raw 32-byte anchor hashes, and a
quorum of trusted witness keys must have cosigned it. Independent of core/: it shares no
code with the RightsFrames node that writes the checkpoints.
"""
from __future__ import annotations

import argparse
import base64
import collections
import contextlib
import hashlib
import http.server
import json
import os
import re
import socket
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterator, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ALG_ED25519 = 0x01
ALG_COSIGNATURE_V1 = 0x04
EM_DASH = '—'
SIG_PREFIX = (EM_DASH + ' ').encode('utf-8')
MAX_NOTE_BYTES = 65536
MAX_REQUEST_BYTES = 65536
MAX_SIGNATURES = 64
MAX_PROOF_LINES = 63
COSIGNATURE_BYTES = 8 + 64
EMPTY_ROOT = hashlib.sha256(b'').digest()
ORIGIN_PREFIX = 'rightsframes/anchor-log/'
FUTURE_SKEW_SECONDS = 300
CONFIG_NAME = 'witness.json'
CONFIG_SCHEMA = 'rf.witness-config.v1'
KEY_NAME = 'witness_key.pem'
LOCK_NAME = 'witness.lock'
PASSPHRASE_ENV = 'RF_WITNESS_PASSPHRASE_FILE'
DEFAULT_QPD = 1440
MAX_EVIDENCE_FILES = 1000
TEXT = 'text/plain; charset=utf-8'
SIZE_TYPE = 'text/x.tlog.size'
_DECIMAL = re.compile(r'(0|[1-9][0-9]{0,18})\Z')
_KEY_HASH = re.compile(r'[0-9a-fA-F]{8}\Z')
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_ORIGIN_HASH_PATH = re.compile(r'/([0-9a-f]{64})/checkpoint\Z')


# ---------------------------------------------------------------- formats ---

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def _unb64(text: str) -> bytes:
    """Standard padded base64, accepted only in its one canonical spelling."""
    raw = base64.b64decode(text, validate=True)
    if _b64(raw) != text:
        raise ValueError('base64 is not canonical')
    return raw


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def valid_name(name: Any) -> bool:
    """A signed-note key name (or origin): non-empty, <= 255 bytes, no spaces, '+' or controls."""
    if not isinstance(name, str) or not name or '+' in name or len(name.encode('utf-8')) > 255:
        return False
    return not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in name)


def key_hash(name: str, algorithm: int, public_raw: bytes) -> bytes:
    return _sha256(name.encode('utf-8') + b'\n' + bytes([algorithm]) + public_raw)[:4]


def vkey(name: str, algorithm: int, public_raw: bytes) -> str:
    return f'{name}+{key_hash(name, algorithm, public_raw).hex()}+{_b64(bytes([algorithm]) + public_raw)}'


def parse_vkey(text: Any, algorithms: Sequence[int] = (ALG_ED25519, ALG_COSIGNATURE_V1)) -> dict[str, Any]:
    """An Ed25519 verifier key (<name>+<hex key ID>+<base64(type || key)>), checked."""
    if not isinstance(text, str):
        raise ValueError('a verifier key must be text')
    name, plus1, rest = text.partition('+')
    hash_hex, plus2, key_b64 = rest.partition('+')
    if not plus1 or not plus2 or not valid_name(name) or not _KEY_HASH.match(hash_hex):
        raise ValueError(f'malformed verifier key {text[:80]!r} (expected name+keyhash+key)')
    try:
        raw = _unb64(key_b64)
    except ValueError:
        raise ValueError(f'malformed verifier key {text[:80]!r}: the key is not canonical base64') from None
    if len(raw) != 33 or raw[0] not in algorithms:
        wanted = ' or '.join(f'0x{alg:02x}' for alg in algorithms)
        raise ValueError(f'verifier key {name!r} is not an Ed25519 key of type {wanted}')
    digest = key_hash(name, raw[0], raw[1:])
    if digest.hex() != hash_hex.lower():
        raise ValueError(f'verifier key {name!r}: the key hash does not match the name and key')
    return {'name': name, 'algorithm': raw[0], 'public_raw': raw[1:], 'key_hash': digest,
            'public': Ed25519PublicKey.from_public_bytes(raw[1:]), 'vkey': text}


def parse_signatures(block: bytes) -> list[tuple[str, bytes, bytes]]:
    """Signature lines, each '<em dash> <name> <base64(key ID || signature)>' + newline."""
    if not block.endswith(b'\n'):
        raise ValueError('signature lines must end with a newline')
    lines = block[:-1].split(b'\n')
    if len(lines) > MAX_SIGNATURES:
        raise ValueError('too many signatures')
    signatures = []
    for line in lines:
        if not line.startswith(SIG_PREFIX):
            raise ValueError('malformed signature line')
        name, space, encoded = line[len(SIG_PREFIX):].decode('utf-8').partition(' ')
        if not space or not valid_name(name) or not encoded or ' ' in encoded:
            raise ValueError('malformed signature line')
        raw = _unb64(encoded)
        if len(raw) < 5:
            raise ValueError('signature is too short')
        signatures.append((name, raw[:4], raw[4:]))
    return signatures


def parse_note(data: bytes) -> tuple[bytes, list[tuple[str, bytes, bytes]]]:
    """A signed note -> (text including its final newline, signatures)."""
    if len(data) > MAX_NOTE_BYTES:
        raise ValueError('note is too large')
    try:
        decoded = data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('note is not UTF-8') from None
    if any(ord(ch) < 0x20 and ch != '\n' for ch in decoded):
        raise ValueError('note contains control characters')
    split = data.rfind(b'\n\n')
    if split < 0:
        raise ValueError('note has no signature block')
    return data[:split + 1], parse_signatures(data[split + 2:])


def parse_checkpoint(text: bytes) -> tuple[str, int, bytes, list[str]]:
    """A checkpoint note text -> (origin, tree size, root hash, extension lines)."""
    lines = text.decode('utf-8').split('\n')
    if len(lines) < 4 or lines[-1] != '':
        raise ValueError('checkpoint needs an origin, a tree size and a root hash')
    origin, size_text, root_text, *extensions = lines[:-1]
    if not valid_name(origin):
        raise ValueError('checkpoint origin is malformed')
    if not _DECIMAL.match(size_text):
        raise ValueError('checkpoint tree size is not a canonical decimal')
    root = _unb64(root_text)
    if len(root) != 32:
        raise ValueError('checkpoint root hash is not 32 bytes')
    if any(not line for line in extensions):
        raise ValueError('checkpoint has an empty extension line')
    return origin, int(size_text), root, extensions


def signature_line(name: str, digest: bytes, signature: bytes) -> bytes:
    return f'{EM_DASH} {name} {_b64(digest + signature)}\n'.encode('utf-8')


def cosignature_message(text: bytes, timestamp: int) -> bytes:
    return b'cosignature/v1\ntime %d\n' % timestamp + text


def verify_cosignature(text: bytes, public: Ed25519PublicKey, signature: bytes) -> int | None:
    """The timestamp of a valid cosignature/v1 signature over `text`, else None."""
    if len(signature) != COSIGNATURE_BYTES:
        return None
    timestamp = int.from_bytes(signature[:8], 'big')
    try:
        public.verify(signature[8:], cosignature_message(text, timestamp))
    except InvalidSignature:
        return None
    return timestamp


def _verify_ed25519(public: Ed25519PublicKey, signature: bytes, message: bytes) -> bool:
    try:
        public.verify(signature, message)
    except InvalidSignature:
        return False
    return True


# ------------------------------------------------------- RFC 6962 Merkle ---

def _node(left: bytes, right: bytes) -> bytes:
    return _sha256(b'\x01' + left + right)


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """RFC 6962 Merkle tree hash of the leaf data (leaf = SHA-256(0x00 || data))."""
    peaks: list[tuple[int, bytes]] = []
    for data in leaves:
        height, digest = 0, _sha256(b'\x00' + data)
        while peaks and peaks[-1][0] == height:
            digest = _node(peaks.pop()[1], digest)
            height += 1
        peaks.append((height, digest))
    if not peaks:
        return EMPTY_ROOT
    digest = peaks.pop()[1]
    while peaks:
        digest = _node(peaks.pop()[1], digest)
    return digest


def verify_consistency(size1: int, size2: int, proof: Sequence[bytes], root1: bytes, root2: bytes) -> bool:
    """RFC 9162 section 2.1.4.2: does the tree of size2 leaves extend the tree of size1?"""
    if not 0 <= size1 <= size2:
        return False
    if size1 == size2:
        return not proof and root1 == root2
    if size1 == 0:
        return not proof
    if not proof or len(proof) > 2 * 64:
        return False
    nodes = list(proof)
    if size1 & (size1 - 1) == 0:
        nodes.insert(0, root1)
    fn, sn = size1 - 1, size2 - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = nodes[0]
    for sibling in nodes[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = _node(sibling, fr)
            sr = _node(sibling, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node(sr, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root1 and sr == root2


# --------------------------------------------- RightsFrames verification ---

def verify_rightsframes_checkpoint(note: bytes, anchor_hashes: Sequence[str], *,
                                   log_public_raw: bytes | None = None,
                                   witnesses: Sequence[dict[str, Any]] = (), quorum: int = 0,
                                   now: int | None = None, max_age: int | None = None) -> dict[str, Any]:
    """Check a RightsFrames witnessed checkpoint against the anchors it claims to cover.

    Raises ValueError on the first failed check. Passes only if the checkpoint is for this
    node's anchor log (origin = its genesis anchor), its root is the RFC 6962 root of the
    first `size` anchor hashes, the node's checkpoint key signed it (when given), every
    cosignature by a trusted witness verifies, and at least `quorum` trusted witnesses
    cosigned it (within `max_age` seconds, when given).
    """
    text, signatures = parse_note(note)
    origin, size, root, extensions = parse_checkpoint(text)
    if extensions:
        raise ValueError('a RightsFrames checkpoint carries no extension lines')
    if not anchor_hashes or not all(isinstance(item, str) and _HEX64.match(item) for item in anchor_hashes):
        raise ValueError('a checkpoint needs the anchors it covers')
    if origin != ORIGIN_PREFIX + anchor_hashes[0]:
        raise ValueError(f'the checkpoint is for another log ({origin[:120]}), not this node')
    if not 1 <= size <= len(anchor_hashes):
        raise ValueError(f'the checkpoint covers {size} anchors; the bundle holds {len(anchor_hashes)}')
    if merkle_root([bytes.fromhex(item) for item in anchor_hashes[:size]]) != root:
        raise ValueError(f'the checkpoint root does not match anchors 1..{size}: these anchors are not '
                         'the history the checkpoint commits to')
    result: dict[str, Any] = {'origin': origin, 'size': size, 'root': _b64(root)}
    if log_public_raw is not None:
        public = Ed25519PublicKey.from_public_bytes(log_public_raw)
        digest = key_hash(origin, ALG_ED25519, log_public_raw)
        own = [sig for name, kid, sig in signatures if name == origin and kid == digest]
        if not own:
            raise ValueError("the checkpoint is not signed by the node's checkpoint key")
        if not all(_verify_ed25519(public, sig, text) for sig in own):
            raise ValueError("the checkpoint signature by the node's checkpoint key does not verify")
        result['log_vkey'] = vkey(origin, ALG_ED25519, log_public_raw)
    current = int(time.time()) if now is None else now
    cosigners, stale = [], []
    for witness in witnesses:
        mine = [sig for name, kid, sig in signatures
                if name == witness['name'] and kid == witness['key_hash']]
        stamps = [verify_cosignature(text, witness['public'], sig) for sig in mine]
        if any(stamp is None for stamp in stamps):
            raise ValueError(f'a cosignature by trusted witness {witness["name"]} does not verify')
        if not stamps:
            continue
        newest = max(stamps)
        if newest > current + FUTURE_SKEW_SECONDS:
            raise ValueError(f'the cosignature by witness {witness["name"]} is dated in the future')
        if max_age is not None and current - newest > max_age:
            stale.append(witness['name'])
            continue
        cosigners.append({'name': witness['name'], 'timestamp': newest})
    trusted = {(item['name'], item['key_hash']) for item in witnesses}
    result['untrusted_cosigners'] = sorted({name for name, kid, _ in signatures
                                            if name != origin and (name, kid) not in trusted})
    result['cosigners'] = cosigners
    if len(cosigners) < quorum:
        detail = f' ({", ".join(stale)} cosigned too long ago)' if stale else ''
        raise ValueError(f'{len(cosigners)} of the required {quorum} trusted witnesses cosigned the '
                         f'checkpoint{detail}')
    return result


# ---------------------------------------------------------------- witness ---

def parse_add_checkpoint(body: bytes) -> tuple[int, list[bytes], bytes]:
    """An add-checkpoint request body -> (old size, consistency proof, checkpoint note)."""
    first, newline, rest = body.partition(b'\n')
    if not newline or not first.startswith(b'old '):
        raise ValueError('the request must start with "old <size>"')
    old_text = first[4:].decode('ascii', 'replace')
    if not _DECIMAL.match(old_text):
        raise ValueError('old size is not a canonical decimal')
    proof: list[bytes] = []
    while True:
        line, newline, rest = rest.partition(b'\n')
        if not newline:
            raise ValueError('the request has no blank line before the checkpoint')
        if not line:
            break
        if len(proof) == MAX_PROOF_LINES:
            raise ValueError(f'more than {MAX_PROOF_LINES} proof lines')
        try:
            node = _unb64(line.decode('ascii'))
        except (ValueError, UnicodeDecodeError):
            raise ValueError('a proof line is not canonical base64') from None
        if len(node) != 32:
            raise ValueError('a proof line is not a 32-byte hash')
        proof.append(node)
    return int(old_text), proof, rest


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        if os.name == 'posix':
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


def _passphrase() -> bytes | None:
    name = os.environ.get(PASSPHRASE_ENV, '').strip()
    if not name:
        return None
    value = Path(name).read_bytes().strip()
    if len(value) < 16:
        raise ValueError(f'the passphrase in {PASSPHRASE_ENV} must be at least 16 characters')
    return value


def _owner_only(path: Path) -> None:
    if os.name == 'posix' and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise PermissionError(f'{path} must be readable by its owner only (chmod 600)')


@contextlib.contextmanager
def exclusive_lock(directory: Path) -> Iterator[None]:
    """Hold the witness directory against a second witness process (or a config change)."""
    handle = open(directory / LOCK_NAME, 'a+b')  # noqa: SIM115 - held for the block
    try:
        try:
            if os.name == 'nt':
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError(f'another witness process is using {directory}') from None
        yield
    finally:
        handle.close()


def init_witness(directory: Path, name: str) -> str:
    """Create a witness directory with a new key; returns the witness verifier key."""
    if not valid_name(name):
        raise ValueError('the witness name must be a key name without spaces or "+", '
                         'such as witness.example.org/w1')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (directory / KEY_NAME).exists() or (directory / CONFIG_NAME).exists():
        raise ValueError(f'{directory} already holds a witness')
    private = Ed25519PrivateKey.generate()
    passphrase = _passphrase()
    encryption = (serialization.BestAvailableEncryption(passphrase) if passphrase
                  else serialization.NoEncryption())
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    fd = os.open(directory / KEY_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(pem)
        handle.flush()
        os.fsync(handle.fileno())
    config = {'schema': CONFIG_SCHEMA, 'name': name, 'logs': []}
    _atomic_write(directory / CONFIG_NAME, (json.dumps(config, indent=1) + '\n').encode('utf-8'))
    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return vkey(name, ALG_COSIGNATURE_V1, raw)


def _read_config(directory: Path) -> dict[str, Any]:
    config = json.loads((directory / CONFIG_NAME).read_text(encoding='utf-8'))
    if not isinstance(config, dict) or config.get('schema') != CONFIG_SCHEMA \
            or not valid_name(config.get('name')) or not isinstance(config.get('logs'), list):
        raise ValueError(f'{CONFIG_NAME} is malformed')
    return config


def add_log(directory: Path, log_vkey: str, origin: str | None = None, qpd: int = DEFAULT_QPD) -> dict[str, Any]:
    """Trust a log: checkpoints of `origin` signed by `log_vkey` (origin defaults to the key name)."""
    key = parse_vkey(log_vkey, (ALG_ED25519,))
    origin = key['name'] if origin is None else origin
    if not valid_name(origin):
        raise ValueError('the origin is malformed')
    if not isinstance(qpd, int) or not 1 <= qpd <= 1_000_000:
        raise ValueError('qpd must be between 1 and 1000000')
    with exclusive_lock(directory):
        config = _read_config(directory)
        for log in config['logs']:
            if log['origin'] == origin:
                if log_vkey in log['vkeys']:
                    raise ValueError(f'the witness already trusts that key for {origin}')
                log['vkeys'].append(log_vkey)
                break
        else:
            config['logs'].append({'origin': origin, 'vkeys': [log_vkey], 'qpd': qpd})
        _atomic_write(directory / CONFIG_NAME, (json.dumps(config, indent=1) + '\n').encode('utf-8'))
    return config


class Witness:
    """The witness state machine, independent of HTTP (add_checkpoint and checkpoint)."""

    def __init__(self, directory: Path, clock: Any = time.time):
        self.directory = directory
        self.clock = clock
        config = _read_config(directory)
        self.name = config['name']
        key_path = directory / KEY_NAME
        _owner_only(key_path)
        private = serialization.load_pem_private_key(key_path.read_bytes(), password=_passphrase())
        if not isinstance(private, Ed25519PrivateKey):
            raise TypeError(f'{KEY_NAME} is not an Ed25519 key')
        self._private = private
        raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public = private.public_key()
        self.key_hash = key_hash(self.name, ALG_COSIGNATURE_V1, raw)
        self.vkey = vkey(self.name, ALG_COSIGNATURE_V1, raw)
        self.logs: dict[str, dict[str, Any]] = {}
        for log in config['logs']:
            keys = {}
            for text in log['vkeys']:
                key = parse_vkey(text, (ALG_ED25519,))
                keys[(key['name'], key['key_hash'])] = key['public']
            qpd = log.get('qpd', DEFAULT_QPD)
            if not valid_name(log.get('origin')) or not keys or not isinstance(qpd, int) or qpd < 1:
                raise ValueError(f'{CONFIG_NAME}: a log entry is malformed')
            self.logs[log['origin']] = {'keys': keys, 'qpd': qpd}
        (directory / 'state').mkdir(mode=0o700, exist_ok=True)
        (directory / 'evidence').mkdir(mode=0o700, exist_ok=True)
        self._lock = threading.Lock()
        self._recent: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)

    def _state_path(self, origin: str) -> Path:
        return self.directory / 'state' / hashlib.sha256(origin.encode('utf-8')).hexdigest()

    def _stored(self, origin: str) -> tuple[int, bytes]:
        """(size, root) of the newest checkpoint cosigned for origin; (0, empty root) if none."""
        path = self._state_path(origin)
        if not path.exists():
            return 0, EMPTY_ROOT
        text, signatures = parse_note(path.read_bytes())
        stored_origin, size, root, _ = parse_checkpoint(text)
        mine = [sig for name, kid, sig in signatures if name == self.name and kid == self.key_hash]
        if stored_origin != origin or not mine or verify_cosignature(text, self.public, mine[0]) is None:
            raise RuntimeError(f'the stored state for {origin} is corrupt; refusing to witness it')
        return size, root

    def checkpoint(self, origin_hash: str) -> bytes | None:
        """The newest cosigned checkpoint of the log whose origin hashes to origin_hash."""
        path = self.directory / 'state' / origin_hash
        return path.read_bytes() if _HEX64.match(origin_hash) and path.exists() else None

    def _evidence(self, origin: str, body: bytes, reason: str) -> None:
        folder = self.directory / 'evidence'
        if sum(1 for _ in folder.iterdir()) >= MAX_EVIDENCE_FILES:
            return
        stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(self.clock()))
        digest = hashlib.sha256(origin.encode('utf-8')).hexdigest()[:16]
        name = f'{stamp}-{digest}-{reason}-{hashlib.sha256(body).hexdigest()[:12]}.txt'
        with contextlib.suppress(OSError):
            _atomic_write(folder / name, body)

    def _rate_limited(self, origin: str, now: float) -> bool:
        recent = self._recent[origin]
        while recent and now - recent[0] >= 86400:
            recent.popleft()
        return len(recent) >= self.logs[origin]['qpd']

    def add_checkpoint(self, body: bytes) -> tuple[int, str, bytes]:
        """Handle one add-checkpoint request body; returns (HTTP status, content type, body)."""
        if len(body) > MAX_REQUEST_BYTES:
            return 413, TEXT, b'request too large\n'
        try:
            old, proof, note = parse_add_checkpoint(body)
            text, signatures = parse_note(note)
            origin, size, root, _ = parse_checkpoint(text)
        except (ValueError, UnicodeDecodeError) as exc:
            return 400, TEXT, f'malformed request: {exc}\n'.encode('utf-8')
        log = self.logs.get(origin)
        if log is None:
            return 404, TEXT, b'unknown log origin\n'
        trusted = [(name, kid, sig) for name, kid, sig in signatures if (name, kid) in log['keys']]
        if not trusted:
            return 403, TEXT, b'the checkpoint carries no signature by a trusted key of this log\n'
        if not all(_verify_ed25519(log['keys'][(name, kid)], sig, text) for name, kid, sig in trusted):
            return 403, TEXT, b'a log signature does not verify\n'
        if old > size:
            return 400, TEXT, b'old size is larger than the checkpoint size\n'
        with self._lock:
            now = self.clock()
            if self._rate_limited(origin, now):
                return 429, TEXT, b'too many checkpoints for this log today\n'
            try:
                stored_size, stored_root = self._stored(origin)
            except (RuntimeError, ValueError, OSError) as exc:
                return 500, TEXT, f'{exc}\n'.encode('utf-8')
            if old != stored_size:
                return 409, SIZE_TYPE, f'{stored_size}\n'.encode('ascii')
            if size == 0 and root != EMPTY_ROOT:
                return 422, TEXT, b'an empty tree must have the empty root\n'
            if old == 0 and proof:
                return 422, TEXT, b'old size 0 takes no proof\n'
            if old and not verify_consistency(old, size, proof, stored_root, root):
                self._evidence(origin, body, 'inconsistent')
                return 422, TEXT, b'the checkpoint is not consistent with the one this witness cosigned\n'
            timestamp = int(now)
            signature = self._private.sign(cosignature_message(text, timestamp))
            line = signature_line(self.name, self.key_hash, timestamp.to_bytes(8, 'big') + signature)
            kept = b''.join(signature_line(name, kid, sig) for name, kid, sig in trusted)
            try:
                _atomic_write(self._state_path(origin), text + b'\n' + kept + line)
            except OSError:
                return 500, TEXT, b'the witness could not persist its state\n'
            self._recent[origin].append(now)
        return 200, TEXT, line


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'rf-witness/1'
    sys_version = ''
    protocol_version = 'HTTP/1.1'
    timeout = 15
    witness: Witness
    prefix = ''

    def _send(self, code: int, content_type: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        if self.path != self.prefix + '/add-checkpoint':
            self._send(404, TEXT, b'not found\n')
            return
        length = self.headers.get('Content-Length', '')
        if not length.isdigit():
            self.close_connection = True
            self._send(411, TEXT, b'Content-Length required\n')
            return
        if int(length) > MAX_REQUEST_BYTES:
            self.close_connection = True
            self._send(413, TEXT, b'request too large\n')
            return
        body = self.rfile.read(int(length))
        code, content_type, response = self.witness.add_checkpoint(body)
        self._send(code, content_type, response)

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        match = _ORIGIN_HASH_PATH.match(self.path[len(self.prefix):]) if self.path.startswith(self.prefix) else None
        note = self.witness.checkpoint(match.group(1)) if match else None
        if note is None:
            self._send(404, TEXT, b'not found\n')
        else:
            self._send(200, TEXT, note)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - http.server API
        sys.stderr.write('%s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), format % args))


def make_server(witness: Witness, host: str, port: int, prefix: str = '') -> http.server.ThreadingHTTPServer:
    handler = type('WitnessHandler', (_Handler,), {'witness': witness, 'prefix': prefix.rstrip('/')})
    server_class = http.server.ThreadingHTTPServer
    if ':' in host:  # an IPv6 address
        server_class = type('WitnessServer6', (server_class,), {'address_family': socket.AF_INET6})
    server = server_class((host, port), handler)
    server.daemon_threads = True
    return server


# ---------------------------------------------------------------------- cli ---

def _listen(text: str) -> tuple[str, int]:
    host, colon, port = text.rpartition(':')
    if not colon or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError('expected HOST:PORT')
    return host.strip('[]') or '127.0.0.1', int(port)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Reference C2SP witness (c2sp.org/tlog-witness).')
    sub = parser.add_subparsers(dest='command', required=True)
    p_init = sub.add_parser('init', help='create a witness directory and key; prints the witness key')
    p_init.add_argument('--dir', required=True, type=Path)
    p_init.add_argument('--name', required=True, help='witness name, e.g. witness.example.org/w1')
    p_log = sub.add_parser('add-log', help='trust a log: its verifier key (and origin)')
    p_log.add_argument('--dir', required=True, type=Path)
    p_log.add_argument('--vkey', required=True, help="the log's verifier key")
    p_log.add_argument('--origin', help='the log origin (default: the verifier key name)')
    p_log.add_argument('--qpd', type=int, default=DEFAULT_QPD, help='checkpoints accepted per day')
    p_key = sub.add_parser('vkey', help="print this witness's verifier key")
    p_key.add_argument('--dir', required=True, type=Path)
    p_serve = sub.add_parser('serve', help='serve the witness over HTTP')
    p_serve.add_argument('--dir', required=True, type=Path)
    p_serve.add_argument('--listen', type=_listen, default=('127.0.0.1', 8080), help='HOST:PORT')
    p_serve.add_argument('--prefix', default='', help='URL path prefix, e.g. /witness')
    args = parser.parse_args(argv)
    try:
        if args.command == 'init':
            print(init_witness(args.dir, args.name))
        elif args.command == 'add-log':
            config = add_log(args.dir, args.vkey, args.origin, args.qpd)
            print(f'trusting {len(config["logs"])} log(s); restart the witness to apply')
        elif args.command == 'vkey':
            print(Witness(args.dir).vkey)
        else:
            with exclusive_lock(args.dir):
                witness = Witness(args.dir)
                server = make_server(witness, *args.listen, prefix=args.prefix)
                print(f'witness {witness.vkey}', file=sys.stderr)
                print(f'listening on http://{args.listen[0]}:{args.listen[1]}{args.prefix}/add-checkpoint',
                      file=sys.stderr)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    # Expected on Ctrl-C: allow graceful exit; cleanup runs in finally.
                    pass
                finally:
                    server.server_close()
    except (ValueError, TypeError, OSError, RuntimeError) as exc:
        print(f'rf_witness: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
