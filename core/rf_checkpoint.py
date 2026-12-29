"""C2SP checkpoints of the anchor log, cosigned by independent witnesses against split views.

A split view is a node showing different parties different histories. Each history is
signed and internally consistent, so only parties who compare what they were shown (their
anchor pins) notice. Witnesses compare for them: every day the node signs a
checkpoint of its anchor log and sends it to its witnesses, and a witness cosigns a
checkpoint only if it extends every checkpoint of that log it cosigned before. Two
diverging histories can therefore never both carry its cosignature, and a party that
requires a quorum of trusted witnesses on the checkpoint covering its evidence sees the
one history every other such party sees, without comparing pins with anyone.

The formats are the C2SP ones, so any C2SP witness (c2sp.org/tlog-witness) can witness a
RightsFrames node, including those of the public witness network (witness-network.org):

  log          the anchor log. Leaf i is the raw 32-byte anchor_hash of anchor i+1, in
               the RFC 6962 / RFC 9162 Merkle tree that core/rf_merkle.py builds
               (leaf = SHA-256(0x00 || hash), node = SHA-256(0x01 || left || right))
  origin       "rightsframes.online/anchor-log/" + the anchor_hash of anchor 1: the
               project's own domain, so no other project's log can have the name. Derived
               from the genesis anchor, so it never changes, every history of one node
               shares it, and anyone holding the anchors recomputes it
  checkpoint   c2sp.org/tlog-checkpoint (origin, number of anchors, base64 root, no
               extension lines) as a c2sp.org/signed-note signed by the checkpoint key
               (Ed25519, signature type 0x01, key name = origin)
  cosignature  c2sp.org/tlog-cosignature: ML-DSA-44 (signature type 0x06, post-quantum,
               FIPS 204 over the CosignedSubtree structure "subtree/v1") or Ed25519
               cosignature/v1 (type 0x04). A witness may have one key of each under its
               name: it is asked once, returns a cosignature per key, and counts once

The checkpoint key is its own Ed25519 key and does not rotate with the anchor keys:
witnesses are configured with one key per origin and do not follow key changes. Buyers
do not depend on it, because the verifier checks the witnessed root against the node's
signed anchors. Like the anchor keys it is sealed at rest (role 'checkpoint') or held in
a device through RF_CHECKPOINT_SIGNER_COMMAND (core/rf_signer.py). The node never signs a
checkpoint of an anchor log that does not verify.

Files in the data directory:
  checkpoint_key.pem, checkpoint_key.pub.pem   the checkpoint key
  witnesses.conf             the witnesses to ask and the quorum (tools/rf_checkpoint.py);
                             a witness with two keys has two lines with one name and URL
  witnessed_checkpoint.txt   the newest checkpoint that reached the quorum, with its
                             cosignatures (tools/rf_export_evidence.py embeds it)
  witness_state.json         the tree size each witness last cosigned
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

try:  # imported as core.rf_checkpoint (package) or as rf_checkpoint (core/ on sys.path)
    from . import rf_core as _core
    from . import rf_merkle as _merkle
    from . import rf_signer as _signer
except ImportError:
    import rf_core as _core  # type: ignore[no-redef]
    import rf_merkle as _merkle  # type: ignore[no-redef]
    import rf_signer as _signer  # type: ignore[no-redef]

ORIGIN_PREFIX = 'rightsframes.online/anchor-log/'
ROLE = 'checkpoint'
KEY_NAME = 'checkpoint_key.pem'
PUBLIC_NAME = 'checkpoint_key.pub.pem'
WITNESSED_NAME = 'witnessed_checkpoint.txt'
WITNESSES_NAME = 'witnesses.conf'
STATE_NAME = 'witness_state.json'
STATE_SCHEMA = 'rf.witness-state.v1'
ALG_ED25519 = 0x01
ALG_COSIGNATURE_V1 = 0x04
ALG_MLDSA44 = 0x06
COSIGNER_ALGORITHMS = (ALG_COSIGNATURE_V1, ALG_MLDSA44)
ALGORITHM_NAMES = {ALG_ED25519: 'Ed25519', ALG_COSIGNATURE_V1: 'Ed25519', ALG_MLDSA44: 'ML-DSA-44'}
PUBLIC_KEY_BYTES = {ALG_ED25519: 32, ALG_COSIGNATURE_V1: 32, ALG_MLDSA44: 1312}
MLDSA44_COSIGNATURE_BYTES = 8 + 2420
SUBTREE_LABEL = b'subtree/v1\n\x00'
EMPTY_ROOT = hashlib.sha256(b'').digest()
EM_DASH = '—'
MAX_NOTE_BYTES = 65536
MAX_SIGNATURES = 64
MAX_RESPONSE_BYTES = 65536
MAX_WITNESSES = 32
HTTP_TIMEOUT_SECONDS = 30
USER_AGENT = 'rightsframes-checkpoint/1'
COSIGNATURE_BYTES = 8 + 64
_HEX64 = re.compile(r'[0-9a-f]{64}\Z')
_KEY_HASH = re.compile(r'[0-9a-fA-F]{8}\Z')
_DECIMAL = re.compile(r'(0|[1-9][0-9]{0,18})\Z')
LOOPBACK_HOSTS = ('localhost', '127.0.0.1', '::1')

# Why a witness refused, by HTTP status (c2sp.org/tlog-witness).
REFUSALS = {
    400: 'the witness rejected the request as malformed',
    403: 'the witness does not trust this checkpoint key for this origin; send its operator '
         'the log verifier key (python tools/rf_checkpoint.py show)',
    404: 'the witness does not know this log; ask its operator to add the origin and the log '
         'verifier key (python tools/rf_checkpoint.py show)',
    413: 'the witness refused the request as too large',
    422: 'the witness refused: this checkpoint does not extend the history it cosigned before '
         '(a fork or a rolled-back anchor log); investigate before anchoring again',
    429: 'the witness is rate limiting this log; the next run tries again',
}


class WitnessConfigError(ValueError):
    """witnesses.conf is malformed or names an unusable witness."""


# ------------------------------------------------------------------ formats --

def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def _unb64(text: str) -> bytes:
    """Standard base64 with padding, accepted only in its one canonical spelling."""
    if not isinstance(text, str):
        raise ValueError('base64 text must be a string')
    raw = base64.b64decode(text, validate=True)
    if _b64(raw) != text:
        raise ValueError('base64 is not canonical')
    return raw


def valid_name(name: Any) -> bool:
    """A c2sp.org/signed-note key name: non-empty, no spaces, no '+', no controls, <= 255 bytes."""
    if not isinstance(name, str) or not name or '+' in name or len(name.encode('utf-8')) > 255:
        return False
    return not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in name)


def key_hash(name: str, algorithm: int, public_raw: bytes) -> bytes:
    """c2sp.org/signed-note key ID: SHA-256(name || 0x0A || type || public key)[:4]."""
    return hashlib.sha256(name.encode('utf-8') + b'\n' + bytes([algorithm]) + public_raw).digest()[:4]


def vkey(name: str, algorithm: int, public_raw: bytes) -> str:
    """The verifier key string: <name>+<hex key ID>+<base64(type || public key)>."""
    return f'{name}+{key_hash(name, algorithm, public_raw).hex()}+{_b64(bytes([algorithm]) + public_raw)}'


def _mldsa() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        mldsa.MLDSA44PublicKey  # noqa: B018 - probe the class
    except (ImportError, AttributeError):
        raise ValueError('ML-DSA-44 witness keys need a cryptography build with ML-DSA; '
                         'upgrade cryptography') from None
    return mldsa


def parse_vkey(text: Any, algorithms: Sequence[int] = (ALG_ED25519, ALG_COSIGNATURE_V1)) -> dict[str, Any]:
    """Parse and check a verifier key: an Ed25519 note key (0x01), an Ed25519 cosignature/v1
    key (0x04) or an ML-DSA-44 cosignature key (0x06), of one of `algorithms`."""
    if not isinstance(text, str):
        raise ValueError('a verifier key must be text')
    name, plus1, rest = text.partition('+')
    hash_hex, plus2, key_b64 = rest.partition('+')
    if not plus1 or not plus2 or not valid_name(name) or not _KEY_HASH.match(hash_hex):
        raise ValueError('malformed verifier key (expected name+keyhash+base64key)')
    try:
        raw = _unb64(key_b64)
    except ValueError as exc:
        raise ValueError('malformed verifier key: the key is not canonical base64') from exc
    if not raw or raw[0] not in algorithms or len(raw) != 1 + PUBLIC_KEY_BYTES.get(raw[0], -1):
        raise ValueError('unsupported verifier key type (expected '
                         + ' or '.join(f'{ALGORITHM_NAMES[alg]}, type 0x{alg:02x}' for alg in algorithms) + ')')
    digest = key_hash(name, raw[0], raw[1:])
    if digest.hex() != hash_hex.lower():
        raise ValueError('verifier key hash does not match its name and key')
    public = (_mldsa().MLDSA44PublicKey.from_public_bytes(raw[1:]) if raw[0] == ALG_MLDSA44
              else Ed25519PublicKey.from_public_bytes(raw[1:]))
    return {'name': name, 'algorithm': raw[0], 'public_raw': raw[1:], 'key_hash': digest,
            'public': public, 'vkey': text, 'algorithm_name': ALGORITHM_NAMES[raw[0]]}


def checkpoint_text(origin: str, size: int, root: bytes) -> bytes:
    """c2sp.org/tlog-checkpoint note text: origin, tree size, base64 root, each newline-ended."""
    return f'{origin}\n{size}\n{_b64(root)}\n'.encode('utf-8')


def signature_line(name: str, digest: bytes, signature: bytes) -> bytes:
    return f'{EM_DASH} {name} {_b64(digest + signature)}\n'.encode('utf-8')


def _parse_signature_line(line: bytes) -> tuple[str, bytes, bytes]:
    text = line.decode('utf-8')
    prefix = EM_DASH + ' '
    if not text.startswith(prefix):
        raise ValueError('malformed signature line')
    name, space, encoded = text[len(prefix):].partition(' ')
    if not space or not valid_name(name) or not encoded or ' ' in encoded:
        raise ValueError('malformed signature line')
    raw = _unb64(encoded)
    if len(raw) < 5:
        raise ValueError('signature line is too short')
    return name, raw[:4], raw[4:]


def parse_signature_lines(block: bytes) -> list[tuple[str, bytes, bytes]]:
    """Signature lines (each ending in a newline) -> [(key name, key ID, signature)]."""
    if not block.endswith(b'\n'):
        raise ValueError('signature lines must end with a newline')
    lines = block[:-1].split(b'\n')
    if len(lines) > MAX_SIGNATURES:
        raise ValueError('too many signatures')
    return [_parse_signature_line(line) for line in lines]


def parse_note(data: bytes) -> tuple[bytes, list[tuple[str, bytes, bytes]]]:
    """Split a c2sp.org/signed-note into its text (with final newline) and its signatures."""
    if not isinstance(data, bytes) or len(data) > MAX_NOTE_BYTES:
        raise ValueError('note is missing or too large')
    try:
        decoded = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError('note is not UTF-8') from exc
    if any(ord(ch) < 0x20 and ch != '\n' for ch in decoded):
        raise ValueError('note contains control characters')
    split = data.rfind(b'\n\n')
    if split < 0:
        raise ValueError('note has no signature block')
    return data[:split + 1], parse_signature_lines(data[split + 2:])


def parse_checkpoint_text(text: bytes) -> tuple[str, int, bytes]:
    """A RightsFrames checkpoint text: exactly origin, tree size and root (no extensions)."""
    lines = text.decode('utf-8').split('\n')
    if len(lines) != 4 or lines[3] != '':
        raise ValueError('checkpoint must hold exactly an origin, a tree size and a root hash')
    origin, size_text, root_text = lines[:3]
    if not valid_name(origin):
        raise ValueError('checkpoint origin is malformed')
    if not _DECIMAL.match(size_text):
        raise ValueError('checkpoint tree size is not a canonical decimal')
    root = _unb64(root_text)
    if len(root) != 32:
        raise ValueError('checkpoint root hash is not 32 bytes')
    return origin, int(size_text), root


def cosignature_message(text: bytes, timestamp: int) -> bytes:
    """What a cosignature/v1 Ed25519 cosigner signs (c2sp.org/tlog-cosignature)."""
    return b'cosignature/v1\ntime %d\n' % timestamp + text


def cosigned_subtree(cosigner: str, timestamp: int, text: bytes) -> bytes:
    """What an ML-DSA-44 cosigner signs for a checkpoint (c2sp.org/tlog-cosignature): the
    CosignedSubtree "subtree/v1\\n\\0" || name<1..255> || u64 time || origin<1..255> ||
    u64 0 || u64 size || root. RightsFrames checkpoints have no extension lines."""
    origin, size, root = parse_checkpoint_text(text)
    name_raw, origin_raw = cosigner.encode('utf-8'), origin.encode('utf-8')
    if not 1 <= len(name_raw) <= 255 or not 0 <= timestamp < 1 << 64 or (size == 0 and root != EMPTY_ROOT):
        raise ValueError('cannot build the cosigned structure')
    return (SUBTREE_LABEL + bytes([len(name_raw)]) + name_raw + timestamp.to_bytes(8, 'big')
            + bytes([len(origin_raw)]) + origin_raw + (0).to_bytes(8, 'big') + size.to_bytes(8, 'big') + root)


def verify_cosignature(text: bytes, witness: dict[str, Any], signature: bytes) -> int:
    """Check one checkpoint cosignature by `witness` (an Ed25519 0x04 or ML-DSA-44 0x06 key);
    returns its timestamp or raises ValueError."""
    mldsa44 = witness['algorithm'] == ALG_MLDSA44
    if len(signature) != (MLDSA44_COSIGNATURE_BYTES if mldsa44 else COSIGNATURE_BYTES):
        raise ValueError('cosignature has the wrong length')
    timestamp = int.from_bytes(signature[:8], 'big')
    message = (cosigned_subtree(witness['name'], timestamp, text) if mldsa44
               else cosignature_message(text, timestamp))
    try:
        witness['public'].verify(signature[8:], message)  # ML-DSA-44: FIPS 204, empty context
    except InvalidSignature as exc:
        raise ValueError('cosignature does not verify') from exc
    return timestamp


def origin_of(anchors: Sequence[dict[str, Any]]) -> str:
    if not anchors:
        raise ValueError('the anchor log is empty: sign an anchor first')
    genesis = anchors[0].get('anchor_hash')
    if not isinstance(genesis, str) or not _HEX64.match(genesis):
        raise ValueError('anchor 1 has a malformed anchor_hash')
    return ORIGIN_PREFIX + genesis


def tree_root(anchor_hashes: Sequence[str]) -> bytes:
    tree = _merkle.CompactRange()
    for anchor_hash in anchor_hashes:
        tree.append(anchor_hash)
    return tree.root_bytes()


def _raw(public: Any) -> bytes:
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ------------------------------------------------------------- the key ------

def _paths() -> tuple[Path, Path]:
    return _core.DATA_DIR / KEY_NAME, _core.DATA_DIR / PUBLIC_NAME


def _read_public(path: Path) -> Ed25519PublicKey:
    public = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise TypeError(f'{path.name} does not hold an Ed25519 public key')
    return public


def _public_pem(public: Ed25519PublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _node_keys_protected() -> bool:
    """True when the node's own signing keys are sealed files or are held in a device."""
    roles = _core.node_suite().roles
    if any(_signer.configured(role) for role in roles):
        return True
    return any(path.exists() and _core._keyseal.is_sealed(path.read_bytes())
               for path in (_core.role_key_paths(role)[0] for role in roles))


def create_key(device: bool = False) -> dict[str, Any]:
    """Create the checkpoint key (a sealed file), or adopt one held in a device.

    With device=True the public key exported from the device must already be in the data
    directory as checkpoint_key.pub.pem and RF_CHECKPOINT_SIGNER_COMMAND must be set; the
    device then proves it holds the private key. Never replaces an existing key: witnesses
    are configured with it and do not follow key changes.
    """
    _core._secure_directory()
    private_path, public_path = _paths()
    if device:
        if private_path.exists():
            raise ValueError(f'{KEY_NAME} exists: a checkpoint key held in a device has no private '
                             'key file in the data directory')
        if not public_path.exists():
            raise ValueError(f'first export the device key\'s public key to {public_path}')
        if not _signer.configured(ROLE):
            raise ValueError(f'set {_signer.COMMAND_VARIABLES[ROLE]} to the device\'s signer command')
        signer = _signer.ed25519_signer(public_path.read_bytes(), ROLE)
        _signer.prove_possession(signer)
        return status()
    if private_path.exists() or public_path.exists():
        raise ValueError('this node already has a checkpoint key; witnesses are configured with it, '
                         'so it is never replaced automatically (docs/WITNESSING.md)')
    if _signer.configured(ROLE):
        raise ValueError(f'{_signer.COMMAND_VARIABLES[ROLE]} is set: to use a key held in a device, '
                         'run init --device')
    if _core._keyseal.passphrase_from_env() is None and _node_keys_protected():
        raise ValueError('this node\'s signing keys are sealed or held in a device, so its checkpoint '
                         'key must not be a plaintext file: set RF_KEY_PASSPHRASE_FILE to the node\'s '
                         'key passphrase file and run init again')
    private = Ed25519PrivateKey.generate()
    _core._store_private_key(private_path, private, ROLE)
    _core._atomic_write(public_path, _public_pem(private.public_key()), 0o600)
    return status()


def load_signer() -> Any:
    """The checkpoint key: the sealed file, or the device through its signer command."""
    private_path, public_path = _paths()
    variable = _signer.COMMAND_VARIABLES[ROLE]
    if _signer.configured(ROLE):
        if private_path.exists():
            raise ValueError(f'{KEY_NAME} exists, but {variable} says the checkpoint key lives in a '
                             'device; remove one of them')
        if not public_path.exists():
            raise ValueError(f'{variable} is set: put the public key exported from the device in '
                             f'{public_path}')
        return _signer.ed25519_signer(public_path.read_bytes(), ROLE)
    if not private_path.exists():
        if public_path.exists():
            raise ValueError(f'{PUBLIC_NAME} has no private key in the data directory: if the '
                             f'checkpoint key is held in a device, set {variable}')
        raise ValueError(f'this node has no checkpoint key yet: run python3 tools/rf_checkpoint.py '
                         f'--data-dir {_core.DATA_DIR} init with RF_KEY_PASSPHRASE_FILE set, so that '
                         'the key is sealed')
    private = _core._load_private_key_file(private_path, ROLE)
    if not isinstance(private, Ed25519PrivateKey):
        raise TypeError(f'{KEY_NAME} is not an Ed25519 key')
    if public_path.exists():
        if _raw(_read_public(public_path)) != _raw(private.public_key()):
            raise ValueError(f'{PUBLIC_NAME} does not match {KEY_NAME}')
    else:
        _core._atomic_write(public_path, _public_pem(private.public_key()), 0o600)
    return private


def log_vkey(origin: str) -> str | None:
    """The log verifier key witnesses are configured with, or None before init."""
    public_path = _paths()[1]
    if not public_path.exists():
        return None
    return vkey(origin, ALG_ED25519, _raw(_read_public(public_path)))


# ------------------------------------------------------- the checkpoint -----

def current_checkpoint() -> dict[str, Any]:
    """The checkpoint of the anchor log as it is now, from one verified snapshot (unsigned)."""
    with _core._anchor_lock():
        ok, reason = _core.verify_anchor_log()
        anchors = _core._read_anchors()
    if not ok:
        raise ValueError(f'the anchor log does not verify ({reason}); refusing to sign a checkpoint of it')
    origin = origin_of(anchors)
    hashes = [str(anchor['anchor_hash']) for anchor in anchors]
    root = tree_root(hashes)
    return {'origin': origin, 'size': len(hashes), 'root': root, 'hashes': hashes,
            'text': checkpoint_text(origin, len(hashes), root)}


def sign_checkpoint(checkpoint: dict[str, Any] | None = None) -> tuple[bytes, dict[str, Any]]:
    """Sign the current checkpoint with the checkpoint key; returns (note, checkpoint info)."""
    info = checkpoint or current_checkpoint()
    signer = load_signer()
    public = signer.public_key()
    raw = _raw(public)
    signature = signer.sign(info['text'])
    public.verify(signature, info['text'])  # a device's signature is checked again in rf_signer
    note = info['text'] + b'\n' + signature_line(info['origin'], key_hash(info['origin'], ALG_ED25519, raw),
                                                  signature)
    return note, {**info, 'vkey': vkey(info['origin'], ALG_ED25519, raw)}


# ------------------------------------------------------ witness config ------

def _check_url(url: Any) -> str:
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        raise WitnessConfigError('witness URL is malformed')
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or '').lower()
    if parts.scheme == 'http' and host in LOOPBACK_HOSTS:
        pass  # a witness on this machine (tests, a local tunnel)
    elif parts.scheme != 'https' or not host:
        raise WitnessConfigError(f'witness URL must be https:// (got {url!r})')
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise WitnessConfigError('witness URL must not carry credentials, a query or a fragment')
    return url


def _witness_entry(vkey_text: str, url: str) -> dict[str, Any]:
    try:
        witness = parse_vkey(vkey_text, COSIGNER_ALGORITHMS)
    except ValueError as exc:
        raise WitnessConfigError(f'witness key: {exc}') from exc
    return {**witness, 'url': _check_url(url)}


def _check_entry(witnesses: list[dict[str, Any]], entry: dict[str, Any], where: str) -> None:
    """One name may have one key of each type, all at one URL (a witness with two keys)."""
    for item in witnesses:
        if item['name'] != entry['name']:
            continue
        if item['algorithm'] == entry['algorithm']:
            raise WitnessConfigError(f'{where}witness {entry["name"]} is already configured with an '
                                     f'{ALGORITHM_NAMES[entry["algorithm"]]} key')
        if item['url'] != entry['url']:
            raise WitnessConfigError(f'{where}witness {entry["name"]} has its keys at two URLs '
                                     f'({item["url"]}, {entry["url"]}); one witness has one URL')


def witness_names(witnesses: Sequence[dict[str, Any]]) -> list[str]:
    """The distinct witness names, in configuration order: each counts once toward the quorum."""
    return list(dict.fromkeys(item['name'] for item in witnesses))


def witness_groups(witnesses: Sequence[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """The configured keys grouped by witness name, in configuration order."""
    return [[item for item in witnesses if item['name'] == name] for name in witness_names(witnesses)]


def read_witness_config() -> dict[str, Any]:
    """witnesses.conf: 'witness <vkey> <url>' lines, an optional 'quorum N' line, # comments.
    A witness with an Ed25519 and an ML-DSA-44 key has two lines with its name and URL."""
    path = _core.DATA_DIR / WITNESSES_NAME
    witnesses: list[dict[str, Any]] = []
    quorum: int | None = None
    if not path.exists():
        return {'witnesses': witnesses, 'quorum': 1}
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        words = line.split()
        if not words or words[0].startswith('#'):
            continue
        if words[0] == 'witness' and len(words) == 3:
            entry = _witness_entry(words[1], words[2])
            _check_entry(witnesses, entry, f'{WITNESSES_NAME} line {number}: ')
            witnesses.append(entry)
        elif words[0] == 'quorum' and len(words) == 2 and _DECIMAL.match(words[1]) and quorum is None:
            quorum = int(words[1])
        else:
            raise WitnessConfigError(f'{WITNESSES_NAME} line {number} is not understood')
    if len(witness_names(witnesses)) > MAX_WITNESSES:
        raise WitnessConfigError(f'at most {MAX_WITNESSES} witnesses')
    quorum = 1 if quorum is None else quorum
    if quorum < 1:
        raise WitnessConfigError('quorum must be at least 1')
    return {'witnesses': witnesses, 'quorum': quorum}


def _write_witness_config(witnesses: list[dict[str, Any]], quorum: int) -> None:
    if not witnesses:
        # No witness left: witnessing is off, exactly as on a node that never had one.
        (_core.DATA_DIR / WITNESSES_NAME).unlink(missing_ok=True)
        return
    lines = ['# RightsFrames witnesses (python tools/rf_checkpoint.py add-witness / quorum).',
             '# witness <verifier key> <submission URL prefix>; a witness with an Ed25519 and an',
             '# ML-DSA-44 key has one line for each, with the same name and URL.', f'quorum {quorum}']
    lines += [f'witness {item["vkey"]} {item["url"]}' for item in witnesses]
    _core._atomic_write(_core.DATA_DIR / WITNESSES_NAME, ('\n'.join(lines) + '\n').encode('utf-8'), 0o600)


def add_witness(vkey_text: str, url: str) -> dict[str, Any]:
    """Add a witness key. A second key for a witness already configured (its ML-DSA-44 key
    beside its Ed25519 one) is added to it, at the same URL, and the witness still counts once."""
    _core._secure_directory()
    config = read_witness_config()
    if not any(path.exists() for path in _paths()):
        raise WitnessConfigError('this node has no checkpoint key yet, so no witness can cosign for it: '
                                 'run init first (with RF_KEY_PASSPHRASE_FILE set, so that the key is '
                                 'sealed), then add witnesses once they list its log verifier key '
                                 '(docs/WITNESSING.md)')
    entry = _witness_entry(vkey_text, url)
    _check_entry(config['witnesses'], entry, '')
    names = witness_names(config['witnesses'])
    if entry['name'] not in names and len(names) >= MAX_WITNESSES:
        raise WitnessConfigError(f'at most {MAX_WITNESSES} witnesses')
    _write_witness_config(config['witnesses'] + [entry], config['quorum'])
    return read_witness_config()


def remove_witness(name: str) -> dict[str, Any]:
    """Remove a witness, with every key it has."""
    config = read_witness_config()
    kept = [item for item in config['witnesses'] if item['name'] != name]
    if len(kept) == len(config['witnesses']):
        raise WitnessConfigError(f'no witness named {name} is configured')
    _write_witness_config(kept, min(config['quorum'], max(len(witness_names(kept)), 1)))
    return read_witness_config()


def set_quorum(quorum: int) -> dict[str, Any]:
    config = read_witness_config()
    count = len(witness_names(config['witnesses']))
    if not count:
        raise WitnessConfigError('no witnesses configured: add one first '
                                 '(python tools/rf_checkpoint.py add-witness)')
    if not isinstance(quorum, int) or quorum < 1 or quorum > count:
        raise WitnessConfigError(f'quorum must be between 1 and the number of witnesses ({count})')
    _write_witness_config(config['witnesses'], quorum)
    return read_witness_config()


def _read_state() -> dict[str, Any]:
    path = _core.DATA_DIR / STATE_NAME
    if not path.exists():
        return {}
    try:
        state = json.loads(path.read_text(encoding='utf-8'))
        sizes = state['witnesses']
        if state.get('schema') != STATE_SCHEMA or not isinstance(sizes, dict):
            raise ValueError
        return {key: value for key, value in sizes.items()
                if isinstance(value, dict) and isinstance(value.get('size'), int) and value['size'] >= 0}
    except (ValueError, KeyError, TypeError):
        return {}  # only an optimisation: a witness reports its size (409) when it differs


def _write_state(state: dict[str, Any]) -> None:
    document = {'schema': STATE_SCHEMA, 'witnesses': state}
    _core._atomic_write(_core.DATA_DIR / STATE_NAME,
                        (json.dumps(document, sort_keys=True, indent=1) + '\n').encode('utf-8'), 0o600)


# ------------------------------------------------------------ submission ----

class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a redirected submission is a failed one


def http_post(url: str, body: bytes, timeout: float) -> tuple[int, bytes]:
    """POST `body` to a witness; returns (HTTP status, response body). Never follows redirects."""
    _check_url(url)
    opener = urllib.request.build_opener(_NoRedirects)
    request = urllib.request.Request(url, data=body, method='POST',
                                     headers={'Content-Type': 'text/plain; charset=utf-8',
                                              'User-Agent': USER_AGENT})
    try:
        with opener.open(request, timeout=timeout) as response:  # URL checked: https or loopback only
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read(MAX_RESPONSE_BYTES + 1)
        finally:
            exc.close()


def add_checkpoint_body(old: int, proof: Sequence[str], note: bytes) -> bytes:
    """A c2sp.org/tlog-witness add-checkpoint request: old size, proof lines, blank line, note."""
    lines = [f'old {old}'] + [_b64(bytes.fromhex(node)) for node in proof]
    return ('\n'.join(lines) + '\n\n').encode('ascii') + note


def _accept(witness: dict[str, Any] | list[dict[str, Any]], info: dict[str, Any], data: bytes) -> dict[str, Any]:
    """The cosignatures in a witness's response by the keys this node configured for it.
    Every one of them must verify; at least one must be there."""
    keys = witness if isinstance(witness, list) else [witness]
    if len(data) > MAX_RESPONSE_BYTES:
        return {'status': 'invalid', 'error': 'the witness response is too large'}
    try:
        decoded = data.decode('utf-8')
        if any(ord(ch) < 0x20 and ch != '\n' for ch in decoded):
            raise ValueError('control characters')
        signatures = parse_signature_lines(data)
    except ValueError as exc:
        return {'status': 'invalid', 'error': f'the witness response is malformed ({exc})'}
    wanted = {(key['name'], key['key_hash']): key for key in keys}
    lines, stamps, algorithms = [], [], []
    for name, digest, signature in signatures:
        key = wanted.get((name, digest))
        if key is None:
            continue  # another key of the witness, or one this node does not trust
        try:
            stamps.append(verify_cosignature(info['text'], key, signature))
        except ValueError as exc:
            return {'status': 'invalid', 'error': f'the witness returned a bad '
                                                  f'{ALGORITHM_NAMES[key["algorithm"]]} cosignature ({exc})'}
        lines.append(signature_line(name, digest, signature))
        algorithms.append(ALGORITHM_NAMES[key['algorithm']])
    if not lines:
        return {'status': 'invalid', 'error': 'the witness response holds no cosignature by its configured key'}
    return {'status': 'cosigned', 'timestamp': max(stamps), 'line': b''.join(lines),
            'algorithms': sorted(set(algorithms))}


def _parse_size(data: bytes) -> int | None:
    text = data.decode('ascii', 'replace')
    if not text.endswith('\n') or not _DECIMAL.match(text[:-1]):
        return None
    return int(text[:-1])


def ask_witness(witness: dict[str, Any] | list[dict[str, Any]], note: bytes, info: dict[str, Any], old: int,
                post: Callable[[str, bytes, float], tuple[int, bytes]] = http_post,
                timeout: float = HTTP_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Submit one checkpoint to one witness (one key, or the keys it has under one name and
    URL), following its 409 to the size it last cosigned."""
    keys = witness if isinstance(witness, list) else [witness]
    url = keys[0]['url'].rstrip('/') + '/add-checkpoint'
    outcome: dict[str, Any] = {'name': keys[0]['name'], 'url': keys[0]['url']}
    for _ in range(3):
        if old > info['size']:
            return {**outcome, 'status': 'conflict', 'witness_size': old,
                    'error': f'the witness has cosigned {old} anchors of this log, more than the '
                             f'{info["size"]} this node holds: the anchor log was rolled back or '
                             'forked; investigate before anchoring again'}
        body = add_checkpoint_body(old, _merkle.consistency_path(info['hashes'], old), note)
        try:
            code, data = post(url, body, timeout)
        except (OSError, ValueError) as exc:  # URLError is an OSError
            return {**outcome, 'status': 'unreachable', 'error': f'{type(exc).__name__}: {exc}'[:300]}
        if code == 409:
            size = _parse_size(data)
            if size is None or size == old:
                return {**outcome, 'status': 'refused', 'http_status': 409,
                        'error': 'the witness reported a conflict without a usable tree size'}
            old, outcome['witness_size'] = size, size
            continue
        if code == 200:
            return {**outcome, **_accept(keys, info, data)}
        detail = REFUSALS.get(code, f'the witness answered HTTP {code}')
        return {**outcome, 'status': 'refused', 'http_status': code, 'error': detail}
    return {**outcome, 'status': 'refused', 'error': 'the witness kept changing its tree size'}


def submit(post: Callable[[str, bytes, float], tuple[int, bytes]] = http_post,
           timeout: float = HTTP_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Sign the current checkpoint, ask every configured witness, keep the cosignatures.

    The cosigned checkpoint replaces witnessed_checkpoint.txt only when at least `quorum`
    witnesses cosigned it, so the stored one always meets the node's own policy.

    `waiting` is true while the log has never met its quorum and every witness that did not
    cosign answered 404 without ever having cosigned it: those witnesses have not listed this
    log yet (a new log waits for the witness network to add it), which is no sign of a fork.
    A witness that cosigned before and now answers 404, any other refusal, an unreachable
    witness, and anything after the quorum was first met are never `waiting`.
    """
    config = read_witness_config()
    witnesses, quorum = config['witnesses'], config['quorum']
    if not witnesses:
        path = _core.DATA_DIR / WITNESSES_NAME
        if not path.exists():
            raise WitnessConfigError('no witnesses configured, so witnessing is off: '
                                     'python tools/rf_checkpoint.py add-witness')
        raise WitnessConfigError(f'{WITNESSES_NAME} lists no witness: add one (python tools/rf_checkpoint.py '
                                 f'add-witness), or delete {path} to turn witnessing off')
    groups = witness_groups(witnesses)
    if quorum > len(groups):
        raise WitnessConfigError(f'quorum {quorum} but only {len(groups)} witness(es) configured')
    note, info = sign_checkpoint()
    state = _read_state()
    never_witnessed = not (_core.DATA_DIR / WITNESSED_NAME).exists()
    lines: list[bytes] = []
    results: list[dict[str, Any]] = []
    unlisted = 0
    for group in groups:
        state_key = group[0]['vkey']  # one witness, one tree size, whichever keys it has
        old = state.get(state_key, {}).get('size', 0)
        result = ask_witness(group, note, info, old, post, timeout)
        if result['status'] == 'cosigned':
            lines.append(result.pop('line'))
            state[state_key] = {'size': info['size'], 'timestamp': result['timestamp']}
        elif 'witness_size' in result:
            state[state_key] = {'size': result['witness_size']}
        elif result.get('http_status') == 404 and not old:
            unlisted += 1
        results.append(result)
    _write_state(state)
    cosigned = note + b''.join(lines)
    met = len(lines) >= quorum
    if met:
        _core._atomic_write(_core.DATA_DIR / WITNESSED_NAME, cosigned, 0o600)
    waiting = not met and never_witnessed and unlisted == len(results) - len(lines)
    return {'origin': info['origin'], 'size': info['size'], 'root': _b64(info['root']),
            'vkey': info['vkey'], 'quorum': quorum, 'cosignatures': len(lines), 'quorum_met': met,
            'waiting': waiting, 'witnesses': results, 'checkpoint': cosigned,
            'anchor_hashes': info['hashes']}


# ---------------------------------------------------------------- status ----

def witnessed() -> dict[str, Any] | None:
    """The stored witnessed checkpoint, checked against the configured witnesses."""
    path = _core.DATA_DIR / WITNESSED_NAME
    if not path.exists():
        return None
    data = path.read_bytes()
    text, signatures = parse_note(data)
    origin, size, root = parse_checkpoint_text(text)
    trusted = {(item['name'], item['key_hash']): item for item in read_witness_config()['witnesses']}
    cosigners = []
    for name, digest, signature in signatures:
        witness = trusted.get((name, digest))
        if witness is None:
            continue
        try:
            cosigners.append({'name': name, 'timestamp': verify_cosignature(text, witness, signature),
                              'algorithm': ALGORITHM_NAMES[witness['algorithm']]})
        except ValueError:
            continue
    return {'origin': origin, 'size': size, 'root': _b64(root), 'cosigners': cosigners,
            'bytes': data}


def status() -> dict[str, Any]:
    """Non-secret status: origin, log verifier key, custody, witnesses and what they cosigned."""
    private_path, public_path = _paths()
    anchors = _core._read_anchors()
    report: dict[str, Any] = {'anchors': len(anchors)}
    if anchors:
        report['origin'] = origin_of(anchors)
        report['vkey'] = log_vkey(report['origin'])
    if _signer.configured(ROLE):
        report['custody'] = 'device'
    elif private_path.exists():
        report['custody'] = 'sealed file' if _core._keyseal.is_sealed(private_path.read_bytes()) else 'plaintext file'
    else:
        report['custody'] = 'device (signer command not set)' if public_path.exists() else 'none'
    config = read_witness_config()
    state = _read_state()
    if config['witnesses']:
        report['quorum'] = config['quorum']
    report['witnesses'] = [{'name': group[0]['name'], 'url': group[0]['url'],
                            'algorithms': [ALGORITHM_NAMES[item['algorithm']] for item in group],
                            'cosigned_size': state.get(group[0]['vkey'], {}).get('size')}
                           for group in witness_groups(config['witnesses'])]
    stored = witnessed()
    if stored is not None:
        report['witnessed'] = {key: stored[key] for key in ('size', 'root', 'cosigners')}
    return report


def participation_request(origin: str, log_key: str, contact: str | None = None) -> str:
    """The facts the public witness network asks a log for (witness-network.org/participate)."""
    if contact is not None and (not contact.strip() or any(ord(ch) < 0x20 for ch in contact)):
        raise ValueError('the contact must be one line of text')
    return '\n'.join([
        'To: participate (at) lists.witness-network.org',
        f'Subject: Log participation request: {origin}',
        '',
        'Hello, I would like to add my transparency log to the staging log list.',
        '',
        f'Origin: {origin}',
        f'Verifier key: {log_key}',
        'Add-checkpoint rate: at most 24 per day (qpd 24); in practice one per day.',
        'Log list: staging',
        f'Contact: {contact.strip()}' if contact else
        'Contact: (the email address or web page where witness operators can reach you)',
        'Purpose: the anchor log of one RightsFrames node. Each leaf is the hash of one signed',
        'daily ledger anchor (RFC 6962 tree), so witness cosignatures let the people who rely',
        'on the ledger detect a split view without comparing their anchor pins. The origin ends',
        "with the hash of the log's first leaf, so it is unique and never changes.",
        'Expected lifetime: years.',
        '',
    ])
