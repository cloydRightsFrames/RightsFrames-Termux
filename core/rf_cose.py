"""COSE Receipts (RFC 9942) for the ledger: root signatures, and receipts built from them.

RightsFrames proves inclusion and consistency with its own JSON formats (rf.receipt.v1,
rf.consistency.v1), signed by the anchors' hybrid signatures. This module adds the
IETF's standard form beside them: a COSE_Sign1 (CBOR tag 18) "receipt" whose detached
payload is the RFC 9162 Merkle root of the ledger at an anchor, with the proof in the
unprotected header, so that SCITT (RFC 9943) and other COSE tooling can check
RightsFrames proofs.

In a COSE receipt the signature covers the protected header and the root, never the
proof. So the node signs each anchored root once (`sign_roots`, run by the daily run
after it anchors), and any number of receipts for that root are built later from the
stored signature and a proof (`inclusion_receipts`, `consistency_receipts`), read-only,
with no private key: the receipt exporters stay what they are.

  protected   1 alg (-19 Ed25519, -49 ML-DSA-65, -50 ML-DSA-87), 4 kid (the key id),
              15 CWT claims {1 iss: the node's name, 6 iat: the anchor's time,
              7 cti: the anchor hash}, 395 vds = 1 (RFC9162_SHA256), and -65537 the
              tree size (private use): RFC 9942 does not sign the size in the proof
  unprotected 396 vdp {-1: [bstr .cbor [tree size, leaf index, path]]} (inclusion) or
              {-2: [bstr .cbor [size 1, size 2, path]]} (consistency)

ML-DSA signs with the empty context (COSE), unlike the anchors' own ML-DSA signatures,
whose context is the anchor schema, and the COSE message is a CBOR Sig_structure, not an
anchor hash, so neither can be taken for the other. SLH-DSA has no COSE algorithm
identifier yet; its signature stays in the JSON receipts. Root signatures are stored in
cose_roots.jsonl in the data directory, each verified before it is written; a root is
signed only for an anchor of the current key period, after the whole anchor log
verifies and the root is recomputed from the ledger.
"""
from __future__ import annotations

import base64
import datetime as _dt
import importlib.util
import json
import os
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

try:  # imported as core.rf_cose (package) or as rf_cose (core/ on sys.path)
    from . import rf_anchorlog as _anchorlog
    from . import rf_consistency as _consistency
    from . import rf_keys as _keys
    from . import rf_merkle_tiles as _tiles
    from . import rf_receipt as _receipt
except ImportError:
    import rf_anchorlog as _anchorlog  # type: ignore[no-redef]
    import rf_consistency as _consistency  # type: ignore[no-redef]
    import rf_keys as _keys  # type: ignore[no-redef]
    import rf_merkle_tiles as _tiles  # type: ignore[no-redef]
    import rf_receipt as _receipt  # type: ignore[no-redef]

SIDECAR_NAME = 'cose_roots.jsonl'
SCHEMA = 'rf.cose-roots.v1'
# The node's name in receipts (iss). Every stored root signature covers it, so it stays as
# it is; the witnessed log has its own name (core/rf_checkpoint.py).
ORIGIN_PREFIX = 'rightsframes/anchor-log/'
COSE_ALGORITHMS = {'ed25519': -19, 'mldsa65': -49, 'mldsa87': -50}
ALGORITHM_NAMES = {-19: 'ed25519', -49: 'ml-dsa-65', -50: 'ml-dsa-87'}
MERKLE_SCHEMAS = ('rf.anchor.v4', 'rf.anchor.v5', 'rf.anchor.v6')
LABEL_ALG, LABEL_KID, LABEL_CWT, LABEL_VDS, LABEL_VDP = 1, 4, 15, 395, 396
# RFC 9942 signs the root, not the tree size in the proof, and some sizes yield the same
# path computation; the size is bound here (COSE private-use label, below -65536).
LABEL_TREE_SIZE = -65537
VDS_RFC9162_SHA256 = 1
INCLUSION, CONSISTENCY = -1, -2
ROOT = Path(__file__).resolve().parents[1]


class CoseUnavailable(ValueError):
    """No COSE receipt can be made (no root signature for that anchor yet, for example)."""


# ------------------------------------------------- deterministic CBOR (encode) ---
# The node's own encoder; verifier/rf_cose.py has a separate one, and the tests check
# that both write the same bytes.

class Tag:
    def __init__(self, number: int, value: Any):
        self.number, self.value = number, value


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 0x100:
        return bytes([(major << 5) | 24, value])
    if value < 0x10000:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, 'big')
    if value < 0x100000000:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, 'big')
    return bytes([(major << 5) | 27]) + value.to_bytes(8, 'big')


def encode(value: Any) -> bytes:
    """Core deterministic CBOR (RFC 8949 section 4.2.1) for int, bytes, str, list, dict,
    Tag and None."""
    if value is None:
        return b'\xf6'
    if isinstance(value, bool):
        return b'\xf5' if value else b'\xf4'
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode('utf-8')
        return _head(3, len(data)) + data
    if isinstance(value, list):
        return _head(4, len(value)) + b''.join(encode(item) for item in value)
    if isinstance(value, dict):
        pairs = sorted((encode(key), encode(item)) for key, item in value.items())
        return _head(5, len(pairs)) + b''.join(key + item for key, item in pairs)
    if isinstance(value, Tag):
        return _head(6, value.number) + encode(value.value)
    raise TypeError(f'cannot encode {type(value).__name__}')


# ------------------------------------------------------------- structures ---

def origin_of(anchors: Sequence[dict[str, Any]]) -> str:
    return ORIGIN_PREFIX + anchors[0]['anchor_hash']


def _epoch(created_at: str) -> int:
    when = _dt.datetime.fromisoformat(created_at.replace('Z', '+00:00'))
    return int(when.timestamp())


def protected_header(role: str, key_id: str, origin: str, anchor: dict[str, Any]) -> bytes:
    claims = {1: origin, 6: _epoch(anchor['created_at']), 7: bytes.fromhex(anchor['anchor_hash'])}
    return encode({LABEL_ALG: COSE_ALGORITHMS[role], LABEL_KID: key_id.encode('ascii'),
                   LABEL_CWT: claims, LABEL_VDS: VDS_RFC9162_SHA256,
                   LABEL_TREE_SIZE: int(anchor['ledger_count'])})


def sig_structure(protected: bytes, root: bytes) -> bytes:
    return encode(['Signature1', protected, b'', root])


def receipt(protected: bytes, signature: bytes, proof_kind: int, proof: list[Any]) -> bytes:
    """A COSE_Sign1 receipt with a detached payload and one proof in its unprotected header."""
    return encode(Tag(18, [protected, {LABEL_VDP: {proof_kind: [encode(proof)]}}, None, signature]))


# ------------------------------------------------------------------ store ---

def stored_roots(data_dir: str | Path) -> Iterator[dict[str, Any]]:
    """The stored root signatures, one line at a time."""
    path = Path(data_dir) / SIDECAR_NAME
    if not path.is_file():
        return
    with path.open('rb') as handle:
        for number, line in enumerate(handle, 1):
            if not line.endswith(b'\n'):
                return  # an append was interrupted: sign_roots cuts this off and signs again
            if not line.strip():
                continue
            item = json.loads(line)
            if not isinstance(item, dict) or item.get('schema') != SCHEMA or not isinstance(item.get('seq'), int):
                raise ValueError(f'{SIDECAR_NAME} line {number} is malformed')
            yield item


def read_roots(data_dir: str | Path) -> dict[int, dict[str, Any]]:
    """The stored root signatures, by anchor seq."""
    return {item['seq']: item for item in stored_roots(data_dir)}


def _append_roots(data_dir: Path, items: list[dict[str, Any]]) -> None:
    lines = b''.join((json.dumps(item, sort_keys=True, separators=(',', ':')) + '\n').encode('utf-8')
                     for item in items)
    path = data_dir / SIDECAR_NAME
    with open(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), 'r+b') as handle:
        handle.truncate(handle.seek(0, os.SEEK_END) - len(_anchorlog.torn_fragment(path)))
        handle.seek(0, os.SEEK_END)
        handle.write(lines)
        handle.flush()
        os.fsync(handle.fileno())


def _verifier() -> Any:
    """verifier/rf_cose.py, loaded by path: every receipt is checked by the independent code."""
    spec = importlib.util.spec_from_file_location('rf_cose_verifier', ROOT / 'verifier' / 'rf_cose.py')
    if spec is None or spec.loader is None:
        raise RuntimeError('verifier/rf_cose.py is missing')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ----------------------------------------------------------------- signing ---

def _ledger_has_root(data: Path, anchor: dict[str, Any]) -> bool:
    """Whether the ledger's Merkle root at the anchor's size is the one the anchor commits to."""
    with _receipt.ledger_of(data) as ledger:
        return _tiles.proven(data / 'ledger.db', lambda tree: tree.root(
            ledger, int(anchor['ledger_count'])) == anchor['merkle_root'] or None) is True


def _current_signers(core: Any) -> dict[str, tuple[Any, str]]:
    """The node's signing keys that exist now, by role: never creates a key."""
    signers: dict[str, tuple[Any, str]] = {}
    if core.PRIVATE_KEY_PATH.exists() or core._signer.configured('ed25519'):
        signer, _, key_id = core.load_or_create_keypair()
        signers['ed25519'] = (signer, key_id)
    for role in ('mldsa65', 'mldsa87'):
        private_path, _ = core.role_key_paths(role)
        if private_path.exists() or core._signer.configured(role):
            signers[role] = core._load_or_create_role_key(_keys.ALGORITHMS[role])
    return signers


def _public_pem(core: Any, role: str) -> bytes:
    path = core.PUBLIC_KEY_PATH if role == 'ed25519' else core.role_key_paths(role)[1]
    return Path(path).read_bytes()


def _check_root_signature(checker: Any, protected: bytes, signature: bytes, root: bytes,
                          public: Any, role: str) -> None:
    """Verify a root signature over the Sig_structure the independent verifier encodes,
    so that the node's encoding and the verifier's must agree byte for byte."""
    message = checker.sig_structure(protected, root)
    if message != sig_structure(protected, root):
        raise RuntimeError('the node and the verifier encode the COSE Sig_structure differently')
    try:
        if role == 'ed25519':
            public.verify(signature, message)
        else:
            public.verify(signature, message, b'')
    except Exception as exc:  # cryptography's InvalidSignature, or a wrong key type
        raise ValueError(f'the new {role} root signature does not verify: {type(exc).__name__}') from exc


def sign_roots(core: Any, verify: bool = True) -> dict[str, Any]:
    """Sign the Merkle root of every anchor of the current key period that has no stored
    root signature yet. `core` is the node's rf_core module (its data directory and keys).

    Returns {'signed': [seq...], 'skipped': {seq: reason}, 'stored': count}.
    """
    if verify:
        ok, message = core.verify_anchors()
        if not ok:
            raise ValueError(f'the anchor log does not verify ({message}); no root is signed')
    anchors = core._read_anchors()
    if not anchors:
        return {'signed': [], 'skipped': {}, 'stored': 0}
    origin = origin_of(anchors)
    data = Path(core.DATA_DIR)
    stored = {item['seq'] for item in stored_roots(data)}
    signers = _current_signers(core)
    checker = _verifier()
    new, skipped = [], {}
    for anchor in anchors:
        seq = anchor['seq']
        if seq in stored or anchor.get('schema') not in MERKLE_SCHEMAS:
            continue
        roles = [('ed25519', anchor.get('key_id'))]
        pq_id = anchor.get('pq_key_id')
        if isinstance(pq_id, str) and pq_id.split(':', 1)[0] in COSE_ALGORITHMS:
            roles.insert(0, (pq_id.split(':', 1)[0], pq_id))
        usable = [(role, kid) for role, kid in roles if role in signers and signers[role][1] == kid]
        if not usable:
            skipped[seq] = 'signed by an earlier key period'
            continue
        root = bytes.fromhex(anchor['merkle_root'])
        if not _ledger_has_root(data, anchor):
            raise ValueError(f'the ledger does not match the Merkle root of anchor {seq}; no root is signed')
        signatures = []
        for role, kid in usable:
            signer = signers[role][0]
            protected = protected_header(role, kid, origin, anchor)
            message = sig_structure(protected, root)
            signature = signer.sign(message) if role == 'ed25519' else signer.sign(message, b'')
            public = _keys.load_public_pem(_keys.ALGORITHMS[role], _public_pem(core, role))
            _check_root_signature(checker, protected, signature, root, public, role)
            signatures.append({'alg': COSE_ALGORITHMS[role], 'kid': kid,
                               'protected': base64.b64encode(protected).decode('ascii'),
                               'signature': base64.b64encode(signature).decode('ascii')})
        new.append({'schema': SCHEMA, 'seq': seq, 'anchor_hash': anchor['anchor_hash'],
                    'merkle_root': anchor['merkle_root'], 'tree_size': int(anchor['ledger_count']),
                    'signatures': signatures})
    if new:
        _append_roots(data, new)
    return {'signed': [item['seq'] for item in new], 'skipped': skipped, 'stored': len(stored) + len(new)}


# --------------------------------------------------------------- receipts ---

def _root_signatures(data_dir: Path, anchor: dict[str, Any]) -> list[dict[str, Any]]:
    stored = next((item for item in stored_roots(data_dir) if item['seq'] == anchor['seq']), None)
    if stored is None:
        raise CoseUnavailable(f'anchor {anchor["seq"]} has no COSE root signature yet (the daily run '
                              'signs new anchors; python tools/rf_cose_roots.py sign signs the current '
                              "key period's)")
    if stored.get('anchor_hash') != anchor['anchor_hash'] or stored.get('merkle_root') != anchor['merkle_root']:
        raise ValueError(f'the stored COSE root signature of anchor {anchor["seq"]} is for another anchor')
    return stored['signatures']


def _keys_by_id(pems: list[str | None]) -> dict[str, Any]:
    keys = {}
    for pem in pems:
        if not pem:
            continue
        for alg in (_keys.ED25519, _keys.MLDSA65, _keys.MLDSA87):
            try:
                public = _keys.load_public_pem(alg, pem.encode('ascii'))
            except (TypeError, ValueError):
                continue
            keys[_keys.key_id(alg, _keys.raw_public(public))] = public
            break
    return keys


def _build(data_dir: Path, anchor: dict[str, Any], pems: list[str | None], kind: int, proof: list[Any],
           check: dict[str, Any]) -> list[tuple[str, bytes]]:
    """One receipt per stored root signature, each verified by verifier/rf_cose.py before it is returned."""
    checker = _verifier()
    keys = _keys_by_id(pems)
    out = []
    for item in _root_signatures(data_dir, anchor):
        public = keys.get(item['kid'])
        if public is None:
            raise ValueError(f'no public key {item["kid"]} for anchor {anchor["seq"]}')
        blob = receipt(base64.b64decode(item['protected']), base64.b64decode(item['signature']), kind, proof)
        report = checker.verify_receipt(blob, public, pin_key_id=item['kid'], **check)
        if report['root'] != anchor['merkle_root'] or report.get('anchor_hash') != anchor['anchor_hash']:
            raise ValueError('a COSE receipt does not prove the anchor it was built for')
        out.append((ALGORITHM_NAMES[item['alg']], blob))
    return out


def inclusion_receipts(data_dir: str | Path, entry_id: int, anchor_seq: int | None = None) -> dict[str, Any]:
    """COSE inclusion receipts for one entry, from the JSON receipt's anchor and path.
    Read-only; returns {'receipt': the rf.receipt.v1 dict, 'cose': [(algorithm, bytes)]}."""
    data = Path(data_dir).resolve()
    built = _receipt.build_receipt(data, entry_id, anchor_seq)
    proof = [built['tree_size'], built['leaf_index'], [bytes.fromhex(h) for h in built['inclusion_path']]]
    pems = [built.get('signing_key_pem'), built.get('pq_signing_key_pem')]
    cose = _build(data, built['anchor'], pems, INCLUSION, proof,
                  {'entry_hash': bytes.fromhex(built['entry']['entry_hash'])})
    return {'receipt': built, 'cose': cose}


def consistency_receipts(data_dir: str | Path, first_seq: int, second_seq: int | None = None) -> dict[str, Any]:
    """COSE consistency receipts from anchor first_seq to second_seq (default: the newest
    Merkle anchor), signed over the second anchor's root. Read-only."""
    data = Path(data_dir).resolve()
    built = _consistency.build_consistency_proof(data, first_seq, second_seq)
    first, second = built['first_anchor'], built['second_anchor']
    size1, size2 = int(first['ledger_count']), int(second['ledger_count'])
    proof = [size1, size2, [bytes.fromhex(h) for h in built['consistency_path']]]
    # The receipt is signed over the second anchor's root, by the second anchor's key period.
    node = _receipt.node_keys(data, 'COSE receipts', CoseUnavailable)
    anchors = _anchorlog.shown(data / 'anchors.jsonl')
    pems = [pem.decode('ascii') if pem else None for pem in _receipt.period_pems(anchors, second, node)[:2]]
    if size1 == size2:
        raise CoseUnavailable('both anchors commit to the same ledger size; nothing to prove')
    cose = _build(data, second, pems, CONSISTENCY, proof, {'old_root': bytes.fromhex(first['merkle_root'])})
    return {'proof': built, 'cose': cose}
