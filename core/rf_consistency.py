"""Build rf.consistency.v1 append-only proofs between two anchors of a RightsFrames ledger.

A consistency proof shows that the ledger signed by a later Merkle anchor (rf.anchor.v4,
v5 or v6) is the ledger signed by an earlier one with entries appended: no entry the earlier anchor
covered was edited, removed or reordered. It is an RFC 9162 Merkle consistency path of
at most about 2*log2(N) hashes between the two signed Merkle roots and discloses no
entry at all, so an auditor, customer or regulator who pinned an anchor at the last
review can check everything written since without being given the records. Verify with:

    python verifier/rf_verify.py proof.json --consistency --pin-anchor SEQ:HASH

Read-only: opens the ledger database read-only and reads PUBLIC keys only; never a
private key. Refuses to emit a proof that would not verify (self-check of both Merkle
roots, the path and the key identities against the two anchors). It takes little memory
at any size of the ledger, as a receipt does.

If the keys were rotated between the two anchors, the proof carries the first anchor's
keys and `rotations`: every rotation anchor in between, through which the verifier
follows the keys to those that signed the second anchor. When the first anchor is
rf.anchor.v6, the proof also carries its SLH-DSA key (slh_signing_key_pem). Likewise
`kit_replacements` holds every anchor in between that makes a kit replacement (a new
next-key commitment for a lost kit, rf_rotation), so the verifier sees when one was made
and holds it to its waiting period.
"""
from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

try:  # imported as core.rf_consistency (package) or as rf_consistency (core/ on sys.path)
    from . import rf_anchorlog as _anchorlog
    from . import rf_keys as _keys
    from . import rf_merkle as _merkle
    from . import rf_merkle_tiles as _tiles
    from . import rf_receipt as _receipt
    from . import rf_rotation as _rotation
except ImportError:
    import rf_anchorlog as _anchorlog  # type: ignore[no-redef]
    import rf_keys as _keys  # type: ignore[no-redef]
    import rf_merkle as _merkle  # type: ignore[no-redef]
    import rf_merkle_tiles as _tiles  # type: ignore[no-redef]
    import rf_receipt as _receipt  # type: ignore[no-redef]
    import rf_rotation as _rotation  # type: ignore[no-redef]

CONSISTENCY_SCHEMA = 'rf.consistency.v1'
ANCHOR_SCHEMA_V4 = 'rf.anchor.v4'
MERKLE_SCHEMAS = (ANCHOR_SCHEMA_V4,) + _rotation.ROTATION_SCHEMAS
PUBLIC_KEY_NAME = 'signing_key.pub.pem'
PQ_PUBLIC_KEY_NAME = 'signing_key_mldsa65.pub.pem'
SLH_KEY_FIELD = _receipt.SLH_KEY_FIELD


class ConsistencyUnavailable(ValueError):
    """The two anchors cannot carry a consistency proof (for example, one has no Merkle root)."""


def _seq(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError(f'{what} anchor seq must be a positive integer')
    return value


def _merkle_anchor(anchors: Sequence[dict[str, Any]], seq: int) -> dict[str, Any]:
    if seq > len(anchors):
        raise LookupError(f'anchor {seq} does not exist ({len(anchors)} anchors)')
    anchor = anchors[seq - 1]
    if anchor.get('schema') not in MERKLE_SCHEMAS:
        raise ConsistencyUnavailable(f'anchor {seq} is {anchor.get("schema")}, not '
                                     f'{ANCHOR_SCHEMA_V4} or later; it carries no Merkle commitment')
    count, root = anchor.get('ledger_count'), anchor.get('merkle_root')
    if not isinstance(count, int) or isinstance(count, bool) or count < 0 \
            or not isinstance(root, str) or anchor.get('seq') != seq:
        raise ValueError(f'anchor {seq} is malformed')
    return anchor


def build_consistency_proof(data_dir: str | Path, first_seq: int,
                            second_seq: int | None = None) -> dict[str, Any]:
    """Return the rf.consistency.v1 document from anchor `first_seq` to `second_seq` (default: newest)."""
    first_seq = _seq(first_seq, 'first')
    data = Path(data_dir).resolve()
    db_path = data / 'ledger.db'
    if not db_path.is_file():
        raise FileNotFoundError(f'ledger database not found: {db_path}')

    anchors = _anchorlog.shown(data / 'anchors.jsonl')
    second_seq = len(anchors) if second_seq is None else _seq(second_seq, 'second')
    if first_seq > len(anchors):
        raise LookupError(f'anchor {first_seq} does not exist ({len(anchors)} anchors)')
    if second_seq <= first_seq:
        raise ConsistencyUnavailable(
            f'anchor {second_seq} is not later than anchor {first_seq}; a consistency proof '
            'runs from an earlier anchor to a later one')
    first = _merkle_anchor(anchors, first_seq)
    second = _merkle_anchor(anchors, second_seq)
    first_size, second_size = first['ledger_count'], second['ledger_count']
    if first_size > second_size:
        raise ValueError(f'anchor {second_seq} covers fewer entries than anchor {first_seq}; '
                         'run integrity verification')
    node = _receipt.node_keys(data, 'consistency proofs', ConsistencyUnavailable)

    unlike: list[int] = []  # the anchors whose root is not the ledger's
    with _receipt.ledger_of(data) as ledger:
        ledger.execute('BEGIN')
        _receipt.check_size(ledger, second)

        def path_between(tree: _tiles.LedgerTree) -> list[str] | None:
            unlike[:] = [anchor['seq'] for anchor in (first, second)
                         if tree.root(ledger, anchor['ledger_count']) != anchor['merkle_root']]
            return None if unlike else tree.consistency_path(ledger, second_size, first_size)

        path = _tiles.proven(db_path, path_between)
    if path is None:
        raise ValueError(f'ledger does not match the Merkle root of anchor {unlike[0]}; '
                         'run integrity verification before issuing consistency proofs')

    # The proof carries the first anchor's keys; the rotations in between lead the
    # verifier from them to the keys of the second anchor.
    pub_pem, pq_pem, slh_pem = _receipt.period_pems(anchors, first, node)
    rotations, replacements = [], []
    for anchor in anchors.span(first_seq, second_seq - 1):
        if _rotation.is_rotation(anchor):
            rotations.append(anchor)
        elif isinstance(anchor.get(_rotation.KIT_REPLACEMENT), dict) \
                and anchor[_rotation.KIT_REPLACEMENT].get('replaced_at') == anchor.get('seq'):
            replacements.append(anchor)
    expected = _keys.anchor_key_ids(first)
    for anchor in rotations + ([second] if _rotation.is_rotation(second) else []):
        parsed = _rotation.parse_rotation(anchor)
        if _rotation.period_ids(parsed, previous=True) != expected:
            raise ValueError(f'rotation anchor {anchor["seq"]} does not follow from the keys before it; '
                             'run integrity verification')
        expected = _rotation.period_ids(parsed)
    if expected != _keys.anchor_key_ids(second):
        raise ValueError(f'the keys of anchor {second_seq} do not follow from anchor {first_seq}; '
                         'run integrity verification')

    if not _merkle.verify_consistency(first_size, second_size, path,
                                      first['merkle_root'], second['merkle_root']):
        raise ValueError('consistency path self-check failed; run integrity verification')
    proof = {
        'schema': CONSISTENCY_SCHEMA,
        'first_anchor': first,
        'second_anchor': second,
        'consistency_path': path,
        'signing_key_pem': pub_pem.decode('ascii'),
        'pq_signing_key_pem': pq_pem.decode('ascii'),
    }
    if slh_pem is not None:
        proof[SLH_KEY_FIELD] = slh_pem.decode('ascii')
    if rotations:
        proof['rotations'] = rotations
    if replacements:
        proof['kit_replacements'] = replacements
    return proof


def canonical_proof(proof: dict[str, Any]) -> bytes:
    return (json.dumps(proof, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                       allow_nan=False) + '\n').encode('utf-8')
