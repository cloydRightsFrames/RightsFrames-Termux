#!/usr/bin/env python3
"""Sign the ledger's anchored Merkle roots for COSE Receipts (RFC 9942).

    python tools/rf_cose_roots.py sign   [--data-dir DIR]   # new roots of the current key period
    python tools/rf_cose_roots.py status [--data-dir DIR]   # which anchors have root signatures

A COSE receipt's signature covers the anchor's Merkle root and its protected header,
not the proof, so the node signs each root once (ML-DSA-65 or ML-DSA-87, and Ed25519)
and the receipt exporters build any number of receipts from it without a private key:

    python tools/rf_export_receipt.py --data-dir DIR --entry-id 42 --cose-dir out/
    python tools/rf_export_consistency.py --data-dir DIR --from-seq 3 --cose-dir out/
    python verifier/rf_cose.py out/receipt-42-anchor7.ml-dsa-87.cose --key KEY.pem --entry-hash HEX

`sign` refuses unless the whole anchor log verifies, recomputes each root from the
ledger, signs only anchors of the current key period, verifies every new signature
with the independent verifier, and never creates a key. The daily run calls it after
each anchor. Keys come from the data directory as for anchoring: sealed key files
(RF_KEY_PASSPHRASE_FILE) or devices (RF_*_SIGNER_COMMAND).

Prints `key: value` lines. Exit status: 0 done; 1 error.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _modules():
    # rf_core resolves its data directory at import time, from RF_DATA_DIR.
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from core import rf_core, rf_cose
    return rf_core, rf_cose


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Sign anchored Merkle roots for COSE Receipts.')
    parser.add_argument('command', choices=('sign', 'status'))
    parser.add_argument('--data-dir', default=os.environ.get('RF_DATA_DIR'),
                        help='node data directory (default: RF_DATA_DIR)')
    args = parser.parse_args(argv)
    if args.data_dir:
        os.environ['RF_DATA_DIR'] = str(Path(args.data_dir).resolve())
    try:
        rf_core, rf_cose = _modules()
        if args.command == 'sign':
            result = rf_cose.sign_roots(rf_core)
            print(f"signed: {len(result['signed'])}")
            if result['signed']:
                print(f"anchors: {', '.join(str(seq) for seq in result['signed'])}")
            earlier = sorted(result['skipped'])
            if earlier:
                print(f"earlier_key_period: {len(earlier)} (no COSE receipts for anchors {earlier[0]}..{earlier[-1]};"
                      ' their JSON receipts remain)')
            print(f"stored: {result['stored']}")
        else:
            roots = rf_cose.read_roots(rf_core.DATA_DIR)
            merkle_anchors = sum(anchor.get('schema') in rf_cose.MERKLE_SCHEMAS for anchor in rf_core._read_anchors())
            print(f'merkle_anchors: {merkle_anchors}')
            print(f'root_signatures: {len(roots)}')
            for seq in sorted(roots):
                algs = ', '.join(rf_cose.ALGORITHM_NAMES.get(item['alg'], str(item['alg']))
                                 for item in roots[seq]['signatures'])
                print(f'anchor {seq}: {algs}')
    except (ValueError, TypeError, OSError, RuntimeError) as exc:
        print(f'rf_cose_roots: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
