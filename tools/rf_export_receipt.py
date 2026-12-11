#!/usr/bin/env python3
"""Export an rf.receipt.v1 single-entry inclusion receipt (selective disclosure).

The receipt proves that ONE ledger entry is in the hybrid-signed ledger without revealing
any other entry: the entry, an RFC 9162 Merkle inclusion path, the rf.anchor.v4 or v5
(Ed25519 + ML-DSA-65) or rf.anchor.v6 (Ed25519 + ML-DSA-87 + SLH-DSA) anchor that signs
the Merkle root, and the public keys that signed it.

    python tools/rf_export_receipt.py --data-dir /data --entry-id 42 --out receipt-42.json
    python verifier/rf_verify.py receipt-42.json --receipt --pin-anchor SEQ:HASH

With --cose-dir DIR it also writes the same proof as COSE Receipts (RFC 9942), one per
root signature of the anchor (tools/rf_cose_roots.py): receipt-<entry>-anchor<seq>.<alg>.cose,
each checked by verifier/rf_cose.py before it is written. Still no private key.

By default the newest v4 anchor covering the entry is used; pass --anchor-seq to prove
against an anchor whose hash you have already pinned off-box. Read-only: never reads a
private key, refuses to overwrite an existing file, and refuses to emit a receipt whose
Merkle root or key identities do not match the anchor.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_receipt_module():
    """Import core/rf_receipt.py the same way the API does (core/ on sys.path)."""
    core = str(ROOT / 'core')
    if core not in sys.path:
        sys.path.insert(0, core)
    import rf_receipt
    return rf_receipt


def export_receipt(data_dir: str | os.PathLike[str], entry_id: int, out: str | os.PathLike[str],
                   anchor_seq: int | None = None) -> dict:
    module = _load_receipt_module()
    receipt = module.build_receipt(data_dir, entry_id, anchor_seq)
    blob = module.canonical_receipt(receipt)
    out_path = Path(out)
    try:
        with open(out_path, 'xb') as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
    except FileExistsError:
        raise
    except Exception:
        try:
            out_path.unlink()
        except OSError as cleanup_err:
            print(f'warning: failed to remove incomplete output {out_path}: {cleanup_err}',
                  file=sys.stderr)
        raise
    return receipt


def export_cose(data_dir: str | os.PathLike[str], entry_id: int, out_dir: str | os.PathLike[str],
                anchor_seq: int | None = None) -> list[Path]:
    """Write the entry's COSE inclusion receipts into out_dir (never over a file)."""
    _load_receipt_module()
    import rf_cose
    built = rf_cose.inclusion_receipts(data_dir, entry_id, anchor_seq)
    seq = built['receipt']['anchor']['seq']
    folder = Path(out_dir)
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for algorithm, blob in built['cose']:
        path = folder / f'receipt-{entry_id}-anchor{seq}.{algorithm}.cose'
        with open(path, 'xb') as handle:
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Export a single-entry inclusion receipt.')
    parser.add_argument('--data-dir', default=os.environ.get('RF_DATA_DIR'))
    parser.add_argument('--entry-id', type=int, required=True)
    parser.add_argument('--anchor-seq', type=int, help='prove against this rf.anchor.v4, v5 or v6 anchor')
    parser.add_argument('--out', help='output file (must not exist)')
    parser.add_argument('--cose-dir', help='also write COSE Receipts (RFC 9942) into this directory')
    args = parser.parse_args(argv)
    if not args.data_dir:
        parser.error('--data-dir or RF_DATA_DIR is required')
    if not args.out and not args.cose_dir:
        parser.error('--out, --cose-dir or both are required')
    try:
        if args.cose_dir:
            for path in export_cose(args.data_dir, args.entry_id, args.cose_dir, args.anchor_seq):
                print(f'cose: {path}')
        if not args.out:
            return 0
        receipt = export_receipt(args.data_dir, args.entry_id, args.out, args.anchor_seq)
    except FileExistsError:
        print(f'rf-export-receipt: refusing to overwrite {args.out}', file=sys.stderr)
        return 1
    except (LookupError, ValueError, TypeError, OSError) as exc:
        print(f'rf-export-receipt: {exc}', file=sys.stderr)
        return 1
    anchor = receipt['anchor']
    print(f"receipt for entry {receipt['entry']['id']} against anchor {anchor['seq']} "
          f"(tree size {receipt['tree_size']}, {len(receipt['inclusion_path'])} path hashes)")
    print(f"pin: --pin-anchor {anchor['seq']}:{anchor['anchor_hash']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
