#!/usr/bin/env python3
"""Export and verify an append-only proof between each pair of consecutive pins.

For every two consecutive pins in a pins file (anchor a, then anchor b), writes the
rf.consistency.v1 proof that the ledger signed by anchor b is the ledger signed by
anchor a with entries appended, as <out-dir>/<a>-<b>.json (both numbers zero-padded to
eight digits), then checks it with the independent verifier pinned to BOTH anchors.
A proof carries two signed anchors and two public keys, never a ledger entry, so it
can be published. rf-daily publishes them next to the pins file; anyone can check the
whole run with tools/rf_buyer_check.py.

    python tools/rf_pin_proofs.py --data-dir D --pins node-pins.jsonl --out-dir proofs \\
        [--have-file NAMES]

--have-file lists proof file names already published, one per line; those pairs are
skipped, so a published proof is never re-exported or replaced. Pairs whose anchors
are not hybrid Merkle anchors (rf.anchor.v4, v5 or v6; older ones predate post-quantum signing) cannot
be proven and are skipped. Read-only for the ledger; never reads a private key; refuses
to overwrite an existing file.

Prints `key: value` lines. Exit status: 0 every new proof exported and verified;
1 a proof could not be exported or did not verify (it is not written); 2 usage error.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MERKLE_SCHEMAS = ('rf.anchor.v4', 'rf.anchor.v5', 'rf.anchor.v6')
PROOF_NAME = re.compile(r'^(\d{8})-(\d{8})\.json\Z')


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    if spec is None or spec.loader is None:
        raise ImportError(f'{rel} is not a Python module')
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def proof_name(first_seq: int, second_seq: int) -> str:
    return f'{first_seq:08d}-{second_seq:08d}.json'


def read_anchor_schemas(data_dir: Path) -> dict[int, str]:
    schemas: dict[int, str] = {}
    path = data_dir / 'anchors.jsonl'
    if not path.exists():
        return schemas
    with path.open('rb') as lines:
        for line in lines:
            if line.strip():
                anchor = json.loads(line)
                schemas[anchor['seq']] = anchor.get('schema', '')
    return schemas


def export_pin_proofs(data_dir, pins_path, out_dir, have=()) -> dict:
    pins_tool = _load('rf_pin_anchor_proofs', 'tools/rf_pin_anchor.py')
    exporter = _load('rf_export_consistency_proofs', 'tools/rf_export_consistency.py')
    verifier = _load('rf_verify_proofs', 'verifier/rf_verify.py')

    data_dir, out_dir = Path(data_dir), Path(out_dir)
    pins = sorted(pins_tool.read_pins(pins_path), key=lambda p: p['seq'])
    schemas = read_anchor_schemas(data_dir)
    have = set(have)
    result: dict[str, Any] = {'pairs': max(len(pins) - 1, 0), 'published': 0, 'exported': [],
                              'not_hybrid': 0, 'failed': []}
    for first, second in zip(pins, pins[1:]):
        a, b = first['seq'], second['seq']
        name = proof_name(a, b)
        if name in have:
            result['published'] += 1
            continue
        if a not in schemas or b not in schemas:
            result['failed'].append((name, f'anchor {a if a not in schemas else b} is not in the ledger'))
            continue
        if schemas[a] not in MERKLE_SCHEMAS or schemas[b] not in MERKLE_SCHEMAS:
            result['not_hybrid'] += 1
            continue
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / name
        if out.exists():
            result['failed'].append((name, 'refusing to overwrite an existing file'))
            continue
        written = False
        try:
            exporter.export_consistency(data_dir, a, out, to_seq=b)
            written = True
            report = verifier.verify_consistency(
                str(out), pin_anchors=[(a, first['anchor_hash']), (b, second['anchor_hash'])])
            if report['trust_level'] != 'anchor_pinned' or report['pinned_anchors'] != [a, b]:
                raise ValueError(f"verified only to {report['trust_level']}")
        except Exception as exc:  # any failure: the proof is not published
            if written:
                out.unlink()  # only a file this run wrote; never a pre-existing one
            result['failed'].append((name, str(exc) or type(exc).__name__))
            continue
        result['exported'].append(name)
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description='Export and verify append-only proofs between consecutive pins.')
    parser.add_argument('--data-dir', required=True)
    parser.add_argument('--pins', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--have-file', help='proof file names already published, one per line')
    args = parser.parse_args(argv)
    have: list[str] = []
    if args.have_file:
        have = [line.strip() for line in Path(args.have_file).read_text(encoding='utf-8').splitlines()
                if line.strip()]
    try:
        result = export_pin_proofs(args.data_dir, args.pins, args.out_dir, have)
    except Exception as exc:
        print(f'FAILED: {exc}', file=sys.stderr)
        return 1
    for name in result['exported']:
        print(f'proof: {name}')
    for name, why in result['failed']:
        print(f'FAILED: {name}: {why}')
    print(f"pairs: {result['pairs']}")
    print(f"published: {result['published']}")
    print(f"exported: {len(result['exported'])}")
    print(f"not_hybrid: {result['not_hybrid']}")
    print(f"failed: {len(result['failed'])}")
    return 1 if result['failed'] else 0


if __name__ == '__main__':
    sys.exit(main())
