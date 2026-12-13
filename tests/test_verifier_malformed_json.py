# SPDX-FileCopyrightText: 2026 Charlie Loyd
# SPDX-License-Identifier: MIT
"""JSON documents that are not RightsFrames evidence fail closed on the command line.

Every document below goes to rightsframes_verify/rf_verify.py as a bundle, as a receipt
(--receipt) and as a consistency proof (--consistency). Each must end with exit code 1
and the report status FAILED from a VerificationError: exit code 1 alone also covers
the catch-all for unexpected exceptions ("internal verifier error"), which would hide
a crash. The documents are seeded, so a failure reproduces anywhere. The fuzz targets
in fuzz/ mutate genuine evidence; this covers arbitrary shapes from the outside.
"""
from __future__ import annotations

import importlib.util
import json
import random
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('rf_verify_malformed_json', ROOT / 'rightsframes_verify' / 'rf_verify.py')
verifier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verifier)

MODES = {'bundle': [], 'receipt': ['--receipt'], 'consistency': ['--consistency']}


def _value(rng: random.Random, depth: int):
    kind = rng.randrange(7 if depth < 3 else 4)
    if kind == 0:
        return None
    if kind == 1:
        return rng.choice([True, False, 0, -1, 2**63, 1.5, 1e308])
    if kind == 2:
        return rng.randbytes(rng.randrange(1, 40)).hex()
    if kind == 3:
        return rng.choice(['rf.receipt.v1', 'rf.consistency.v1', 'rf.anchor.v4', 'rf.evidence.v3',
                           '', '\u0000', 'naïve ✓', '0' * 64])
    if kind == 4:
        return [_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    keys = ['schema', 'anchor', 'anchors', 'entry', 'proof', 'merkle_root', 'leaf_index',
            'tree_size', 'signature', 'pq_signature', 'key_id', 'checkpoint', 'first', 'second']
    return {rng.choice(keys) if rng.random() < 0.8 else rng.randbytes(4).hex(): _value(rng, depth + 1)
            for _ in range(rng.randrange(6))}


def _documents() -> list[object]:
    rng = random.Random(1337)
    fixed = [{}, [], None, 0, '', {'schema_version': 'rightsframes.c2sp.v1', 'checkpoint': 'CORRUPTED'},
             {'schema': 'rf.receipt.v1'}, {'schema': 'rf.consistency.v1'}]
    return fixed + [_value(rng, 0) for _ in range(40)]


@pytest.mark.parametrize('mode', MODES)
def test_malformed_json_fails_closed_without_an_internal_error(tmp_path, capsys, mode):
    for number, document in enumerate(_documents()):
        path = tmp_path / f'{number}.json'
        path.write_text(json.dumps(document), encoding='utf-8')
        code = verifier.main([str(path), '--json', *MODES[mode]])
        report = json.loads(capsys.readouterr().out)
        assert (code, report['status']) == (1, 'FAILED'), (document, report)
        assert 'internal verifier error' not in report['error'], (document, report)
