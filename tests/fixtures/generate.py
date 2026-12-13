"""Generate the rightsframes-verify test fixtures from a RightsFrames checkout.

Run from the root of a RightsFrames-Termux checkout:
    RF_SIGNATURE_SUITE=v6 python generate.py OUTDIR
It builds a fresh node in a temporary directory: nine ledger entries, three anchors,
a checkpoint cosigned by one reference witness (verifier/rf_witness.py), then a fourth
anchor the witness has not seen. It writes:
    witnessed.zip    bundle through anchor 3, with the witnessed checkpoint
    bundle.zip       bundle through anchor 4 (head not witnessed)
    receipt.json     inclusion receipt for entry 2
    consistency.json append-only proof from anchor 1 to anchor 4
    expected.json    pins, key ids, the witness key and counts the tests check against
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))
from core import rf_checkpoint, rf_consistency, rf_core, rf_receipt  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


exporter = _load('rf_export_evidence_gen', 'tools/rf_export_evidence.py')
witness_mod = _load('rf_witness_gen', 'verifier/rf_witness.py')
verifier = _load('rf_verify_gen', 'verifier/rf_verify.py')

out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=True)
tmp = Path(tempfile.mkdtemp())
base = tmp / 'node'
base.mkdir()
for name, value in (('DATA_DIR', base), ('DB_PATH', base / 'ledger.db'),
                    ('PRIVATE_KEY_PATH', base / 'signing_key.pem'),
                    ('PUBLIC_KEY_PATH', base / 'signing_key.pub.pem'),
                    ('KEY_ID_PATH', base / 'signing_key.id'),
                    ('ANCHOR_PATH', base / 'anchors.jsonl'),
                    ('LOCK_PATH', base / 'anchors.lock')):
    setattr(rf_core, name, value)
os.environ['RF_PQ_SIGNING'] = 'auto'

payloads = [{'n': 0, 'ratio': 2.5, 'tiny': 1e-07, 'big': 1e+22}, {'n': 1, 'text': 'naïve ✓'},
            {'n': 2, 'nested': {'a': [1, 2, 3], 'b': None}}]
count = 0
for _ in range(3):
    for _ in range(3):
        rf_core.append_entry('evt', payloads[count % 3] | {'n': count})
        count += 1
    rf_core.create_anchor()

rf_checkpoint.create_key()
wdir = tmp / 'witness'
vkey = witness_mod.init_witness(wdir, 'witness.example/w1')
witness_mod.add_log(wdir, rf_checkpoint.status()['vkey'])
server = witness_mod.make_server(witness_mod.Witness(wdir), '127.0.0.1', 0)
threading.Thread(target=server.serve_forever, daemon=True).start()
rf_checkpoint.add_witness(vkey, f'http://127.0.0.1:{server.server_address[1]}/')
result = rf_checkpoint.submit()
assert result['quorum_met'] and result['size'] == 3, result
server.shutdown()
exporter.export_bundle(base, out / 'witnessed.zip')

rf_core.append_entry('evt', {'n': count, 'last': True})
count += 1
rf_core.create_anchor()
exporter.export_bundle(base, out / 'bundle.zip')

(out / 'receipt.json').write_bytes(rf_receipt.canonical_receipt(rf_receipt.build_receipt(base, 2)))
(out / 'consistency.json').write_bytes(
    rf_consistency.canonical_proof(rf_consistency.build_consistency_proof(base, 1, 4)))

anchors = rf_core._read_anchors()
report = verifier.verify_bundle(str(out / 'bundle.zip'))
expected = {
    'suite': os.environ.get('RF_SIGNATURE_SUITE', rf_core.DEFAULT_SUITE),
    'entries': count,
    'anchors': len(anchors),
    'pins': [f"{a['seq']}:{a['anchor_hash']}" for a in anchors],
    'key_id': report.get('key_id'),
    'pq_key_id': report.get('pq_key_id'),
    'slh_key_id': report.get('slh_key_id'),
    'witness_vkey': vkey,
    'witness_name': 'witness.example/w1',
    'witnessed_through_anchor': 3,
    'receipt_entry_id': 2,
    'consistency': [1, 4],
}
(out / 'expected.json').write_text(json.dumps(expected, indent=2) + '\n', encoding='utf-8')
print(json.dumps({k: v for k, v in report.items() if k not in ('warnings',)}, indent=1)[:1500])
