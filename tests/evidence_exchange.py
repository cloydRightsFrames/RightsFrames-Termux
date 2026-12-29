"""Evidence made on one system, checked and continued on another.

    python tests/evidence_exchange.py make made/Linux     # on each system, in a folder of its own
    python tests/evidence_exchange.py check made          # on each system, with the folders of all

`make` runs a small node, with sealed keys, in signature suite v5 and in v6, and writes what a buyer
gets from it: an evidence bundle, a receipt, a consistency proof and COSE receipts, together with
the node's own data directory. `check` takes the folders that `made` holds, and

- has the independent verifier (verifier/) accept each file against the pinned anchors, and
  refuse it once one character of its content is another;
- compares the canonical text of the same entries, which must not depend on the system;
- goes on with the node: the sealed keys open, a new anchor is signed here, and the proof from
  the last anchor made there to it holds.

GitHub runs it between Linux, Windows and Termux (.github/workflows/validation.yml) and between
those and a Mac (.github/workflows/macos.yml); tests/test_evidence_exchange.py runs it on one system.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASSPHRASE = 'a passphrase for throwaway test keys'
# What systems and their Pythons could write differently: numbers, signs beyond ASCII, line ends, order.
PAYLOADS = [
    {'z': 1, 'a': {'nested': [True, False, None], 'empty': {}}, 'text': 'na\u00efve \u2713 \U0001f600 \u5f35'},
    {'floats': [0.1, -0.0, 1e300, 1e-7, 1 / 3, 123456789.123], 'big': 2 ** 80, 'negative': -7},
    {'lines': 'one\r\ntwo\nthree\t"quoted" \\ back', 'control': '\u0001', 'combining': 'e\u0301 is not \u00e9'},
    {'path': 'C:\\Users\\node', 'separator': '\u2028', 'emptiness': ['', [], {}]},
]
MAKE = """
import json, sys
sys.path.insert(0, '.')
from core import rf_core
rf_core.init_db()
for payload in json.load(sys.stdin):
    rf_core.append_entry('exchange.event', payload)
    rf_core.create_anchor()
"""
GO_ON = """
import sys
sys.path.insert(0, '.')
from core import rf_core
rf_core.append_entry('exchange.moved', {'to': sys.argv[1]})
rf_core.create_anchor()
"""
STRICTER = {'v5': ['--require-pq'], 'v6': ['--require-pq', '--require-slh-dsa']}
# A verifier that lets a change in one of these pass has not checked it.
CHECKED = {'bundle.zip': ('payload', 'entry_hash'), 'receipt.json': ('payload', 'inclusion_path'), 'consistency.json': ('consistency_path',)}
SIGNATURES = {'v5': ('signature', 'pq_signature'), 'v6': ('signature', 'pq_signature', 'slh_signature')}


def system() -> str:
    android = 'Termux ' if sys.platform == 'android' or 'com.termux' in sys.prefix else ''
    return f'{android}{platform.system()} {platform.machine()}, Python {platform.python_version()}'


def tool(*args: object, data: Path | None = None, suite: str = 'v6', code: int = 0, text: str = '') -> str:
    env = {name: value for name, value in os.environ.items() if not name.startswith('RF_')}
    if data is not None:
        env |= {'RF_DATA_DIR': str(data), 'RF_KEY_PASSPHRASE': PASSPHRASE, 'RF_REQUIRE_SEALED_KEYS': '1'}
        env |= {'RF_SIGNATURE_SUITE': 'v5'} if suite == 'v5' else {}
    done = subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, env=env | {'PYTHONUTF8': '1'}, input=text, encoding='utf-8',
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600, check=False)
    if done.returncode != code:
        raise SystemExit(f'{" ".join(map(str, args))}: exit {done.returncode}, not {code}\n{done.stdout}')
    return done.stdout


def lines(jsonl: bytes) -> list[dict]:
    # Not str.splitlines(): it also ends a line at U+2028, which may stand in an entry.
    return [json.loads(line) for line in jsonl.split(b'\n') if line]


def pin(anchor: dict) -> str:
    return f'--pin-anchor={anchor["seq"]}:{anchor["anchor_hash"]}'


def make(folder: Path) -> None:
    for suite in STRICTER:
        out = folder / suite
        data = out / 'node'
        data.mkdir(parents=True)
        tool('-c', MAKE, data=data, suite=suite, text=json.dumps(PAYLOADS))
        tool('tools/rf_cose_roots.py', 'sign', data=data, suite=suite)
        tool('tools/rf_export_evidence.py', '--data-dir', data, '--out', out / 'bundle.zip')
        tool('tools/rf_export_receipt.py', '--data-dir', data, '--entry-id', 2, '--out', out / 'receipt.json', '--cose-dir', out / 'cose')
        tool('tools/rf_export_consistency.py', '--data-dir', data, '--from-seq', 1, '--out', out / 'consistency.json')
    (folder / 'system.txt').write_text(system() + '\n', encoding='utf-8')


def other(text: str, name: str) -> str:
    """The JSON text with one letter or digit changed in the first value of that name."""
    at = text.index(f'"{name}"') + len(name) + 2
    while not text[at].isalnum():
        at += 1
    return text[:at] + ('1' if text[at] != '1' else '2') + text[at + 1:]


def verified(suite: str, path: Path, *kind: str, pins: list[str]) -> None:
    """The independent verifier accepts the file, and refuses it with one character changed."""
    with tempfile.TemporaryDirectory() as tmp:
        # First an unchanged copy, written in the same way: only the change may be what is refused.
        for what in ('',) + CHECKED[path.name] + SIGNATURES[suite]:
            copy = Path(tmp, f'{what or "same"}{path.suffix}')
            if path.suffix == '.zip':
                part = 'anchors.jsonl' if what in SIGNATURES[suite] else 'ledger.jsonl'
                with zipfile.ZipFile(path) as old, zipfile.ZipFile(copy, 'w') as new:
                    for name in old.namelist():
                        text = old.read(name).decode('utf-8')
                        new.writestr(name, other(text, what) if what and name == part else text)
            else:
                text = path.read_bytes().decode('utf-8')
                copy.write_bytes((other(text, what) if what else text).encode('utf-8'))
            tool('-I', 'verifier/rf_verify.py', *kind, *pins, *STRICTER[suite], copy, code=1 if what else 0)


def check(folder: Path) -> list[str]:
    """Everything one system made, checked here; returns the canonical text of its entries."""
    payloads = []
    for suite in STRICTER:
        out = folder / suite
        anchors = lines((out / 'node' / 'anchors.jsonl').read_bytes())
        verified(suite, out / 'bundle.zip', pins=[pin(anchors[0]), pin(anchors[-1])])
        verified(suite, out / 'receipt.json', '--receipt', pins=[pin(anchors[-1])])
        verified(suite, out / 'consistency.json', '--consistency', pins=[pin(anchors[0]), pin(anchors[-1])])
        with zipfile.ZipFile(out / 'bundle.zip') as bundle:
            entries = lines(bundle.read('ledger.jsonl'))
        payloads += [entry['payload'] for entry in entries]
        cose = sorted((out / 'cose').iterdir())
        assert cose, f'no COSE receipt in {out}'
        for receipt in cose:
            key = {'ed25519': 'signing_key.pub.pem', 'ml-dsa-65': 'signing_key_mldsa65.pub.pem',
                   'ml-dsa-87': 'signing_key_mldsa87.pub.pem'}[receipt.name.split('.')[-2]]
            for entry, code in ((entries[1], 0), (entries[0], 1)):
                tool('-I', 'verifier/rf_cose.py', '--key', out / 'node' / key, '--entry-hash', entry['entry_hash'], receipt, code=code)
        # The phone, the PC or the server that made it is gone: its record goes on here.
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp, 'node')
            shutil.copytree(out / 'node', data)
            tool('-c', GO_ON, system(), data=data, suite=suite)
            proof = Path(tmp, 'consistency.json')
            tool('tools/rf_export_consistency.py', '--data-dir', data, '--from-seq', anchors[-1]['seq'], '--out', proof)
            after = lines((data / 'anchors.jsonl').read_bytes())
            assert len(after) == len(anchors) + 1 and after[:-1] == anchors
            verified(suite, proof, '--consistency', pins=[pin(anchors[-1]), pin(after[-1])])
    return payloads


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in ('make', 'check'):
        print(__doc__)
        return 2
    sys.stdout.reconfigure(encoding='utf-8')
    folder = Path(argv[1]).resolve()
    if argv[0] == 'make':
        make(folder)
        print(f'made on {system()}: {folder}')
        return 0
    first: list[str] = []
    for made in sorted(path.parent for path in folder.glob('*/system.txt')):
        origin = (made / 'system.txt').read_text(encoding='utf-8').strip()
        payloads = check(made)
        first = first or payloads
        assert payloads == first, f'{origin} writes the same entries in another way'
        print(f'made on {origin}: verified, refused when changed, and continued on {system()}', flush=True)
    if not first:
        raise SystemExit(f'no evidence in {folder}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
