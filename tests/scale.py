"""What a large ledger costs: python tests/scale.py [--at-most-mib MIB] [ENTRIES ...]

For each number of ENTRIES (default: 10000 and 100000) it fills a throwaway ledger with audit
events of ordinary size and times, each in a process of its own, what a node and a buyer do with
it: anchor it, check it, back it up and restore that, export the evidence, verify that, and prove
one entry and the last half of the record. Nothing of the machine's own node is touched.
docs/VALIDATION.md has the results.

With --at-most-mib it fails if one of these steps stops or takes more memory than that.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILL = """
import sys
sys.path.insert(0, '.')
from core import rf_core
rf_core.init_db()
begin, end = int(sys.argv[1]), int(sys.argv[2])
while begin < end:
    with rf_core.write_transaction() as conn:
        for n in range(begin, min(begin + 5000, end)):
            rf_core.append_entry_in(conn, 'agent.action', {
                'actor': f'agent-{n % 40}', 'action': 'invoice.approve', 'resource': f'invoice/{n:09d}',
                'result': 'ok', 'input_sha256': f'{n * 2654435761 % 2 ** 256:064x}'})
    begin += 5000
"""
ONE_BY_ONE = """
import sys
sys.path.insert(0, '.')
from core import rf_core
for n in range(500):
    rf_core.append_entry('agent.action', {'actor': 'agent-1', 'action': 'one at a time', 'n': n})
"""
ANCHOR = "import sys\nsys.path.insert(0, '.')\nfrom core import rf_core\nrf_core.create_anchor()\n"
CHECK = """
import sys
sys.path.insert(0, '.')
from core import rf_core
chain, anchors = rf_core.verify_existing_ledger()
sys.exit(0 if chain[0] and anchors[0] else 1)
"""
# Runs a program and says how much memory it took at most (not on Windows).
MEASURED = """
import runpy, sys
sys.argv = sys.argv[1:]
code = 0
try:
    runpy.run_path(sys.argv[0], run_name='__main__')
except SystemExit as exc:
    code = exc.code or 0
try:
    import resource
    print('PEAK', resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // (1024 if sys.platform != 'darwin' else 1048576))
except ImportError:
    print('PEAK -')
sys.exit(code)
"""


class Node:
    def __init__(self, base: Path):
        self.base, self.data = base, base / 'node'
        self.data.mkdir()
        self.env = {name: value for name, value in os.environ.items() if not name.startswith('RF_')}
        (base / 'passphrase').write_text(secrets.token_hex(16), encoding='utf-8')
        (base / 'passphrase').chmod(0o600)  # as on a real node, whose keys are sealed
        self.env |= {'RF_DATA_DIR': str(self.data), 'PYTHONUTF8': '1', 'RF_BACKUP_TMP': str(base),
                     'RF_BACKUP_RECORD': '0', 'RF_KEY_PASSPHRASE_FILE': str(base / 'passphrase')}

    def run(self, *args: object) -> tuple[float, str, str]:
        begun = time.monotonic()
        done = subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, env=self.env, encoding='utf-8',
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        seconds = time.monotonic() - begun
        if done.returncode:
            said = [line for line in done.stdout.splitlines() if line.strip() and not line.startswith('PEAK')]
            return seconds, '-', f'STOPPED: {(said or [f"exit {done.returncode}"])[-1][:300]}'
        return seconds, '-', done.stdout

    def measured(self, program: object, *args: object) -> tuple[float, str, str]:
        seconds, _, out = self.run('-c', MEASURED, program, *args)
        before, _, peak = out.rpartition('PEAK ')
        return (seconds, '-', out) if out.startswith('STOPPED') else (seconds, peak.strip(), before)

    def script(self, name: str, text: str) -> Path:
        path = self.base / f'{name}.py'
        path.write_text(text, encoding='utf-8')
        return path


def size(path: Path) -> str:
    return f'{path.stat().st_size / 1e6:.1f} MB' if path.exists() else '-'


def measure(entries: int, folder: Path, at_most: int | None = None) -> list[str]:
    """Prints what each step took; what stopped, or took more than `at_most` MiB of memory."""
    node, wrong = Node(folder), []
    print(f'\n{entries:,} entries')

    def show(what: str, result: tuple[float, str, str], note: str = '') -> str:
        seconds, peak, out = result
        stopped = out if out.startswith('STOPPED') else ''
        print(f'  {what:<44} {seconds:8.1f} s  {peak:>6} MB  {stopped or note}', flush=True)
        if stopped or (at_most is not None and peak != '-' and int(peak) > at_most):
            wrong.append(f'{entries:,} entries, {what}: {stopped or f"{peak} MB of memory, more than {at_most}"}')
        return out

    half = entries // 2
    node.run('-c', FILL, 0, half)
    node.run('-c', ANCHOR)
    node.run('-c', FILL, half, entries - 500)
    seconds, _, _ = node.run('-c', ONE_BY_ONE)
    print(f'  {"500 entries, each its own transaction":<44} {seconds:8.1f} s')
    show('sign an anchor over all of it', node.measured(node.script('anchor', ANCHOR)), size(node.data / 'ledger.db') + ' ledger')
    show("the node's own check", node.measured(node.script('check', CHECK)))
    log = [json.loads(line) for line in (node.data / 'anchors.jsonl').read_text(encoding='utf-8').splitlines()]
    assert [anchor['ledger_count'] for anchor in log] == [half, entries]
    pins = [part for anchor in log for part in ('--pin-anchor', f'{anchor["seq"]}:{anchor["anchor_hash"]}')]
    bundle, receipt, proof = folder / 'bundle.zip', folder / 'receipt.json', folder / 'proof.json'
    (folder / 'pins.jsonl').write_text(''.join(json.dumps(
        {'seq': anchor['seq'], 'anchor_hash': anchor['anchor_hash']}) + '\n' for anchor in log), encoding='utf-8')
    show('what the daily run checks against the pins', node.measured('tools/rf_pin_anchor.py', 'check', '--pins', folder / 'pins.jsonl'))
    copies = folder / 'copies'
    copies.mkdir()
    show('back it up and restore the copy', node.measured('tools/rf_backup.py', 'backup', folder / 'pins.jsonl', copies),
         ' '.join(size(copy) for copy in copies.glob('*.rfb')) + ' backup')
    out = show('export the evidence', node.measured('tools/rf_export_evidence.py', '--data-dir', node.data, '--out', bundle))
    if not out.startswith('STOPPED'):
        show('verify it with the independent verifier', node.measured('verifier/rf_verify.py', bundle, *pins), size(bundle) + ' bundle')
    show('prove one entry', node.measured('tools/rf_export_receipt.py', '--data-dir', node.data, '--entry-id', half + 7, '--out', receipt))
    show('verify that receipt', node.measured('verifier/rf_verify.py', receipt, '--receipt', *pins[2:]), size(receipt) + ' receipt')
    show('prove that the second half was only appended', node.measured(
        'tools/rf_export_consistency.py', '--data-dir', node.data, '--from-seq', 1, '--out', proof))
    show('verify that proof', node.measured('verifier/rf_verify.py', proof, '--consistency', *pins[:2]), size(proof) + ' proof')
    return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('entries', nargs='*', type=int, metavar='ENTRIES', default=[10_000, 100_000])
    parser.add_argument('--at-most-mib', type=int, metavar='MIB', help='fail if a step takes more memory than this')
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    print(f'{platform.system()} {platform.machine()}, Python {platform.python_version()}, {os.cpu_count()} processors')
    wrong = []
    for entries in args.entries:
        with tempfile.TemporaryDirectory(prefix='rf-scale-') as folder:
            wrong += measure(max(entries, 1000), Path(folder), args.at_most_mib)
    for line in wrong if args.at_most_mib is not None else ():
        print(f'NOT AS PROMISED: {line}', file=sys.stderr)
    return 1 if args.at_most_mib is not None and wrong else 0


if __name__ == '__main__':
    raise SystemExit(main())
