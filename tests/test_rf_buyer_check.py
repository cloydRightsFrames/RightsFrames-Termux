"""tools/rf_buyer_check.py and tools/rf-buyer-check.ps1 against a published record.

A hybrid-signing node publishes to a local stand-in for GitHub the way rf-daily does
(one anchor, pin and append-only proof a day, fast-forward commits of README.md,
node-pins.jsonl and proofs/). Pure Python and git, so this also runs on Windows.
An attacker with full control of the repository then rewrites or appends to the
branch; every tampering must fail the check, and a rewrite that is consistent on its
own must be caught by --since.
"""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsa_stub  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools' / 'rf_buyer_check.py'
_WITNESS_SPEC = importlib.util.spec_from_file_location('rf_witness_buyer_test', ROOT / 'verifier' / 'rf_witness.py')
witness_mod = importlib.util.module_from_spec(_WITNESS_SPEC)
_WITNESS_SPEC.loader.exec_module(witness_mod)
PS1 = ROOT / 'tools' / 'rf-buyer-check.ps1'
BRANCH = 'rf-node-pins'
pytestmark = pytest.mark.skipif(shutil.which('git') is None, reason='needs git')

CREDENTIAL_VARS = ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GITHUB_TOKEN', 'GH_TOKEN',
                   'AWS_SECRET_ACCESS_KEY', 'RF_KEY_PASSPHRASE', 'RF_KEY_PASSPHRASE_FILE')


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if (not k.startswith(('GIT_', 'RF_')) or k == 'RF_SIGNATURE_SUITE')
           and k not in CREDENTIAL_VARS}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0',
               GIT_AUTHOR_NAME='node', GIT_AUTHOR_EMAIL='node@example.invalid',
               GIT_COMMITTER_NAME='node', GIT_COMMITTER_EMAIL='node@example.invalid', **extra)
    return env


def _run(args: list[str], env: dict[str, str], cwd: Path | None = None, data: bytes | None = None,
         check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, env=env, input=data, capture_output=True, check=check,
                          timeout=600)


class Github:
    """Plumbing on the bare repository, as someone with full control of it could do."""

    def __init__(self, bare: Path, env: dict[str, str]):
        self.bare, self.env = bare, env

    def git(self, *args: str, data: bytes | None = None) -> bytes:
        return _run(['git', '--git-dir', str(self.bare), *args], self.env, data=data).stdout

    def tip(self) -> str:
        return self.git('rev-parse', f'refs/heads/{BRANCH}').decode().strip()

    def commits(self) -> list[str]:
        return self.git('rev-list', '--reverse', self.tip()).decode().split()

    def files(self, commit: str) -> dict[str, bytes]:
        out = self.git('ls-tree', '-r', '-z', commit).decode()
        files = {}
        for item in filter(None, out.split('\0')):
            meta, path = item.split('\t', 1)
            files[path] = self.git('cat-file', 'blob', meta.split()[2])
        return files

    def commit(self, files: dict[str, bytes], parents: list[str], message: str) -> str:
        def blob(content: bytes) -> str:
            return self.git('hash-object', '-w', '--stdin', data=content).decode().strip()
        subdirs: dict[str, str] = {}
        root = ''
        for path, content in sorted(files.items()):
            top, _, name = path.partition('/')
            if name:
                subdirs[top] = subdirs.get(top, '') + f'100644 blob {blob(content)}\t{name}\n'
            else:
                root += f'100644 blob {blob(content)}\t{path}\n'
        for top, entries in subdirs.items():
            sub = self.git('mktree', data=entries.encode()).decode().strip()
            root += f'040000 tree {sub}\t{top}\n'
        tree = self.git('mktree', data=root.encode()).decode().strip()
        args = ['commit-tree', tree]
        for parent in parents:
            args += ['-p', parent]
        return self.git(*args, data=message.encode()).decode().strip()

    def set_tip(self, commit: str) -> None:
        self.git('update-ref', f'refs/heads/{BRANCH}', commit)

    def append(self, change) -> str:
        """A new commit on top whose files are change(files at the tip)."""
        tip = self.tip()
        commit = self.commit(change(self.files(tip)), [tip], 'pins: tampered\n')
        self.set_tip(commit)
        return commit

    def rewrite(self, change) -> str:
        """Rebuild the whole history with change() applied to every commit: consistent on its own."""
        parent: list[str] = []
        for commit in self.commits():
            message = self.git('log', '-1', '--format=%B', commit).decode()
            new = self.commit(change(self.files(commit)), parent, message)
            parent = [new]
        self.set_tip(parent[0])
        return parent[0]


# rf_pin_anchor.py with the node's clock set to argv[1]: a node can claim any time.
PIN_AT = """
import runpy, sys
sys.path.insert(0, 'core')
import rf_core
when = sys.argv.pop(1)
rf_core._utc_now = lambda: when
sys.argv[0] = 'tools/rf_pin_anchor.py'
runpy.run_path('tools/rf_pin_anchor.py', run_name='__main__')
"""


def _iso(when: dt.datetime) -> str:
    return when.astimezone(dt.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


class Node:
    """A node that signs, pins and publishes once a 'day', as termux/rf-daily.sh does.

    With `tsa` (a served tsa_stub.StubTSA: (tsa, url, roots)), it also publishes an
    RFC 3161 time-stamp of each new anchor, as rf-daily 1.2.0 does. After witness_with(),
    it also publishes the witness-cosigned checkpoint of its anchor log and the anchor
    hashes it adds, as rf-daily 1.3.0 does.
    """

    def __init__(self, tmp: Path, pq: bool = True, tsa=None):
        self.tmp = tmp
        self.data, self.pins, self.bare = tmp / 'data', tmp / 'pins.jsonl', tmp / 'github.git'
        self.data.mkdir(parents=True)
        self.env = _env(RF_DATA_DIR=str(self.data), RF_PQ_SIGNING='on' if pq else 'off',
                        no_proxy='127.0.0.1,localhost', NO_PROXY='127.0.0.1,localhost')
        _run(['git', 'init', '-q', '--bare', str(self.bare)], self.env)
        self.github = Github(self.bare, self.env)
        self.days = 0
        self.tsa = tsa
        self.witnessing = False

    def checkpoint_tool(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return _run([sys.executable, 'tools/rf_checkpoint.py', '--data-dir', str(self.data), *args],
                    self.env, cwd=ROOT, check=check)

    def witness_with(self, services: list['WitnessService']) -> None:
        out = self.checkpoint_tool('init').stdout.decode()
        log_vkey = next(line.split(': ', 1)[1] for line in out.splitlines()
                        if line.startswith('log verifier key: '))
        for service in services:
            service.trust(log_vkey)
            service.start()
            for key in service.vkey.split('\n'):  # a witness with two keys is added twice
                self.checkpoint_tool('add-witness', '--vkey', key, '--url', service.url)
        self.witnessing = True

    def python(self, *args: str) -> subprocess.CompletedProcess:
        return _run([sys.executable, *args], self.env, cwd=ROOT)

    def day(self, when: dt.datetime | None = None) -> None:
        """One daily run; `when` is the time the node's clock claims (default: now)."""
        pin = ['pin', '--create-anchor', '--pins', str(self.pins)]
        if when is None:
            self.python('tools/rf_pin_anchor.py', *pin)
        else:
            self.python('-c', PIN_AT, _iso(when), *pin)
        self.days += 1
        parent: list[str] = []
        published: dict[str, bytes] = {}
        if self.days > 1:
            parent = [self.github.tip()]
            published = self.github.files(parent[0])
        have = self.tmp / 'have.txt'
        have.write_text(''.join(k[len('proofs/'):] + '\n' for k in published if k.startswith('proofs/')))
        out = self.tmp / f'new-{self.days}'
        self.python('tools/rf_pin_proofs.py', '--data-dir', str(self.data), '--pins', str(self.pins),
                    '--have-file', str(have), '--out-dir', str(out))
        files = dict(published)
        files['README.md'] = b'# rf-node-pins\n'
        files['node-pins.jsonl'] = self.pins.read_bytes()
        for proof in sorted(out.glob('*.json')) if out.exists() else []:
            files[f'proofs/{proof.name}'] = proof.read_bytes()
        if self.tsa is not None:
            _tsa, url, roots = self.tsa
            have.write_text(''.join(k[len('timestamps/'):] + '\n' for k in published
                                    if k.startswith('timestamps/')))
            stamps = self.tmp / f'stamps-{self.days}'
            self.python('tools/rf_timestamp_anchor.py', '--pins', str(self.pins), '--have-file', str(have),
                        '--out-dir', str(stamps), '--tsa', url, '--roots', str(roots))
            for token in sorted(stamps.glob('*.tst')):
                files[f'timestamps/{token.name}'] = token.read_bytes()
        if self.witnessing:
            have.write_text(''.join(k[len('checkpoints/'):] + '\n' for k in published
                                    if k.startswith('checkpoints/')))
            out_dir = self.tmp / f'checkpoints-{self.days}'
            self.checkpoint_tool('submit', '--out-dir', str(out_dir), '--have-file', str(have), check=False)
            for item in sorted(out_dir.iterdir()) if out_dir.exists() else []:
                files[f'checkpoints/{item.name}'] = item.read_bytes()
        self.github.set_tip(self.github.commit(files, parent, f'pins: node anchor #{self.days}\n'))


class WitnessService:
    """The reference witness (verifier/rf_witness.py), served on 127.0.0.1."""

    def __init__(self, directory: Path, name: str, algorithms: tuple[int, ...] = (0x04,)):
        self.dir, self.server = directory, None
        self.vkey = witness_mod.init_witness(directory, name, algorithms)

    def trust(self, log_vkey: str) -> None:
        witness_mod.add_log(self.dir, log_vkey)

    def start(self) -> None:
        self.server = witness_mod.make_server(witness_mod.Witness(self.dir), '127.0.0.1', 0)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}/'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


class Buyer:
    """A checkout of the repository whose origin is the stand-in for GitHub."""

    def __init__(self, tmp: Path, bare: Path):
        self.repo, self.out = tmp / 'buyer', tmp / 'report'
        self.env = _env()
        _run(['git', 'init', '-q', str(self.repo)], self.env)
        _run(['git', '-C', str(self.repo), 'remote', 'add', 'origin', str(bare)], self.env)

    def check(self, *args: str) -> subprocess.CompletedProcess:
        proc = _run([sys.executable, str(TOOL), '--repo', str(self.repo), '--out-dir', str(self.out),
                     '--skip-github', *args], self.env, check=False)
        proc.out = proc.stdout.decode('utf-8', 'replace') + proc.stderr.decode('utf-8', 'replace')
        return proc

    def report(self) -> dict:
        return json.loads((self.out / 'rf-buyer-report.json').read_text(encoding='utf-8'))

    def status(self) -> dict[str, str]:
        return {c['name']: c['status'] for c in self.report()['checks']}


@pytest.fixture(scope='module')
def published(tmp_path_factory) -> Path:
    """Five days of a hybrid node: pins for anchors 1 to 5 and four proofs."""
    node = Node(tmp_path_factory.mktemp('node'))
    for _ in range(5):
        node.day()
    return node.bare


@pytest.fixture
def github(published, tmp_path) -> Github:
    bare = tmp_path / 'github.git'
    shutil.copytree(published, bare)
    return Github(bare, _env())


@pytest.fixture
def buyer(github, tmp_path) -> Buyer:
    return Buyer(tmp_path, github.bare)


def test_an_honest_record_verifies_and_the_report_says_what_was_checked(buyer, github):
    proc = buyer.check()
    assert proc.returncode == 0, proc.out
    assert 'VERIFIED: 4 consecutive append-only proofs verify (anchors #1 to #5, signed on 1 day)' in proc.out
    proc.out.encode('ascii')  # the console summary is plain ASCII, for any Windows code page
    report = buyer.report()
    assert report['schema'] == 'rf.buyer-check.v1' and report['verdict'] == 'VERIFIED'
    assert report['tip'] == github.tip() and report['commits'] == 5
    assert buyer.status() == {'history': 'pass', 'pins': 'pass', 'proofs': 'pass', 'chain': 'pass',
                              'days': 'pass', 'timestamps': 'warn', 'witnesses': 'warn', 'demo': 'pass',
                              'posture': 'info'}
    assert 'no independent time-stamps published yet' in proc.out
    assert '[INFO] posture    post-quantum: anchor signatures #1 to #5 (Ed25519 + ML-DSA-65), SHA-256 ' \
           'hashing; classical, forgeable by a quantum computer: nothing' in proc.out
    assert 'no witness-cosigned checkpoint published yet' in proc.out
    record = report['record']
    assert record['pins'] == 5 and record['proofs_verified'] == 4
    assert record['longest_run'] == record['current_run'] == 4
    assert (record['run_first_anchor'], record['run_last_anchor']) == (1, 5)
    assert record['days_covered'] >= 1 and record['longest_daily_streak'] >= 1
    assert record['key_id'].startswith('ed25519:') and record['pq_key_id'].startswith('mldsa65:')
    assert record['ledger_entries_end'] > record['ledger_entries_start']
    demo = report['demo']
    # Not among the forgeries: four honest files, and a rewritten history that no pin is there to refute.
    assert demo['passed'] and demo['attacks_rejected'] == demo['attacks'] == demo['total'] - 5
    assert report['next_check'] == f'python tools/rf_buyer_check.py --since {github.tip()}'
    assert report['caveats'] and report['pq_only'] is False
    assert record['signature_suites'] == [{'first_anchor': 1, 'last_anchor': 5, 'suite': 'Ed25519 + ML-DSA-65'}]
    assert [(row['evidence'], row['algorithms'], row['quantum_safe']) for row in record['posture']] == [
        ('Anchor signatures, pinned anchors #1 to #5', 'Ed25519 + ML-DSA-65', True),
        ('Ledger hashes, Merkle trees, append-only proofs, next-key commitments', 'SHA-256', True)]
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'VERIFIED' in page and github.tip()[:12] in page
    assert 'Quantum posture' in page and 'POST-QUANTUM' in page and 'CLASSICAL' not in page
    assert '<script' not in page and 'http://' not in page and 'https://' not in page


def test_a_key_rotation_mid_record_verifies_and_is_reported(tmp_path):
    """The node prepares next keys, then rotates between two daily pins (anchor 3)."""
    node = Node(tmp_path / 'node')
    node.day()
    rotate = ['tools/rf_rotate_keys.py', '--data-dir', str(node.data)]
    node.python(*rotate, 'prepare', '--kit', str(tmp_path / 'kit1'))
    node.day()
    node.python(*rotate, 'rotate', '--kit', str(tmp_path / 'kit1'), '--new-kit', str(tmp_path / 'kit2'))
    node.day()
    node.day()
    buyer = Buyer(tmp_path, node.bare)
    proc = buyer.check()
    assert proc.returncode == 0, proc.out
    report = buyer.report()
    assert report['verdict'] == 'VERIFIED'
    record = report['record']
    assert record['key_rotation_anchors'] == [3] and record['key_sets'] == 2
    pins = [json.loads(line) for line in node.pins.read_text(encoding='utf-8').splitlines()]
    assert record['key_id'] == pins[-1]['key_id'] != pins[0]['key_id']
    chain = next(c for c in report['checks'] if c['name'] == 'chain')
    assert any('signing keys rotated at anchor(s) #3' in d for d in chain['details'])


def test_a_record_across_the_upgrade_to_suite_v6_verifies_and_reports_both_suites(tmp_path):
    """The node commits to suite v5 next keys, then upgrades to suite v6 between two pins
    (anchors 4 and 5); the proof from anchor 3 to anchor 6 crosses both rotations."""
    node = Node(tmp_path / 'node')
    node.day()
    node.day()
    rotate = ['tools/rf_rotate_keys.py', '--data-dir', str(node.data)]
    node.python(*rotate, 'prepare', '--kit', str(tmp_path / 'kit1'))
    node.day()
    node.python(*rotate, 'upgrade', '--kit', str(tmp_path / 'kit1'), '--new-kit', str(tmp_path / 'kit2'))
    node.day()
    node.day()
    buyer = Buyer(tmp_path, node.bare)
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 0, proc.out
    report = buyer.report()
    v5, v6 = 'Ed25519 + ML-DSA-65', 'Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s'
    record = report['record']
    assert record['signature_suites'] == [{'first_anchor': 1, 'last_anchor': 3, 'suite': v5},
                                          {'first_anchor': 6, 'last_anchor': 7, 'suite': v6}]
    assert record['key_rotation_anchors'] == [4, 5]
    assert record['pq_key_id'].startswith('mldsa87:') and record['slh_key_id'].startswith('slhdsa-sha2-256s:')
    assert report['headline'] == (
        '4 consecutive append-only proofs verify (anchors #1 to #7, signed on 1 day), hybrid Ed25519 + '
        'ML-DSA-65, then hybrid Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s from anchor #6, no rewrites.')
    checks = {c['name']: c for c in report['checks']}
    assert checks['proofs']['summary'] == (f'4/4 verify, each pinned to both anchors ({v5}, then {v6}; '
                                           'RFC 9162 consistency)')
    assert [row['evidence'] for row in record['posture'][:2]] == [
        'Anchor signatures, pinned anchors #1 to #3', 'Anchor signatures, pinned anchors #6 to #7']
    assert 'two independent post-quantum families' in record['posture'][1]['note']
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert record['slh_key_id'] in page
    proc.out.encode('ascii')


def test_since_passes_when_the_branch_only_grew(published, tmp_path):
    node_dir = tmp_path / 'node'
    node = Node(node_dir)
    for _ in range(2):
        node.day()
    buyer = Buyer(tmp_path, node.bare)
    assert buyer.check('--skip-demo').returncode == 0
    first_tip = buyer.report()['tip']
    node.day()
    proc = buyer.check('--skip-demo', '--since', first_tip)
    assert proc.returncode == 0, proc.out
    assert f'contains {first_tip[:12]}, the tip you checked before' in proc.out
    assert buyer.report()['record']['proofs_verified'] == 2


def _respell_first_pin(files: dict[str, bytes]) -> dict[str, bytes]:
    lines = files['node-pins.jsonl'].decode().splitlines(keepends=True)
    record = json.loads(lines[0])
    record['pinned_at'] = '2026-01-01T00:00:00.000000Z'  # not covered by any signature
    lines[0] = json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n'
    return {**files, 'node-pins.jsonl': ''.join(lines).encode()}


def test_a_consistent_rewrite_of_the_whole_history_is_caught_by_since(buyer, github, tmp_path):
    assert buyer.check('--skip-demo').returncode == 0
    checked = buyer.report()['tip']
    github.rewrite(_respell_first_pin)

    # On its own the rewritten branch is self-consistent: this is what --since is for.
    fresh = Buyer(tmp_path / 'fresh', github.bare)
    assert fresh.check('--skip-demo').returncode == 0

    proc = buyer.check('--skip-demo', '--since', checked)
    assert proc.returncode == 1, proc.out
    assert 'is no longer in this branch\'s history: the branch was rewritten' in proc.out
    assert buyer.report()['verdict'] == 'FAILED'

    proc = fresh.check('--skip-demo', '--since', checked)
    assert proc.returncode == 1, proc.out
    assert 'is not in this branch\'s history' in proc.out


def test_history_dates_are_reported_in_utc_like_every_other_date(buyer, github):
    # A phone at UTC-5 publishing at 22:00 local time commits on the next UTC day.
    late = Github(github.bare, _env(GIT_COMMITTER_DATE='2026-12-03T22:00:00-05:00'))
    late.set_tip(late.commit(late.files(late.tip()), [late.tip()], 'pins: unchanged\n'))
    assert buyer.check('--skip-demo').returncode == 0
    history = next(c for c in buyer.report()['checks'] if c['name'] == 'history')
    assert ' to 2026-12-04, one root' in history['summary'], history['summary']


def _proof_names(files: dict[str, bytes]) -> list[str]:
    return sorted(k for k in files if k.startswith('proofs/'))


def _change_proof(files):
    name = _proof_names(files)[1]
    return {**files, name: files[name].replace(b'"ledger_count":', b'"ledger_count": ', 1)}


def _remove_proof(files):
    files = dict(files)
    del files[_proof_names(files)[0]]
    return files


def _truncate_pins(files):
    lines = files['node-pins.jsonl'].splitlines(keepends=True)
    return {**files, 'node-pins.jsonl': b''.join(lines[:-1])}


@pytest.mark.parametrize('change, message', [
    (_change_proof, 'changes published proof 00000002-00000003.json'),
    (_remove_proof, 'removes published proof 00000001-00000002.json'),
    (_truncate_pins, 'rewrites node-pins.jsonl instead of appending to it'),
    (_respell_first_pin, 'rewrites node-pins.jsonl instead of appending to it'),
])
def test_a_commit_that_rewrites_published_evidence_fails_the_history_check(buyer, github, change, message):
    github.append(change)
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 1, proc.out
    assert message in proc.out
    assert buyer.status()['history'] == 'fail'
    assert 'FAILED: The published record does not verify' in proc.out


def _forge_proof(files):
    name = _proof_names(files)[1]
    if name not in files:
        return files
    doc = json.loads(files[name])
    doc['second_anchor']['ledger_count'] += 1
    return {**files, name: json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()}


def _wrong_pin(files):
    lines = files['node-pins.jsonl'].decode().splitlines(keepends=True)
    if len(lines) < 3:
        return files
    record = json.loads(lines[2])
    record['anchor_hash'] = 'f' * 64
    lines[2] = json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n'
    return {**files, 'node-pins.jsonl': ''.join(lines).encode()}


@pytest.mark.parametrize('change, message', [
    (_forge_proof, 'proofs/00000002-00000003.json does not verify: '),
    (_wrong_pin, 'proofs/00000002-00000003.json does not verify: pinned anchor 3 hash mismatch'),
])
def test_a_rewritten_history_with_forged_evidence_fails_the_proofs(buyer, github, change, message):
    def apply(files):
        return change(files) if len(_proof_names(files)) >= 2 or change is _wrong_pin else files
    github.rewrite(apply)
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 1, proc.out
    assert message in proc.out
    status = buyer.status()
    assert status['history'] == 'pass' and status['proofs'] == 'fail'
    assert buyer.report()['record']['proofs_verified'] < 4


def test_a_merge_or_second_root_fails(buyer, github):
    stray = github.commit({'node-pins.jsonl': b''}, [], 'stray root\n')
    tip = github.tip()
    github.set_tip(github.commit(github.files(tip), [tip, stray], 'merge\n'))
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 1, proc.out
    assert '2 root commits' in proc.out and 'merge commit' in proc.out


def test_a_node_without_hybrid_anchors_has_nothing_to_verify(tmp_path):
    node = Node(tmp_path / 'node', pq=False)
    for _ in range(2):
        node.day()
    buyer = Buyer(tmp_path, node.bare)
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 1, proc.out
    assert 'no append-only proofs published yet' in proc.out
    assert 'does not verify' not in proc.out, 'nothing is wrong, there is just nothing to verify'
    assert buyer.report()['verdict'] == 'NOTHING TO VERIFY YET'
    assert buyer.status() == {'history': 'pass', 'pins': 'pass', 'proofs': 'none', 'chain': 'none',
                              'timestamps': 'warn', 'witnesses': 'warn', 'posture': 'info'}
    assert 'no anchor is covered by a verified proof yet, so no evidence is classified' in proc.out
    assert buyer.report()['record']['posture'] == []


def test_a_missing_branch_cannot_be_checked(tmp_path):
    bare = tmp_path / 'empty.git'
    _run(['git', 'init', '-q', '--bare', str(bare)], _env())
    buyer = Buyer(tmp_path, bare)
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 2, proc.out
    assert 'branch rf-node-pins not found' in proc.out


def test_in_an_unpacked_release_it_says_how_to_get_the_record(tmp_path):
    proc = _run([sys.executable, str(TOOL), '--repo', str(tmp_path), '--skip-demo', '--skip-github'],
                _env(GIT_CEILING_DIRECTORIES=str(tmp_path.parent)), check=False)
    assert proc.returncode == 2
    assert b'not a git checkout' in proc.stderr
    assert proc.stderr.decode().strip().endswith(
        ': git clone https://github.com/cloydRightsFrames/RightsFrames-Termux.git')


def test_the_report_never_carries_a_credential_from_the_remote_url(buyer):
    assert buyer.check('--skip-demo').returncode == 0
    secret = 'ghp_' + 'x9' * 18
    _run(['git', '-C', str(buyer.repo), 'remote', 'set-url', 'origin',
          f'https://node:{secret}@github.com/example/record.git'], buyer.env)
    proc = buyer.check('--skip-demo', '--no-fetch')
    assert proc.returncode == 0, proc.out
    assert buyer.report()['repository'] == 'https://github.com/example/record.git'
    for path in buyer.out.iterdir():
        assert secret not in path.read_text(encoding='utf-8')
    assert secret not in proc.out


def _load_tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location('rf_buyer_check_under_test', TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('url', ['file:///etc/passwd', 'ftp://example.invalid/x',
                                 'http://example.invalid/', 'data:text/plain,hi'])
def test_the_github_check_can_only_fetch_https(url):
    import urllib.error
    with pytest.raises(urllib.error.URLError, match='unknown url type'):
        _load_tool().https_only_opener().open(url, timeout=5)


@pytest.mark.parametrize('remote, branch', [
    ('https://github.com/example/record.git', '../../users'),
    ('https://github.com/example/record.git', 'pins?x=1'),
    ('https://github.com/exa%2fmple/record.git', 'rf-node-pins'),
])
def test_odd_names_never_reach_the_github_api(remote, branch):
    tool = _load_tool()

    class FakeGit:
        def text(self, *args, check=True):
            return remote

    def refuse(*args, **kwargs):
        raise AssertionError('the GitHub API must not be called')

    tool.https_only_opener = refuse
    report = tool.Report()
    tool.check_github(FakeGit(), 'origin', branch, report)
    assert report.checks[0]['status'] == 'skip'


def test_bad_since_is_a_usage_error(buyer):
    proc = buyer.check('--since', 'HEAD; rm -rf /')
    assert proc.returncode == 2
    assert 'commit id' in proc.out


def test_buyer_requirements_match_the_core_lock():
    def blocks(path: Path) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        name = None
        for line in path.read_text(encoding='utf-8').splitlines():
            if re.match(r'^[a-z]', line):
                name = line.split()[0]
                found[name] = []
            elif name and '--hash=' in line:
                found[name].append(line.strip(' \\'))
        return found
    core = blocks(ROOT / 'core' / 'requirements.txt')
    buyer = blocks(ROOT / 'tools' / 'requirements-buyer-check.txt')
    assert {name.split('==')[0] for name in buyer} == {'cffi', 'cryptography', 'pycparser',
                                                       'typing-extensions'}
    for name, hashes in buyer.items():
        assert core.get(name) == hashes, f'{name} differs from core/requirements.txt'


def test_the_powershell_script_is_ascii_and_windows_powershell_safe():
    text = PS1.read_bytes()
    text.decode('ascii')  # Windows PowerShell 5.1 reads a BOM-less script as ANSI
    source = text.decode()
    code = '\n'.join(line.split('#')[0] for line in source.splitlines())
    for construct in ('??', '?.', '&&', '||', '-AsHashtable', '$IsWindows', 'ForEach-Object -Parallel'):
        assert construct not in code, f'{construct} needs PowerShell 7'


# Windows PowerShell 5.1 (what a Windows laptop has) and PowerShell 7, whichever exist.
SHELLS = [name for name in ('powershell', 'pwsh') if shutil.which(name)]


@pytest.mark.skipif(not SHELLS, reason='needs PowerShell')
@pytest.mark.parametrize('shell', SHELLS)
def test_the_powershell_script_runs_the_check(buyer, github, shell):
    cmd = [shutil.which(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(PS1),
           '-Repo', str(buyer.repo), '-OutDir', str(buyer.out), '-Python', sys.executable,
           '-SkipInstall', '-SkipDemo', '-SkipGitHub', '-NoOpen']
    proc = _run(cmd, buyer.env, check=False)
    out = proc.stdout.decode('utf-8', 'replace') + proc.stderr.decode('utf-8', 'replace')
    assert proc.returncode == 0, out
    assert 'VERIFIED: 4 consecutive append-only proofs' in out
    report = buyer.report()
    assert report['next_check'] == ('powershell -ExecutionPolicy Bypass -File tools\\rf-buyer-check.ps1 '
                                    f'-Since {github.tip()}')

    github.append(_remove_proof)
    proc = _run(cmd + ['-Since', report['tip']], buyer.env, check=False)
    assert proc.returncode == 1, proc.stdout.decode('utf-8', 'replace')

    proc = _run(cmd[:-1] + ['-Since', 'not-a-commit'], buyer.env, check=False)
    assert proc.returncode == 2


# ------------------------------------------------------------- time-stamps ---
@pytest.fixture(scope='module')
def tsa_service(tmp_path_factory):
    """A local stand-in time-stamping authority, and a roots file that pins it."""
    tsa = tsa_stub.StubTSA(name='TSA A')
    url, stop = tsa_stub.serve(tsa_stub.tsa_handler(tsa))
    roots = tmp_path_factory.mktemp('tsa') / 'tsa-roots.pem'
    roots.write_bytes(tsa.roots_pem())
    yield tsa, url, roots
    stop()


def _days_ago(count: int) -> list[dt.datetime]:
    """One time per day, oldest first, ending yesterday at this time of day."""
    now = dt.datetime.now(dt.timezone.utc)
    return [now - dt.timedelta(days=count - index) for index in range(count)]


@pytest.fixture(scope='module')
def stamped(tmp_path_factory, tsa_service) -> Path:
    """Five daily anchors, each time-stamped by the authority minutes after it was signed."""
    tsa = tsa_service[0]
    node = Node(tmp_path_factory.mktemp('stamped-node'), tsa=tsa_service)
    try:
        for when in _days_ago(5):
            tsa.clock = lambda when=when: when + dt.timedelta(seconds=90)
            node.day(when)
    finally:
        tsa.clock = None
    return node.bare


@pytest.fixture
def stamped_github(stamped, tmp_path) -> Github:
    bare = tmp_path / 'github.git'
    shutil.copytree(stamped, bare)
    return Github(bare, _env())


def _stamp_check(buyer: Buyer, roots: Path, *args: str) -> subprocess.CompletedProcess:
    return buyer.check('--skip-demo', '--tsa-roots', str(roots), *args)


def _tokens(files: dict[str, bytes]) -> list[str]:
    return sorted(k for k in files if k.startswith('timestamps/'))


def test_independent_time_stamps_confirm_every_day_of_the_record(stamped_github, tsa_service, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0, proc.out
    assert ('VERIFIED: 4 consecutive append-only proofs verify (anchors #1 to #5, signed on 5 days, '
            'independently time-stamped on 5 days), hybrid Ed25519 + ML-DSA-65, no rewrites.') in proc.out
    assert buyer.status()['timestamps'] == 'pass'
    record = buyer.report()['record']
    assert record['timestamp_tokens'] == record['timestamped_pins'] == 5
    assert record['timestamped_on_time'] == 5 and record['timestamped_late'] == 0
    assert record['independent_days'] == record['days_covered'] == 5
    assert record['tsa_hosts'] == ['127.0.0.1']
    assert record['tsa_key_algorithms'] == {'127.0.0.1': 'RSA-2048'}
    assert '5 anchor time(s) independently confirmed' in proc.out
    assert record['posture'][-1] == {
        'evidence': 'Independent time-stamps (RFC 3161)', 'algorithms': 'RSA-2048 (127.0.0.1)',
        'quantum_safe': False,
        'note': 'A quantum computer could forge these tokens. Tokens published before one exists stay '
                'fixed in the branch history, which --since checks.'}
    assert 'classical, forgeable by a quantum computer: time-stamps (RSA-2048)' in proc.out
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'Independently time-stamped days' in page
    assert 'CLASSICAL' in page and 'RSA-2048 (127.0.0.1)' in page
    proc.out.encode('ascii')


def test_pq_only_counts_only_post_quantum_evidence(stamped_github, tsa_service, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--pq-only')
    assert proc.returncode == 0, proc.out
    report = buyer.report()
    assert report['verdict'] == 'VERIFIED' and report['pq_only'] is True
    assert buyer.status() == {'history': 'pass', 'pins': 'pass', 'proofs': 'pass', 'chain': 'pass',
                              'days': 'pass', 'timestamps': 'info', 'witnesses': 'info', 'posture': 'info'}
    checks = {c['name']: c for c in report['checks']}
    assert checks['timestamps']['summary'].startswith(
        'not counted (--pq-only: time-stamps rest on RSA-2048, which a quantum computer could forge): '
        '5 token(s) from 127.0.0.1 verify')
    assert checks['witnesses']['summary'].startswith(
        'not counted (--pq-only: witness cosignatures rest on Ed25519, which a quantum computer could '
        'forge): no witness-cosigned checkpoint published yet')
    assert report['headline'] == (
        '4 consecutive append-only proofs verify (anchors #1 to #5, signed on 5 days), hybrid Ed25519 + '
        'ML-DSA-65, no rewrites. Post-quantum evidence only (--pq-only): time-stamps and witness '
        'cosignatures are not counted.')
    assert report['next_check'].endswith(f'--since {stamped_github.tip()} --pq-only')
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'only the post-quantum evidence counted toward the verdict' in page
    proc.out.encode('ascii')


def test_pq_only_never_hides_a_failure(stamped_github, tsa_service, tmp_path):
    """A time-stamp that does not verify still fails the check with --pq-only."""
    def corrupt(files):
        name = _tokens(files)[0]
        blob = bytearray(files[name])
        blob[-10] ^= 1
        return {**files, name: bytes(blob)}
    stamped_github.rewrite(corrupt)
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--pq-only')
    assert proc.returncode == 1, proc.out
    assert buyer.status()['timestamps'] == 'fail' and buyer.report()['verdict'] == 'FAILED'


@pytest.mark.skipif(not SHELLS, reason='needs PowerShell')
@pytest.mark.parametrize('shell', SHELLS)
def test_the_powershell_script_passes_pq_only_on(stamped_github, tsa_service, tmp_path, shell):
    buyer = Buyer(tmp_path, stamped_github.bare)
    cmd = [shutil.which(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(PS1),
           '-Repo', str(buyer.repo), '-OutDir', str(buyer.out), '-Python', sys.executable,
           '-SkipInstall', '-SkipDemo', '-SkipGitHub', '-NoOpen', '-TsaRoots', str(tsa_service[2]), '-PqOnly']
    proc = _run(cmd, buyer.env, check=False)
    out = proc.stdout.decode('utf-8', 'replace') + proc.stderr.decode('utf-8', 'replace')
    assert proc.returncode == 0, out
    assert buyer.report()['pq_only'] is True and buyer.status()['timestamps'] == 'info'
    assert buyer.report()['next_check'].endswith(f'-Since {stamped_github.tip()} -PqOnly')


def test_a_backdated_record_is_exposed_by_its_time_stamps(tsa_service, tmp_path):
    """A node (or anyone with its keys) builds 'five days' of record in one sitting.

    Every proof verifies: the record is self-consistent. But no authority will sign a
    time in the past, so each token carries today's date, and the check says so.
    """
    node = Node(tmp_path / 'node', tsa=tsa_service)
    for when in _days_ago(5):
        node.day(when)
    buyer = Buyer(tmp_path, node.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0, proc.out  # append-only integrity holds; the dates do not
    assert 'signed on 5 days, independently time-stamped on 1 day)' in proc.out
    assert buyer.status()['timestamps'] == 'warn'
    assert 'no anchor was time-stamped within an hour of its signed time' in proc.out
    record = buyer.report()['record']
    assert record['timestamped_on_time'] == 0 and record['timestamped_late'] == 5
    assert record['independent_days'] == 1 and record['days_covered'] == 5


def test_a_gap_in_time_stamping_is_reported(tsa_service, tmp_path):
    """The authority is unreachable on day 3; day 4's run time-stamps anchors 3 and 4."""
    tsa = tsa_service[0]
    node = Node(tmp_path / 'node', tsa=tsa_service)
    try:
        for index, when in enumerate(_days_ago(4)):
            tsa.clock = lambda when=when: when + dt.timedelta(seconds=60)
            node.tsa = None if index == 2 else tsa_service
            node.day(when)
    finally:
        tsa.clock = None
    buyer = Buyer(tmp_path, node.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0, proc.out
    assert buyer.status()['timestamps'] == 'warn'
    assert 'anchor(s) #3 time-stamped up to 24.0 hours after their signed times' in proc.out
    record = buyer.report()['record']
    assert (record['timestamped_on_time'], record['timestamped_late']) == (3, 1)


def _change_token(files):
    name = _tokens(files)[1]
    return {**files, name: files[name][:-1] + bytes([files[name][-1] ^ 1])}


def _remove_token(files):
    return {k: v for k, v in files.items() if k != _tokens(files)[0]}


@pytest.mark.parametrize('change, message', [
    (_change_token, 'changes published time-stamp 00000002-127.0.0.1.tst'),
    (_remove_token, 'removes published time-stamp 00000001-127.0.0.1.tst'),
])
def test_a_published_time_stamp_is_never_changed_or_removed(stamped_github, tsa_service, tmp_path,
                                                            change, message):
    stamped_github.append(change)
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 1, proc.out
    assert message in proc.out
    assert buyer.status()['history'] == 'fail'


def _moved_token(files):
    """Anchor #4's genuine token, published as if it were a second token for anchor #5."""
    return {**files, 'timestamps/00000005-localhost.tst': files['timestamps/00000004-127.0.0.1.tst']}


def _foreign_token(files):
    other = tsa_stub.StubTSA(name='Unpinned')
    pins = [json.loads(line) for line in files['node-pins.jsonl'].decode().splitlines() if line]
    token = other.token(bytes.fromhex(pins[-1]['anchor_hash']))
    return {**files, 'timestamps/00000005-localhost.tst': token}


def _unpinned_token(files):
    return {**files, 'timestamps/00000009-127.0.0.1.tst': files['timestamps/00000004-127.0.0.1.tst']}


def _misnamed_token(files):
    return {**files, 'timestamps/latest.tst': files['timestamps/00000004-127.0.0.1.tst']}


@pytest.mark.parametrize('change, message', [
    (_moved_token, 'timestamps/00000005-localhost.tst does not verify: time-stamp is not over this digest'),
    (_foreign_token, 'does not verify: TSA certificate does not chain to a pinned TSA root'),
    (_unpinned_token, 'timestamps/00000009-127.0.0.1.tst: anchor 9 is not pinned'),
    (_misnamed_token, 'timestamps/latest.tst is not a time-stamp file name'),
])
def test_a_time_stamp_that_does_not_verify_fails_the_check(stamped_github, tsa_service, tmp_path,
                                                           change, message):
    stamped_github.append(change)
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 1, proc.out
    assert message in proc.out
    assert buyer.status()['timestamps'] == 'fail' and buyer.report()['verdict'] == 'FAILED'


def test_time_stamps_from_an_authority_the_buyer_does_not_pin_fail(stamped_github, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = buyer.check('--skip-demo')  # the default roots: DigiCert, Sectigo, GlobalSign, SSL.com
    assert proc.returncode == 1, proc.out
    assert 'does not chain to a pinned TSA root' in proc.out


def test_unreadable_tsa_roots_cannot_be_checked(buyer, tmp_path):
    (tmp_path / 'empty.pem').write_text('')
    proc = buyer.check('--skip-demo', '--tsa-roots', str(tmp_path / 'empty.pem'))
    assert proc.returncode == 2, proc.out
    assert 'cannot read the TSA roots' in proc.out


# ------------------------------------------------------------------ witnesses ---
@pytest.fixture(scope='module')
def witnessed(tmp_path_factory):
    """Four days of a node whose anchor log witnesses A and B cosign from the second day
    on; witness C exists but was never asked. -> (bare repository, vkeys of A, B, C)."""
    tmp = tmp_path_factory.mktemp('witnessed')
    node = Node(tmp / 'node')
    a, b = WitnessService(tmp / 'a', 'witness.test/a'), WitnessService(tmp / 'b', 'witness.test/b')
    c = WitnessService(tmp / 'c', 'witness.test/c')
    node.day()
    try:
        node.witness_with([a, b])
        for _ in range(3):
            node.day()
    finally:
        a.stop()
        b.stop()
    return node.bare, a.vkey, b.vkey, c.vkey


@pytest.fixture
def witnessed_github(witnessed, tmp_path) -> Github:
    bare = tmp_path / 'github.git'
    shutil.copytree(witnessed[0], bare)
    return Github(bare, _env())


def test_witness_cosignatures_hold_the_published_pins_to_one_history(witnessed, witnessed_github, tmp_path):
    _bare, a, b, c = witnessed
    files = witnessed_github.files(witnessed_github.tip())
    assert sorted(k for k in files if k.startswith('checkpoints/')) == [
        f'checkpoints/{size:08d}.{kind}' for size in (2, 3, 4) for kind in ('checkpoint', 'leaves')]
    buyer = Buyer(tmp_path, witnessed_github.bare)
    proc = buyer.check('--skip-demo', '--witness', a, '--witness', b)
    assert proc.returncode == 0, proc.out
    assert buyer.status()['witnesses'] == 'pass'
    record = buyer.report()['record']
    assert record['witnessed_size'] == 4 and record['witness_checkpoints'] == 3
    assert [item['name'] for item in record['witness_cosigners']] == ['witness.test/a', 'witness.test/b']
    assert record['witness_quorum'] == 2 and record['witness_unchecked'] == []
    assert 'Witnessed through anchor #4 by 2 witnesses you named.' in proc.out
    assert buyer.report()['next_check'].endswith(f'--witness {a} --witness {b}')
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'Witnessed anchors' in page

    # The buyer decides how many it needs; a witness that never cosigned counts for nothing.
    proc = buyer.check('--skip-demo', '--witness', a, '--witness', c, '--witness-quorum', '1')
    assert proc.returncode == 0, proc.out
    assert 'also cosigned by witnesses you did not name (not checked): witness.test/b' in proc.out
    proc = buyer.check('--skip-demo', '--witness', a, '--witness', c)
    assert proc.returncode == 1, proc.out
    assert buyer.status()['witnesses'] == 'fail'
    assert '1 of the required 2 trusted witnesses cosigned the checkpoint' in proc.out

    # Without witness keys nothing is relied on: the cosigners are only listed.
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 0, proc.out
    assert buyer.status()['witnesses'] == 'warn'
    assert 'cosigned by witness.test/a, witness.test/b, but those cosignatures were not checked' in proc.out


needs_mldsa44 = pytest.mark.skipif(
    importlib.util.find_spec('cryptography.hazmat.primitives.asymmetric.mldsa') is None,
    reason='cryptography build lacks ML-DSA')


@pytest.fixture(scope='module')
def pq_witnessed(tmp_path_factory):
    """Three days of a node witnessed by D, which has an ML-DSA-44 and an Ed25519 key, and by
    E, which has only Ed25519. -> (bare repository, D's Ed25519 vkey, D's ML-DSA-44 vkey, E's vkey)."""
    if importlib.util.find_spec('cryptography.hazmat.primitives.asymmetric.mldsa') is None:
        pytest.skip('cryptography build lacks ML-DSA')
    tmp = tmp_path_factory.mktemp('pq-witnessed')
    node = Node(tmp / 'node')
    d = WitnessService(tmp / 'd', 'witness.test/d', (0x04, 0x06))
    e = WitnessService(tmp / 'e', 'witness.test/e')
    node.day()
    try:
        node.witness_with([d, e])
        for _ in range(2):
            node.day()
    finally:
        d.stop()
        e.stop()
    d_ed, d_pq = d.vkey.split('\n')
    return node.bare, d_ed, d_pq, e.vkey


@needs_mldsa44
def test_pq_only_counts_ml_dsa_44_witness_cosignatures(pq_witnessed, tmp_path):
    bare, d_ed, d_pq, e = pq_witnessed
    github = tmp_path / 'github.git'
    shutil.copytree(bare, github)
    buyer = Buyer(tmp_path, github)
    # Both of D's keys and E's: two witnesses, both cosigned; D also post-quantum.
    proc = buyer.check('--skip-demo', '--witness', d_ed, '--witness', d_pq, '--witness', e)
    assert proc.returncode == 0, proc.out
    record = buyer.report()['record']
    assert record['witness_quorum'] == 2 and record['witness_pq_cosigners'] == 1
    assert [(c['name'], c['algorithms'], c['post_quantum']) for c in record['witness_cosigners']] == [
        ('witness.test/d', ['Ed25519', 'ML-DSA-44'], True), ('witness.test/e', ['Ed25519'], False)]
    assert not record['witness_pq_quorum_met']
    # --pq-only with a quorum of 2: only D cosigned post-quantum, so witnesses are not counted.
    proc = buyer.check('--skip-demo', '--pq-only', '--witness', d_ed, '--witness', d_pq, '--witness', e)
    assert proc.returncode == 0, proc.out
    checks = {c['name']: c for c in buyer.report()['checks']}
    assert checks['witnesses']['status'] == 'info'
    assert checks['witnesses']['summary'].startswith('not counted (--pq-only: witness cosignatures rest on Ed25519')
    # --pq-only with D's ML-DSA-44 key alone: the witness check counts, and the posture says so.
    proc = buyer.check('--skip-demo', '--pq-only', '--witness', d_pq)
    assert proc.returncode == 0, proc.out
    report = buyer.report()
    checks = {c['name']: c for c in report['checks']}
    assert checks['witnesses']['status'] == 'pass'
    assert checks['witnesses']['summary'].startswith('counted (--pq-only: 1 witness(es) you named cosigned '
                                                     'with ML-DSA-44')
    assert report['record']['witness_pq_quorum_met']
    witness_row = next(row for row in report['record']['posture'] if row['evidence'].startswith('Anchor-log'))
    assert witness_row['quantum_safe'] and 'ML-DSA-44 (C2SP signed note, subtree/v1)' in witness_row['algorithms']
    assert 'with ML-DSA-44 cosignatures. Post-quantum evidence only (--pq-only): time-stamps are not counted.' \
        in report['headline']
    # A witness named only by its Ed25519 key never counts under --pq-only.
    proc = buyer.check('--skip-demo', '--pq-only', '--witness', d_ed)
    assert proc.returncode == 0, proc.out
    assert {c['name']: c['status'] for c in buyer.report()['checks']}['witnesses'] == 'info'
    # The quorum counts witnesses, not keys.
    proc = buyer.check('--skip-demo', '--witness', d_ed, '--witness', d_pq, '--witness-quorum', '2')
    assert proc.returncode == 2 and 'number of witnesses named' in proc.out


def _in_checkpoints(name: str, change):
    """Apply change(files) to every commit that has checkpoints/<name>."""
    def apply(files):
        return change(dict(files)) if f'checkpoints/{name}' in files else files
    return apply


def _split_view(files):
    # The witnesses cosigned a history whose anchor 3 is not the anchor pinned here.
    files['checkpoints/00000003.leaves'] = b'3 ' + b'e' * 64 + b'\n'
    return files


def _bent_root(files):
    text, _, signatures = files['checkpoints/00000004.checkpoint'].partition(b'\n\n')
    origin, size, _root = text.split(b'\n')
    files['checkpoints/00000004.checkpoint'] = (b'\n'.join([origin, size, b'A' * 43 + b'=']) + b'\n\n'
                                               + signatures)
    return files


def _forged_cosignature(files):
    note = files['checkpoints/00000004.checkpoint']
    head, marker, rest = note.partition('\u2014 witness.test/a '.encode())
    line, newline, tail = rest.partition(b'\n')
    raw = bytearray(__import__('base64').b64decode(line))
    raw[-1] ^= 1
    files['checkpoints/00000004.checkpoint'] = (head + marker + __import__('base64').b64encode(bytes(raw))
                                               + newline + tail)
    return files


def _drop_leaves(files):
    del files['checkpoints/00000003.leaves']
    return files


def _misnamed(files):
    # A file named for anchor 5 holding the checkpoint of anchors 1..4.
    files['checkpoints/00000005.checkpoint'] = files['checkpoints/00000004.checkpoint']
    files['checkpoints/00000005.leaves'] = b'5 ' + b'd' * 64 + b'\n'
    return files


def _gap(files):
    files['checkpoints/00000004.leaves'] = files['checkpoints/00000004.leaves'].replace(b'4 ', b'5 ', 1)
    return files


@pytest.mark.parametrize('name, change, message', [
    ('00000003.leaves', _split_view, 'pin(s) #3 disagree with the anchor log the witnesses cosigned'),
    ('00000004.checkpoint', _bent_root, 'the checkpoint root does not match anchors 1..4'),
    ('00000004.checkpoint', _forged_cosignature,
     'a cosignature by trusted witness witness.test/a does not verify'),
    ('00000003.leaves', _drop_leaves, 'checkpoints/00000003.leaves is missing'),
    ('00000004.checkpoint', _misnamed, 'checkpoints/00000005.checkpoint covers 4 anchors, not 5'),
    ('00000004.leaves', _gap, 'checkpoints/00000004.leaves lists anchor 5 where anchor 4 belongs'),
])
def test_a_rewritten_history_with_forged_checkpoints_fails_the_witness_check(
        witnessed, witnessed_github, tmp_path, name, change, message):
    witnessed_github.rewrite(_in_checkpoints(name, change))
    buyer = Buyer(tmp_path, witnessed_github.bare)
    proc = buyer.check('--skip-demo', '--witness', witnessed[1])
    assert proc.returncode == 1, proc.out
    assert message in proc.out
    status = buyer.status()
    assert status['history'] == 'pass' and status['witnesses'] == 'fail', proc.out


def test_a_commit_that_changes_a_published_checkpoint_fails_the_history_check(witnessed, witnessed_github,
                                                                               tmp_path):
    witnessed_github.append(_bent_root)
    buyer = Buyer(tmp_path, witnessed_github.bare)
    proc = buyer.check('--skip-demo', '--witness', witnessed[1])
    assert proc.returncode == 1, proc.out
    assert 'changes published checkpoint file 00000004.checkpoint' in proc.out


def test_asking_for_witnesses_where_none_cosigned_fails(buyer, witnessed):
    proc = buyer.check('--skip-demo', '--witness', witnessed[3])
    assert proc.returncode == 1, proc.out
    assert buyer.status()['witnesses'] == 'fail'
    assert 'no witness-cosigned checkpoint is published' in proc.out


@pytest.mark.parametrize('args, message', [
    (['--witness', 'witness.test/x+00000000+AAAA'], '--witness: '),
    (['--witness-quorum', '1'], '--witness-quorum must be between 1 and the number of witnesses named'),
])
def test_bad_witness_options_are_usage_errors(buyer, witnessed, args, message):
    proc = buyer.check('--skip-demo', *args)
    assert proc.returncode == 2, proc.out
    assert message in proc.out


@pytest.mark.skipif(not SHELLS, reason='needs PowerShell')
@pytest.mark.parametrize('shell', SHELLS)
def test_the_powershell_script_passes_the_witnesses_on(witnessed, witnessed_github, tmp_path, shell):
    _bare, a, b, c = witnessed
    buyer = Buyer(tmp_path, witnessed_github.bare)
    cmd = [shutil.which(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(PS1),
           '-Repo', str(buyer.repo), '-OutDir', str(buyer.out), '-Python', sys.executable,
           '-SkipInstall', '-SkipDemo', '-SkipGitHub', '-NoOpen']
    proc = _run(cmd + ['-Witness', f'{a},{b}'], buyer.env, check=False)
    out = proc.stdout.decode('utf-8', 'replace') + proc.stderr.decode('utf-8', 'replace')
    assert proc.returncode == 0, out
    assert 'Witnessed through anchor #4 by 2 witnesses you named.' in out
    assert buyer.report()['next_check'] == ('powershell -ExecutionPolicy Bypass -File tools\\rf-buyer-check.ps1 '
                                            f'-Since {witnessed_github.tip()} -Witness {a},{b}')
    proc = _run(cmd + ['-Witness', f'{a},{c}'], buyer.env, check=False)
    assert proc.returncode == 1, proc.stdout.decode('utf-8', 'replace')
    proc = _run(cmd + ['-Witness', f'{a},{c}', '-WitnessQuorum', '1'], buyer.env, check=False)
    assert proc.returncode == 0, proc.stdout.decode('utf-8', 'replace')
    assert buyer.report()['next_check'].endswith(f'-Witness {a},{c} -WitnessQuorum 1')


# --------------------------------------------------------------- freshness ---
def _signed_at(buyer: Buyer) -> dt.datetime:
    """The newest signed anchor's time, as the report gives it."""
    stamp = buyer.report()['record']['newest_anchor_signed_at']
    return dt.datetime.strptime(stamp, '%Y-%m-%d %H:%M:%SZ').replace(tzinfo=dt.timezone.utc)


def _at(when: dt.datetime) -> str:
    return when.strftime('%Y-%m-%dT%H:%M:%SZ')


def test_a_record_kept_up_daily_is_fresh(stamped_github, tsa_service, tmp_path):
    """The newest anchor was signed, and time-stamped 90 s later, a day ago."""
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--max-age-hours', '36')
    assert proc.returncode == 0, proc.out
    assert buyer.status()['fresh'] == 'pass'
    report = buyer.report()
    record = report['record']
    assert record['newest_anchor'] == record['newest_stamped_anchor'] == 5
    assert record['newest_stamped_at'] >= record['newest_anchor_signed_at']
    assert report['next_check'].endswith(f'--since {stamped_github.tip()} --max-age-hours 36')

    signed = _signed_at(buyer)
    proc = _stamp_check(buyer, tsa_service[2], '--max-age-hours', '36', '--now', _at(signed + dt.timedelta(hours=30)))
    assert proc.returncode == 0, proc.out
    assert ('the newest signed anchor (#5) is 30.0 hours old; an independent authority time-stamped '
            'anchor #5 30.0 hours ago; both within 36 hours') in proc.out
    proc.out.encode('ascii')


def test_a_record_the_node_stopped_publishing_is_out_of_date(stamped_github, tsa_service, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    assert _stamp_check(buyer, tsa_service[2]).returncode == 0
    signed = _signed_at(buyer)
    proc = _stamp_check(buyer, tsa_service[2], '--max-age-hours', '36', '--now', _at(signed + dt.timedelta(hours=40)))
    assert proc.returncode == 1, proc.out
    report = buyer.report()
    assert report['verdict'] == 'FAILED'
    assert buyer.status() == {'history': 'pass', 'pins': 'pass', 'proofs': 'pass', 'chain': 'pass',
                              'days': 'pass', 'timestamps': 'pass', 'witnesses': 'warn', 'fresh': 'fail',
                              'posture': 'info'}
    since = _utc_text(signed)
    assert report['headline'] == (
        'The published record verifies, but it is out of date: the newest signed anchor (#5) is 40.0 '
        f'hours old, more than 36 hours: the node has published no new anchor since {since}.')
    assert ('no new anchor was time-stamped by an independent authority in the last 36 hours: the newest '
            'time-stamped anchor (#5) was time-stamped 40.0 hours ago') in proc.out
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'out of date' in page and 'does not verify' not in page


def _utc_text(when: dt.datetime) -> str:
    return when.strftime('%Y-%m-%d %H:%M:%SZ')


def test_a_node_whose_time_stamping_stopped_is_out_of_date(tsa_service, tmp_path):
    """The node keeps anchoring every day, but its last two days have no time-stamp.

    Its own signed times look current; only the authorities' times show that nobody
    independent has seen a new anchor for three days.
    """
    tsa = tsa_service[0]
    node = Node(tmp_path / 'node', tsa=tsa_service)
    try:
        for index, when in enumerate(_days_ago(4)):
            tsa.clock = lambda when=when: when + dt.timedelta(seconds=60)
            node.tsa = tsa_service if index < 2 else None
            node.day(when)
    finally:
        tsa.clock = None
    buyer = Buyer(tmp_path, node.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--max-age-hours', '36')
    assert proc.returncode == 1, proc.out
    assert buyer.status()['fresh'] == 'fail'
    record = buyer.report()['record']
    assert (record['newest_anchor'], record['newest_stamped_anchor']) == (4, 2)
    assert buyer.report()['headline'] == (
        'The published record verifies, but it is out of date: no new anchor was time-stamped by an '
        'independent authority in the last 36 hours: the newest time-stamped anchor (#2) was '
        'time-stamped 3.0 days ago.')


def test_without_time_stamps_freshness_rests_on_the_node_clock(buyer):
    proc = buyer.check('--skip-demo', '--max-age-hours', '36')
    assert proc.returncode == 0, proc.out
    assert buyer.status()['fresh'] == 'warn'
    assert 'how recent the record is rests on the node\'s clock alone' in proc.out
    record = buyer.report()['record']
    assert record['newest_anchor'] == 5 and 'newest_stamped_anchor' not in record


def test_a_signed_time_ahead_of_this_computer_is_flagged(stamped_github, tsa_service, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    assert _stamp_check(buyer, tsa_service[2]).returncode == 0
    signed = _signed_at(buyer)
    proc = _stamp_check(buyer, tsa_service[2], '--max-age-hours', '36', '--now', _at(signed - dt.timedelta(hours=2)))
    assert proc.returncode == 0, proc.out
    assert buyer.status()['fresh'] == 'warn'
    assert 'the newest signed anchor (#5) claims a time 2.0 hours in the future' in proc.out


def test_freshness_needs_a_verified_anchor(tmp_path):
    node = Node(tmp_path / 'node', pq=False)
    for _ in range(2):
        node.day()
    buyer = Buyer(tmp_path, node.bare)
    proc = buyer.check('--skip-demo', '--max-age-hours', '36')
    assert proc.returncode == 1, proc.out
    assert buyer.report()['verdict'] == 'NOTHING TO VERIFY YET'
    assert buyer.status()['fresh'] == 'none'
    assert 'out of date' not in proc.out


@pytest.mark.parametrize('args, message', [
    (['--max-age-hours', '0'], '--max-age-hours takes a number of hours above 0'),
    (['--max-age-hours', '-1'], '--max-age-hours takes a number of hours above 0'),
    (['--max-age-hours', 'nan'], '--max-age-hours takes a number of hours above 0'),
    (['--max-age-hours', 'inf'], '--max-age-hours takes a number of hours above 0'),
    (['--max-age-hours', '100001'], 'at most 100000'),
    (['--max-age-hours', 'soon'], 'argument --max-age-hours: invalid float value'),
    (['--max-age-hours', '36', '--now', 'tomorrow'], '--now takes an ISO 8601 time'),
])
def test_bad_freshness_options_are_usage_errors(buyer, args, message):
    proc = buyer.check('--skip-demo', *args)
    assert proc.returncode == 2, proc.out
    assert message in proc.out


@pytest.mark.skipif(not SHELLS, reason='needs PowerShell')
@pytest.mark.parametrize('shell', SHELLS)
def test_the_powershell_script_passes_the_age_limit_on(stamped_github, tsa_service, tmp_path, shell):
    buyer = Buyer(tmp_path, stamped_github.bare)
    cmd = [shutil.which(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(PS1),
           '-Repo', str(buyer.repo), '-OutDir', str(buyer.out), '-Python', sys.executable,
           '-SkipInstall', '-SkipDemo', '-SkipGitHub', '-NoOpen', '-TsaRoots', str(tsa_service[2])]
    proc = _run(cmd + ['-MaxAgeHours', '36'], buyer.env, check=False)
    out = proc.stdout.decode('utf-8', 'replace') + proc.stderr.decode('utf-8', 'replace')
    assert proc.returncode == 0, out
    assert buyer.status()['fresh'] == 'pass'
    assert buyer.report()['next_check'].endswith('-MaxAgeHours 36')
    proc = _run(cmd + ['-MaxAgeHours', '1.5'], buyer.env, check=False)  # the newest anchor is a day old
    assert proc.returncode == 1, proc.stdout.decode('utf-8', 'replace')
    assert buyer.status()['fresh'] == 'fail'
    assert buyer.report()['next_check'].endswith('-MaxAgeHours 1.5')


# ------------------------------------------------------- kit replacements ---
# tools/rf_rotate_keys.py with the node's clock set to argv[1], as PIN_AT does for pins.
ROTATE_AT = """
import runpy, sys
sys.path.insert(0, '.')
from core import rf_core
when = sys.argv.pop(1)
rf_core._utc_now = lambda: when
sys.argv[0] = 'tools/rf_rotate_keys.py'
runpy.run_path('tools/rf_rotate_keys.py', run_name='__main__')
"""

LOST_KIT = 'replaced the committed next keys (a lost kit)'
NOT_KNOWN = ("It is not in --known-kit-replacements: if the owner did not make it, whoever did holds "
             "the node's keys")


def _rotate(node: Node, when: dt.datetime | None, *args: str) -> dict:
    """tools/rf_rotate_keys.py on the node; `when` is the time its clock claims."""
    tool = ['--data-dir', str(node.data), *args]
    if when is None:
        proc = node.python('tools/rf_rotate_keys.py', *tool)
    else:
        proc = node.python('-c', ROTATE_AT, _iso(when), *tool)
    return json.loads(proc.stdout)


def _kits(buyer: Buyer) -> dict:
    return next(c for c in buyer.report()['checks'] if c['name'] == 'kits')


def test_without_kit_replacements_the_kits_check_passes_when_asked(buyer):
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 0, proc.out
    assert 'kits' not in buyer.status()  # nothing to report, and nothing was asked
    proc = buyer.check('--skip-demo', '--known-kit-replacements', 'none')
    assert proc.returncode == 0, proc.out
    assert _kits(buyer) == {
        'name': 'kits', 'status': 'pass', 'details': [],
        'summary': 'no lost-kit replacement: every rotation is controlled by the next keys committed '
                   'in advance'}
    assert buyer.report()['next_check'].endswith(' --known-kit-replacements none')
    proc = buyer.check('--skip-demo', '--known-kit-replacements', '9, 4')
    assert proc.returncode == 0, proc.out
    assert _kits(buyer)['status'] == 'pass'
    assert _kits(buyer)['summary'].endswith(
        '; --known-kit-replacements names anchor(s) #4, #9, which no verified proof shows')
    assert buyer.report()['next_check'].endswith(' --known-kit-replacements 4,9')


def test_a_lost_kit_replaced_after_its_wait_verifies_and_must_be_named(tmp_path):
    """The owner's path: a suite v5 node loses the kit its next keys are committed to,
    replaces it with a suite v6 kit (anchor 3), waits out the 14 days and upgrades with
    the new kit (anchor 6). All of it a month ago, so the wait is over by now."""
    start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)

    def day(count: int) -> dt.datetime:
        return start + dt.timedelta(days=count)

    node = Node(tmp_path / 'node')
    node.day(day(0))
    _rotate(node, None, 'prepare', '--kit', str(tmp_path / 'kit-a'))
    node.day(day(1))  # anchor 2 commits to kit A
    shutil.rmtree(tmp_path / 'kit-a')  # and kit A is lost
    made = _rotate(node, day(2), 'replace-lost-kit', '--new-kit', str(tmp_path / 'kit-b'), '--suite', 'v6')
    assert made['seq'] == 3 and made['effective_at'] == _iso(day(16))
    node.day(day(3))  # anchor 4 restates the replacement
    node.day(day(17))  # anchor 5: the replacement is in effect
    _rotate(node, day(18), 'upgrade', '--kit', str(tmp_path / 'kit-b'), '--new-kit', str(tmp_path / 'kit-c'))
    node.day(day(19))  # anchor 7
    buyer = Buyer(tmp_path, node.bare)
    effective = _utc_text(day(16))

    proc = buyer.check('--skip-demo')
    assert proc.returncode == 0, proc.out
    report = buyer.report()
    assert report['verdict'] == 'VERIFIED'
    assert _kits(buyer) == {'name': 'kits', 'status': 'info',
                            'summary': '1 lost-kit replacement(s) at anchor(s) #3',
                            'details': [f'anchor #3 {LOST_KIT}: in effect since {effective}']}
    record = report['record']
    assert record['kit_replacements'] == [{
        'seq': 3, 'replaces': made['replaces'], 'next_key_digest': made['next_key_digest'],
        'effective_at': made['effective_at'], 'status': 'effective'}]
    assert record['key_rotation_anchors'] == [6]
    assert record['signature_suites'] == [
        {'first_anchor': 1, 'last_anchor': 5, 'suite': 'Ed25519 + ML-DSA-65'},
        {'first_anchor': 7, 'last_anchor': 7, 'suite': 'Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s'}]
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'lost-kit replacement' in page
    proc.out.encode('ascii')

    # The record check names the replacements the owner made; any other one fails.
    proc = buyer.check('--skip-demo', '--known-kit-replacements', 'none')
    assert proc.returncode == 1, proc.out
    assert buyer.report()['verdict'] == 'FAILED' and _kits(buyer)['status'] == 'fail'
    assert _kits(buyer)['summary'] == f'anchor #3 {LOST_KIT}: in effect since {effective}. {NOT_KNOWN}'
    proc = buyer.check('--skip-demo', '--known-kit-replacements', '3')
    assert proc.returncode == 0, proc.out
    assert _kits(buyer)['status'] == 'pass'
    assert _kits(buyer)['summary'] == ('1 lost-kit replacement(s) at anchor(s) #3, each named in '
                                       '--known-kit-replacements')
    assert buyer.report()['next_check'].endswith(' --known-kit-replacements 3')


def test_a_pending_kit_replacement_warns_and_the_kit_found_in_time_voids_it(tsa_service, tmp_path):
    """Made now and time-stamped at once: nothing suggests backdating, but until it takes
    effect the buyer is told that the original kit can still rotate past it."""
    node = Node(tmp_path / 'node', tsa=tsa_service)
    node.day()
    _rotate(node, None, 'prepare', '--kit', str(tmp_path / 'kit-a'))
    node.day()  # anchor 2 commits to kit A
    shutil.move(str(tmp_path / 'kit-a'), str(tmp_path / 'drawer'))  # kit A is mislaid
    made = _rotate(node, None, 'replace-lost-kit', '--new-kit', str(tmp_path / 'kit-b'))
    assert made['seq'] == 3
    node.day()  # anchor 4 restates the replacement, and is time-stamped at once
    buyer = Buyer(tmp_path, node.bare)
    until = _utc_text(dt.datetime.fromisoformat(made['effective_at'].replace('Z', '+00:00')))
    pending = (f'anchor #3 {LOST_KIT}: pending until {until}; until then the kit committed before it '
               'can still rotate the keys, which voids it')

    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0, proc.out
    assert buyer.report()['verdict'] == 'VERIFIED'
    assert _kits(buyer) == {'name': 'kits', 'status': 'warn', 'details': [pending],
                            'summary': '1 lost-kit replacement(s) at anchor(s) #3, 1 pending'}
    assert buyer.report()['record']['kit_replacements'][0]['status'] == 'pending'
    proc = _stamp_check(buyer, tsa_service[2], '--known-kit-replacements', 'none')
    assert proc.returncode == 1, proc.out
    assert _kits(buyer)['summary'] == (f'{pending}. {NOT_KNOWN}, and the owner can rotate with the '
                                       f'original kit until {until}')
    proc = _stamp_check(buyer, tsa_service[2], '--known-kit-replacements', '3')
    assert proc.returncode == 0, proc.out
    assert _kits(buyer)['status'] == 'pass'

    # The kit turns up before the wait is over: rotating with it voids the replacement.
    _rotate(node, None, 'rotate', '--kit', str(tmp_path / 'drawer'), '--new-kit', str(tmp_path / 'kit-c'))
    node.day()  # anchor 6
    proc = _stamp_check(buyer, tsa_service[2], '--known-kit-replacements', '3')
    assert proc.returncode == 0, proc.out
    assert _kits(buyer)['status'] == 'pass'
    assert _kits(buyer)['details'] == [
        f'anchor #3 {LOST_KIT}: void: the rotation at anchor #5 used the kit committed before it']
    assert buyer.report()['record']['kit_replacements'][0]['status'] == 'void'
    assert buyer.report()['record']['key_rotation_anchors'] == [5]


@pytest.mark.parametrize('claimed, gap', [(20, 'only after it took effect'),
                                          (10, 'only 4.0 days before it took effect')])
def test_a_kit_replacement_backdated_into_an_offline_gap_is_exposed_by_time_stamps(
        tsa_service, tmp_path, claimed, gap):
    """The node went quiet, and whoever stole its keys signs a replacement dated back into
    the gap to cut the wait short. Every proof verifies, and every pinned anchor was
    time-stamped on time; but the first time-stamp after the replacement is weeks after
    its signed time."""
    tsa = tsa_service[0]
    now = dt.datetime.now(dt.timezone.utc)
    node = Node(tmp_path / 'node', tsa=tsa_service)
    try:
        for index, when in enumerate((now - dt.timedelta(days=28), now - dt.timedelta(days=27))):
            tsa.clock = lambda when=when: when + dt.timedelta(seconds=90)
            node.day(when)  # anchor 2 commits to kit A
            if index == 0:
                _rotate(node, None, 'prepare', '--kit', str(tmp_path / 'kit-a'))
    finally:
        tsa.clock = None
    _rotate(node, now - dt.timedelta(days=claimed), 'replace-lost-kit', '--new-kit', str(tmp_path / 'kit-b'))
    node.day()  # anchor 4, time-stamped now
    buyer = Buyer(tmp_path, node.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--known-kit-replacements', '3')
    assert proc.returncode == 0, proc.out
    assert buyer.report()['verdict'] == 'VERIFIED'
    kits = _kits(buyer)
    assert kits['status'] == 'warn'  # even though the owner named it
    assert buyer.status()['timestamps'] == 'pass'  # each pin was time-stamped when it was signed
    assert kits['details'][0].startswith('an independent time-stamp confirms the replacement at anchor #3 '
                                         'existed by ')
    assert kits['details'][0].endswith(f', {gap}: its signed time, and so its waiting period, may be '
                                       'backdated')


@pytest.mark.parametrize('value', ['', '0', '03', '3;4', 'none,3', '-1', 'three'])
def test_bad_known_kit_replacements_are_usage_errors(buyer, value):
    proc = buyer.check('--skip-demo', '--known-kit-replacements', value)
    assert proc.returncode == 2, proc.out
    assert '--known-kit-replacements takes anchor numbers separated by commas, or none' in proc.out


@pytest.mark.skipif(not SHELLS, reason='needs PowerShell')
@pytest.mark.parametrize('shell', SHELLS)
def test_the_powershell_script_passes_the_known_kit_replacements_on(buyer, shell):
    cmd = [shutil.which(shell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(PS1),
           '-Repo', str(buyer.repo), '-OutDir', str(buyer.out), '-Python', sys.executable,
           '-SkipInstall', '-SkipDemo', '-SkipGitHub', '-NoOpen', '-KnownKitReplacements', 'none']
    proc = _run(cmd, buyer.env, check=False)
    out = proc.stdout.decode('utf-8', 'replace') + proc.stderr.decode('utf-8', 'replace')
    assert proc.returncode == 0, out
    assert buyer.status()['kits'] == 'pass'
    assert buyer.report()['next_check'].endswith('-KnownKitReplacements none')


# ---------------------------------------------- revocation evidence (OCSP, CRL) ---
def _with_evidence(github: Github, evidence: dict[str, bytes], message: str = 'revocation') -> str:
    """Append a commit that adds revocation/NAME files to the branch tip."""
    tip = github.tip()
    files = github.files(tip)
    files.update({f'revocation/{name}': data for name, data in evidence.items()})
    github.set_tip(github.commit(files, [tip], f'{message}\n'))
    return github.tip()


def _token_names(github: Github) -> list[str]:
    return [name[len('timestamps/'):] for name in _tokens(github.files(github.tip()))]


def test_published_revocation_evidence_is_checked_and_counted(stamped_github, tsa_service, tmp_path):
    tsa = tsa_service[0]
    names = _token_names(stamped_github)
    newest = names[-2:]
    _with_evidence(stamped_github, {name[:-4] + '.ocsp': tsa.ocsp() for name in newest})
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0, proc.out
    assert buyer.status()['timestamps'] == 'pass' and buyer.status()['history'] == 'pass'
    record = buyer.report()['record']
    assert record['revocation_evidence'] == record['revocation_good'] == 2
    assert record['revocation_missing'] == 3 and record['timestamped_pins'] == 5
    assert '5 anchor time(s) independently confirmed; 2 with revocation evidence' in proc.out
    assert '2 token(s) carry OCSP evidence that the authority\'s certificate was good when it signed' in proc.out
    assert '3 token(s) from before revocation evidence was captured carry none' in proc.out
    assert 'revocation evidence or checkpoint changed or removed' in proc.out


def test_a_record_without_any_evidence_still_passes_and_says_so(stamped_github, tsa_service, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0 and buyer.status()['timestamps'] == 'pass', proc.out
    assert 'no revocation evidence published yet' in proc.out
    assert buyer.report()['record']['revocation_evidence'] == 0


@pytest.mark.parametrize(('evidence', 'expected'), [
    ({'00000005-127.0.0.1.ocsp': 'unknown'}, 'does not know the TSA certificate'),
    ({'00000005-127.0.0.1.ocsp': 'garbage'}, 'revocation/00000005-127.0.0.1.ocsp does not show'),
    ({'00000009-127.0.0.1.ocsp': 'good'}, 'has no published time-stamp 00000009-127.0.0.1.tst'),
    ({'00000005-127.0.0.1.pem': 'good'}, 'is not a revocation evidence file name'),
    ({'00000005-127.0.0.1.ocsp': 'good', '00000005-127.0.0.1.crl': 'crl'}, 'already has revocation evidence'),
])
def test_evidence_that_does_not_hold_fails_the_check(stamped_github, tsa_service, tmp_path, evidence, expected):
    tsa = tsa_service[0]
    make = {'good': tsa.ocsp, 'unknown': lambda: tsa.ocsp(status='unknown'), 'crl': tsa.crl,
            'garbage': lambda: b'\x30\x03\x02\x01\x00'}
    _with_evidence(stamped_github, {name: make[kind]() for name, kind in evidence.items()})
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 1, proc.out
    assert buyer.status()['timestamps'] == 'fail' and expected in proc.out


def test_changing_published_evidence_is_a_rewrite(stamped_github, tsa_service, tmp_path):
    tsa = tsa_service[0]
    _with_evidence(stamped_github, {'00000005-127.0.0.1.ocsp': tsa.ocsp()})
    _with_evidence(stamped_github, {'00000005-127.0.0.1.ocsp': tsa.ocsp()}, 'swap')  # a new response
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 1 and buyer.status()['history'] == 'fail', proc.out
    assert 'changes published revocation evidence 00000005-127.0.0.1.ocsp' in proc.out


def test_a_certificate_revoked_later_for_key_compromise_does_not_count(stamped_github, tsa_service, tmp_path):
    from cryptography import x509
    tsa = tsa_service[0]
    later = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    _with_evidence(stamped_github, {
        '00000004-127.0.0.1.ocsp': tsa.ocsp(status='revoked', revoked_at=later,
                                            reason=x509.ReasonFlags.superseded),
        '00000005-127.0.0.1.ocsp': tsa.ocsp(status='revoked', revoked_at=later,
                                            reason=x509.ReasonFlags.key_compromise)})
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2])
    assert proc.returncode == 0 and buyer.status()['timestamps'] == 'warn', proc.out
    record = buyer.report()['record']
    assert record['timestamped_pins'] == 4 and record['revocation_revoked_after'] == 2
    assert 'revoked for a key compromise and do not count: 00000005-127.0.0.1.tst' in proc.out
    assert 'the certificate behind 00000004-127.0.0.1.tst was revoked after it signed (superseded' in proc.out


def test_require_revocation_evidence_counts_only_tokens_that_have_it(stamped_github, tsa_service, tmp_path):
    tsa = tsa_service[0]
    _with_evidence(stamped_github, {'00000005-127.0.0.1.ocsp': tsa.ocsp()})
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--require-revocation-evidence')
    assert proc.returncode == 0, proc.out
    report = buyer.report()
    assert report['record']['timestamped_pins'] == 1 and report['require_revocation_evidence'] is True
    assert '4 token(s) without revocation evidence are not counted' in proc.out
    assert report['next_check'].endswith('--require-revocation-evidence')


def test_require_revocation_evidence_with_none_published(stamped_github, tsa_service, tmp_path):
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--require-revocation-evidence')
    assert proc.returncode == 1 and buyer.status()['timestamps'] == 'fail', proc.out
    assert 'none counts: --require-revocation-evidence' in proc.out


def test_tokens_that_never_got_evidence_once_capture_began_are_a_warning(stamped_github, tsa_service, tmp_path):
    tsa = tsa_service[0]
    _with_evidence(stamped_github, {'00000003-127.0.0.1.ocsp': tsa.ocsp()})
    later = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=15)).isoformat()
    buyer = Buyer(tmp_path, stamped_github.bare)
    proc = _stamp_check(buyer, tsa_service[2], '--now', later)
    assert buyer.status()['timestamps'] == 'warn', proc.out
    assert ('2 token(s) made since the node began capturing revocation evidence never got any: '
            '00000004-127.0.0.1.tst, 00000005-127.0.0.1.tst') in proc.out
    soon = Buyer(tmp_path / 'soon', stamped_github.bare)
    proc = _stamp_check(soon, tsa_service[2], '--now', (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)).isoformat())
    assert '2 recent token(s) have no revocation evidence yet; the node looks for it for 14 days' in proc.out
    assert 'LOOK_BACK = dt.timedelta(days=14)\n' in (ROOT / 'tools' / 'rf_timestamp_anchor.py').read_text(encoding='utf-8')
