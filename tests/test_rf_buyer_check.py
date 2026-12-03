"""tools/rf_buyer_check.py and tools/rf-buyer-check.ps1 against a published record.

A hybrid-signing node publishes to a local stand-in for GitHub the way rf-daily does
(one anchor, pin and append-only proof a day, fast-forward commits of README.md,
node-pins.jsonl and proofs/). Pure Python and git, so this also runs on Windows.
An attacker with full control of the repository then rewrites or appends to the
branch; every tampering must fail the check, and a rewrite that is consistent on its
own must be caught by --since.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools' / 'rf_buyer_check.py'
PS1 = ROOT / 'tools' / 'rf-buyer-check.ps1'
BRANCH = 'rf-node-pins'
pytestmark = pytest.mark.skipif(shutil.which('git') is None, reason='needs git')

CREDENTIAL_VARS = ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GITHUB_TOKEN', 'GH_TOKEN',
                   'AWS_SECRET_ACCESS_KEY', 'RF_KEY_PASSPHRASE', 'RF_KEY_PASSPHRASE_FILE')


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('GIT_', 'RF_')) and k not in CREDENTIAL_VARS}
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
        proofs = ''.join(f'100644 blob {blob(v)}\t{k[len("proofs/"):]}\n'
                         for k, v in sorted(files.items()) if k.startswith('proofs/'))
        root = ''.join(f'100644 blob {blob(v)}\t{k}\n'
                       for k, v in sorted(files.items()) if not k.startswith('proofs/'))
        if proofs:
            sub = self.git('mktree', data=proofs.encode()).decode().strip()
            root += f'040000 tree {sub}\tproofs\n'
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


class Node:
    """A node that signs, pins and publishes once a 'day', as termux/rf-daily.sh does."""

    def __init__(self, tmp: Path, pq: bool = True):
        self.tmp = tmp
        self.data, self.pins, self.bare = tmp / 'data', tmp / 'pins.jsonl', tmp / 'github.git'
        self.data.mkdir(parents=True)
        self.env = _env(RF_DATA_DIR=str(self.data), RF_PQ_SIGNING='on' if pq else 'off')
        _run(['git', 'init', '-q', '--bare', str(self.bare)], self.env)
        self.github = Github(self.bare, self.env)
        self.days = 0

    def python(self, *args: str) -> subprocess.CompletedProcess:
        return _run([sys.executable, *args], self.env, cwd=ROOT)

    def day(self) -> None:
        self.python('tools/rf_pin_anchor.py', 'pin', '--create-anchor', '--pins', str(self.pins))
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
        self.github.set_tip(self.github.commit(files, parent, f'pins: node anchor #{self.days}\n'))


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
                              'days': 'pass', 'demo': 'pass'}
    record = report['record']
    assert record['pins'] == 5 and record['proofs_verified'] == 4
    assert record['longest_run'] == record['current_run'] == 4
    assert (record['run_first_anchor'], record['run_last_anchor']) == (1, 5)
    assert record['days_covered'] >= 1 and record['longest_daily_streak'] >= 1
    assert record['key_id'].startswith('ed25519:') and record['pq_key_id'].startswith('mldsa65:')
    assert record['ledger_entries_end'] > record['ledger_entries_start']
    demo = report['demo']
    assert demo['passed'] and demo['attacks'] > 0 and demo['attacks_rejected'] == demo['attacks']
    assert report['next_check'] == f'python tools/rf_buyer_check.py --since {github.tip()}'
    assert report['caveats']
    page = (buyer.out / 'rf-buyer-report.html').read_text(encoding='utf-8')
    assert 'VERIFIED' in page and github.tip()[:12] in page
    assert '<script' not in page and 'http://' not in page and 'https://' not in page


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
    assert buyer.status() == {'history': 'pass', 'pins': 'pass', 'proofs': 'none', 'chain': 'none'}


def test_a_missing_branch_cannot_be_checked(tmp_path):
    bare = tmp_path / 'empty.git'
    _run(['git', 'init', '-q', '--bare', str(bare)], _env())
    buyer = Buyer(tmp_path, bare)
    proc = buyer.check('--skip-demo')
    assert proc.returncode == 2, proc.out
    assert 'branch rf-node-pins not found' in proc.out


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
