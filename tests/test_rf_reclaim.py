"""termux/rf-reclaim.sh deletes only what rebuilds itself and never touches protected data."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'termux' / 'rf-reclaim.sh'
TOOLS = ('bash', 'git', 'python3', 'find', 'du', 'df', 'awk', 'sort', 'tail', 'od', 'tr', 'sed',
         'xargs', 'rm', 'mv', 'cat', 'wc', 'pgrep', 'readlink', 'mkdir', 'head', 'date')

pytestmark = pytest.mark.skipif(sys.platform not in ('linux', 'android') or not shutil.which('bash')
                                or not shutil.which('git'), reason='needs Linux or Android with bash and git')

OLD = time.time() - 3 * 86400
ELF_CORE = b'\x7fELF' + b'\x02\x01\x01' + b'\x00' * 9 + b'\x04\x00' + b'\x00' * 64


def _write(path: Path, data: bytes = b'x', old: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if old:
        os.utime(path, (OLD, OLD))
    return path


def _git(*args: str, cwd: Path, env: dict[str, str]) -> str:
    return subprocess.run(['git', *args], cwd=cwd, env=env, check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture()
def node(tmp_path):
    home, prefix, upstream = tmp_path / 'home', tmp_path / 'usr', tmp_path / 'upstream.git'
    # Only the tools the script needs, in the same PATH order as here: a tool that is a
    # wrapper handing over to the next one on PATH still finds it.
    layers: list[Path] = []
    for tool in TOOLS:
        seen = []
        for folder in os.environ.get('PATH', '').split(os.pathsep):
            candidate = Path(folder) / tool
            if folder and candidate.is_file() and os.access(candidate, os.X_OK) \
                    and candidate.resolve() not in [c.resolve() for c in seen]:
                seen.append(candidate)
        for depth, candidate in enumerate(seen[:3]):
            while len(layers) <= depth:
                layers.append(tmp_path / f'bin{len(layers)}')
                layers[-1].mkdir()
            (layers[depth] / tool).symlink_to(candidate)
    env = {'HOME': str(home), 'PATH': os.pathsep.join(map(str, layers)), 'LC_ALL': 'C.UTF-8',
           'PREFIX': str(prefix),
           'RF_RECLAIM_HOME': str(home), 'PIP_CACHE_DIR': str(home / '.cache' / 'pip'),
           'XDG_CACHE_HOME': str(home / '.cache'), 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t',
           'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@t', 'GIT_CONFIG_NOSYSTEM': '1',
           'RF_RECLAIM_GIT_MIN_KIB': '1', 'RF_RECLAIM_DUPES_MIN_BYTES': '4096',
           'RF_RECLAIM_REVIEW_MIN_KIB': '1', 'RF_RECLAIM_PROTECTED_MIN_KIB': '1'}
    blobs = home / '.ollama' / 'models' / 'blobs'
    files = {
        'partial': _write(blobs / 'sha256-aa-partial', b'p' * 8192, old=True),
        'partial_chunk': _write(blobs / 'sha256-aa-partial-0', b'p' * 4096, old=True),
        'fresh_partial': _write(blobs / 'sha256-cc-partial', b'p' * 4096),
        'model': _write(blobs / 'sha256-bb', b'm' * 8192, old=True),
        'pycache': _write(home / 'proj' / '__pycache__' / 'a.cpython-313.pyc'),
        'ruff': _write(home / '.cache' / 'ruff' / 'x'),
        'pip': _write(home / '.cache' / 'pip' / 'http' / 'y'),
        'hf': _write(home / '.cache' / 'huggingface' / 'model.bin'),
        'core': _write(home / 'proj' / 'core', ELF_CORE),
        'not_core': _write(home / 'proj2' / 'core', b'this is source code, not a core dump\n'),
        'old_tmp': _write(prefix / 'tmp' / 'old.txt', old=True),
        'old_sock': _write(prefix / 'tmp' / 'agent.sock', old=True),
        'new_tmp': _write(prefix / 'tmp' / 'new.txt'),
        'rf_pycache': _write(home / '.rightsframes' / 'tools' / '__pycache__' / 'b.pyc'),
        'rf_ledger': _write(home / '.rightsframes' / 'ledger.db', b'L' * 5000),
        'music': _write(home / 'Music' / 'master.wav', b'W' * 5000),
        'rootfs_pycache': _write(home / 'kali-arm64' / 'usr' / 'lib' / '__pycache__' / 'c.pyc'),
        'os_release': _write(home / 'kali-arm64' / 'etc' / 'os-release', b'ID=kali\n'),
        'dupe1': _write(home / 'downloads' / 'a.zip', b'D' * 5000),
        'dupe2': _write(home / 'backup' / 'a-copy.zip', b'D' * 5000),
    }
    (home / 'kali-arm64' / 'usr' / 'bin').mkdir(parents=True, exist_ok=True)

    # A remote with history, a clean pushed clone, a dirty clone and the protected repo.
    work = tmp_path / 'work'
    work.mkdir()
    _git('init', '-q', '-b', 'main', cwd=work, env=env)
    for i in range(3):
        _write(work / f'big{i}.bin', os.urandom(200_000))
        _git('add', '.', cwd=work, env=env)
        _git('commit', '-q', '-m', f'c{i}', cwd=work, env=env)
        _git('tag', f'v{i}', cwd=work, env=env)
    _git('clone', '-q', '--bare', str(work), str(upstream), cwd=tmp_path, env=env)
    for name in ('clean', 'dirty', 'RightsFrames-Termux'):
        _git('clone', '-q', str(upstream), str(home / name), cwd=tmp_path, env=env)
    _write(home / 'dirty' / 'big0.bin', b'changed')
    return home, prefix, env, files


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(['bash', str(SCRIPT), *args], env=env, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=120)


def test_version_and_help(node):
    _, _, env, _ = node
    assert _run(env, '--version').stdout.startswith('rf-reclaim ')
    assert 'rf-reclaim --apply' in _run(env, '--help').stdout
    bad = _run(env, '--nope')
    assert bad.returncode == 1 and 'unknown option' in bad.stderr


def test_dry_run_changes_nothing(node):
    home, _, env, files = node
    result = _run(env)
    assert result.returncode == 0, result.stderr
    assert 'Unfinished Ollama downloads' in result.stdout and 'dry run' in result.stdout
    assert all(path.exists() for path in files.values())


def test_apply_without_a_terminal_needs_yes(node):
    _, _, env, files = node
    result = _run(env, '--apply')
    assert result.returncode == 2 and '--yes' in result.stderr
    assert files['partial'].exists()


def test_apply_deletes_only_the_safe_set(node):
    home, prefix, env, files = node
    result = _run(env, '--apply', '--yes')
    assert result.returncode == 0, result.stdout + result.stderr
    gone = ('partial', 'partial_chunk', 'pycache', 'ruff', 'pip', 'core', 'old_tmp')
    kept = ('fresh_partial', 'model', 'hf', 'not_core', 'old_sock', 'new_tmp', 'rf_pycache', 'rf_ledger',
            'music', 'rootfs_pycache', 'os_release', 'dupe1', 'dupe2')
    assert [k for k in gone if files[k].exists()] == []
    assert [k for k in kept if not files[k].exists()] == []
    assert 'huggingface' in result.stdout          # reported for review, not deleted
    assert 'kali-arm64' in result.stdout and 'another operating system' in result.stdout
    assert '.rightsframes' in result.stdout and 'protected' in result.stdout


def test_git_report_and_shallow_shrink(node):
    home, _, env, _ = node
    report = _run(env, '--git')
    assert report.returncode == 0, report.stderr
    assert 'can be made shallow' in report.stdout and 'uncommitted changes' in report.stdout
    assert 'protected: keeps its full history' in report.stdout
    head_before = _git('rev-parse', 'HEAD', cwd=home / 'clean', env=env)
    result = _run(env, '--git', '--apply', '--yes')
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'now shallow' in result.stdout
    clean = home / 'clean'
    assert (clean / '.git' / 'shallow').exists()
    assert _git('rev-parse', 'HEAD', cwd=clean, env=env) == head_before
    assert _git('rev-list', '--count', 'HEAD', cwd=clean, env=env) == '1'
    assert _git('status', '--porcelain', cwd=clean, env=env) == ''
    assert _git('tag', '-l', cwd=clean, env=env) == ''
    subprocess.run(['git', 'fsck', '--connectivity-only'], cwd=clean, env=env, check=True,
                   capture_output=True)
    # The dirty clone and the protected repository keep their full history.
    for name in ('dirty', 'RightsFrames-Termux'):
        assert not (home / name / '.git' / 'shallow').exists()
        assert _git('rev-list', '--count', 'HEAD', cwd=home / name, env=env) == '3'
    # The history comes back from the remote.
    _git('fetch', '-q', '--unshallow', cwd=clean, env=env)
    assert _git('rev-list', '--count', 'HEAD', cwd=clean, env=env) == '3'


def test_dupes_report_is_read_only(node):
    home, _, env, files = node
    result = _run(env, '--dupes')
    assert result.returncode == 0, result.stderr
    assert 'a.zip' in result.stdout and 'a-copy.zip' in result.stdout and 'wasted' in result.stdout
    assert files['dupe1'].exists() and files['dupe2'].exists()


def test_extra_protected_folders(node):
    home, _, env, files = node
    result = _run({**env, 'RF_RECLAIM_PROTECT': str(home / 'proj')}, '--apply', '--yes')
    assert result.returncode == 0, result.stderr
    assert files['pycache'].exists() and files['core'].exists()
