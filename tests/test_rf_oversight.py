"""rf oversight: run logs that cannot be deleted or edited unnoticed (termux/rf-oversight.sh)."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SH = ROOT / 'termux' / 'rf-oversight.sh'
BASH = shutil.which('bash')
pytestmark = pytest.mark.skipif(sys.platform not in ('linux', 'android') or BASH is None,
                                reason='a Termux script: runs on Linux')


@pytest.fixture
def node(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith('RF_')}
    env.update(HOME=str(tmp_path), RF_DATA_DIR=str(tmp_path / 'data'), PYTHON=sys.executable)
    subprocess.run([sys.executable, '-c', 'from core import rf_core; rf_core.append_entry("evt", {"n": 1})'],
                   cwd=ROOT, env=env, check=True)

    def rf(*args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run([BASH, str(SH), *args], env={**env, **extra}, capture_output=True, text=True,
                              timeout=120)
    rf.logs = tmp_path / '.rightsframes' / 'oversight' / 'logs'
    rf.db = tmp_path / 'data' / 'ledger.db'
    return rf


def _runs(db: Path) -> list[dict]:
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute("SELECT payload FROM ledger_entries WHERE entry_type = 'oversight.run' ORDER BY id")
        return [json.loads(row[0]) for row in rows]
    finally:
        conn.close()


def test_a_run_is_recorded_with_its_exit_code_and_the_command_line_stays_private(node):
    ok = node('run', '--label', 'unit tests', '--', 'bash', '-c', 'echo all 12 passed')
    assert ok.returncode == 0 and 'all 12 passed' in ok.stdout and 'run #2 recorded, exit 0' in ok.stderr
    failed = node('run', '--', 'bash', '-c', 'echo token=hunter2-secret; echo 1 failed >&2; exit 3')
    assert failed.returncode == 3 and '1 failed' in failed.stdout  # stderr is shown and kept too
    first, second = _runs(node.db)
    assert first['label'] == 'unit tests' and first['exit_code'] == 0
    assert second['label'] == 'bash' and second['program'] == 'bash' and second['exit_code'] == 3
    assert 'hunter2' not in json.dumps(second)  # neither output nor command line in the ledger
    log = node.logs / f"{second['log_sha256']}.log"
    text = log.read_text()
    assert 'token=hunter2-secret' in text and '1 failed' in text and '# exit code: 3' in text
    assert log.stat().st_mode & 0o777 == 0o400 and len(log.read_bytes()) == second['log_bytes']
    listed = node('list')
    assert listed.returncode == 0 and 'exit 3   intact   bash' in listed.stdout
    shown = node('show', '3')
    assert shown.returncode == 0 and shown.stdout == text
    verified = node('verify')
    assert verified.returncode == 0 and '2 recorded, 2 logs intact, 0 missing or changed' in verified.stdout


def test_a_deleted_or_edited_log_is_caught_above_all_a_failing_one(node):
    node('run', '--label', 'unit tests', '--', 'true')
    node('run', '--label', 'security scan', '--', 'bash', '-c', 'echo leaked key found; exit 2')
    passing, failing = _runs(node.db)
    (node.logs / f"{failing['log_sha256']}.log").unlink()  # "that test log looked broken"
    verified = node('verify')
    assert verified.returncode == 1
    assert 'DELETED   run #3 security scan (a FAILING run, exit 2)' in verified.stdout
    assert '1 missing or changed' in verified.stdout
    assert node('show', '3').returncode == 1
    edited = node.logs / f"{passing['log_sha256']}.log"
    edited.chmod(0o600)
    edited.write_text(edited.read_text().replace('# exit code: 0', '# exit code: 0 (edited)'))
    verified = node('verify')
    assert verified.returncode == 1 and 'CHANGED   run #2 unit tests, recorded' in verified.stdout


def test_rewriting_the_ledger_entry_to_match_breaks_the_chain(node):
    node('run', '--', 'bash', '-c', 'exit 1')
    conn = sqlite3.connect(node.db)
    try:  # make the failing run look like a pass
        payload = conn.execute("SELECT payload FROM ledger_entries WHERE entry_type = 'oversight.run'").fetchone()[0]
        conn.execute("UPDATE ledger_entries SET payload = ? WHERE entry_type = 'oversight.run'",
                     (payload.replace('"exit_code":1', '"exit_code":0'),))
        conn.commit()
    finally:
        conn.close()
    verified = node('verify')
    assert verified.returncode == 1 and 'LEDGER    BROKEN' in verified.stdout


def test_usage_errors(node, tmp_path):
    assert node('run').returncode == 1
    assert node('run', '--label').returncode == 1
    assert node('show', 'x').returncode == 1 and node('list', '0').returncode == 1
    assert node('nonsense').returncode == 1 and node('help').returncode == 0
    shutil.rmtree(tmp_path / 'data')
    missing = node('run', '--', 'true')
    assert missing.returncode == 1 and 'no ledger in' in missing.stderr


def test_a_log_that_cannot_be_written_in_full_is_never_recorded(node, tmp_path):
    # A full disk, as tee meets it: some of the output written, then a write error.
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    (bin_dir / 'tee').write_text('#!/bin/sh\nhead -c 5 >> "$4"; cat > /dev/null; echo "tee: No space left" >&2; exit 1\n')
    (bin_dir / 'tee').chmod(0o755)
    path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
    out = node('run', '--label', 'scan', '--', 'bash', '-c', 'echo 3 findings', PATH=path)
    assert out.returncode == 1 and 'could NOT be written in full: not recorded' in out.stderr
    failed = node('run', '--', 'bash', '-c', 'echo 1 failed; exit 4', PATH=path)
    assert failed.returncode == 4  # the command's own failure still shows
    assert _runs(node.db) == [] and not list(node.logs.glob('*.log'))
    # A reader that stops early (| head) is not a write error: the whole log is kept.
    env = {k: v for k, v in os.environ.items() if not k.startswith('RF_')}
    env.update(HOME=str(tmp_path), RF_DATA_DIR=str(tmp_path / 'data'), PYTHON=sys.executable)
    early = subprocess.run(f'"{BASH}" "{SH}" run -- seq 1 200000 | head -n 1', shell=True, env=env,
                           capture_output=True, text=True, timeout=120)
    assert early.stdout == '1\n' and 'recorded, exit' in early.stderr, early.stderr
    (run,) = _runs(node.db)
    assert '200000\n' in (node.logs / f"{run['log_sha256']}.log").read_text()
