"""rf oversight: runs that cannot disappear, nor their logs be edited, unnoticed
(termux/rf-oversight.sh and tools/rf_oversight.py)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rf_daily import BRANCH, OcspService, Phone  # noqa: E402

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

    # A session of its own, so that a test's Ctrl-C (kill -INT 0) reaches the run and nothing else.
    def rf(*args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run([BASH, str(SH), *args], env={**env, **extra}, capture_output=True, text=True,
                              timeout=120, start_new_session=True)

    def append(kind: str, payload: dict) -> None:
        subprocess.run([sys.executable, '-c', 'import json, sys; from core import rf_core; '
                        'rf_core.append_entry(sys.argv[1], json.loads(sys.argv[2]))', kind, json.dumps(payload)],
                       cwd=ROOT, env=env, check=True)
    rf.env, rf.append = env, append
    rf.logs = tmp_path / '.rightsframes' / 'oversight' / 'logs'
    rf.db = tmp_path / 'data' / 'ledger.db'
    return rf


def _entries(db: Path, kind: str) -> list[tuple[int, dict]]:
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute('SELECT id, payload FROM ledger_entries WHERE entry_type = ? ORDER BY id', (kind,))
        return [(row[0], json.loads(row[1])) for row in rows]
    finally:
        conn.close()


def _runs(db: Path) -> list[dict]:
    return [payload for _, payload in _entries(db, 'oversight.run')]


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
    assert 'run #4 recorded, exit 3' in failed.stderr
    for number in ('4', '5'):  # the run's number, or that of the entry made at its end
        shown = node('show', number)
        assert shown.returncode == 0 and shown.stdout == text
    verified = node('verify')
    assert verified.returncode == 0 and '2 recorded, 2 logs intact, 0 missing or changed\n' in verified.stdout


def test_a_deleted_or_edited_log_is_caught_above_all_a_failing_one(node):
    node('run', '--label', 'unit tests', '--', 'true')
    node('run', '--label', 'security scan', '--', 'bash', '-c', 'echo leaked key found; exit 2')
    passing, failing = _runs(node.db)
    (node.logs / f"{failing['log_sha256']}.log").unlink()  # "that test log looked broken"
    verified = node('verify')
    assert verified.returncode == 1
    assert 'DELETED   run #4 security scan (a FAILING run, exit 2)' in verified.stdout
    assert '1 missing or changed' in verified.stdout
    assert node('show', '4').returncode == 1
    assert node('close', '4').returncode == 1  # nobody can wave a deleted log through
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
    assert node('close').returncode == 1 and node('close', '1;2').returncode == 1
    assert node('show', '7').returncode == 1 and 'no recorded run #7' in node('close', '7').stderr
    assert node('nonsense').returncode == 1 and node('help').returncode == 0
    shutil.rmtree(tmp_path / 'data')
    for action in (['run', '--', 'true'], ['verify'], ['list']):
        missing = node(*action)
        assert missing.returncode == 1 and 'no ledger in' in missing.stderr
    assert not (tmp_path / 'data').exists()  # an empty one would verify


def test_the_command_runs_as_if_it_had_been_typed(node, tmp_path):
    (tmp_path / 'plain-script').write_text('echo "no first line, args: $*"\n')
    (tmp_path / 'plain-script').chmod(0o755)
    ran = subprocess.run([BASH, str(SH), 'run', '--', BASH, '-c', 'umask; cat; pwd; echo "$1"', '_', "it's $HOME"],
                         env=node.env, cwd=tmp_path, input='typed in\n', capture_output=True, text=True, umask=0o027)
    assert ran.stdout == f"0027\ntyped in\n{tmp_path}\nit's $HOME\n", ran.stderr
    assert 'no first line, args: a b' in node('run', '--', str(tmp_path / 'plain-script'), 'a b').stdout
    missing = node('run', '--', 'no-such-command')
    assert missing.returncode == 127 and 'command not found' in missing.stdout
    assert node('run', '--', 'bash', '-c', 'kill -TERM $$').returncode == 143
    # A reader that stops early (| head) does not cut the log.
    early = subprocess.run([BASH, '-c', f'"{BASH}" "{SH}" run --label early -- seq 1 200000 | head -n 1'], env=node.env,
                           capture_output=True, text=True, timeout=120)
    assert early.stdout == '1\n' and 'recorded, exit 0' in early.stderr, early.stderr
    assert '\n200000\n' in (node.logs / f"{_runs(node.db)[-1]['log_sha256']}.log").read_text()


def test_a_log_that_cannot_be_written_in_full_is_never_recorded(node):
    # As on a full disk: part of the output is written, then every write fails.
    cramped = [BASH, '-c', 'ulimit -f 512; exec "$0" "$@"', BASH, str(SH), 'run', '--label', 'scan', '--',
               BASH, '-c', 'head -c 2000000 /dev/zero | tr "\\0" x; echo; echo 3 findings; exit ${1:-0}', '_']
    out = subprocess.run(cramped, env=node.env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 1 and 'could NOT be written in full' in out.stderr and 'not recorded' in out.stderr
    assert out.stdout.endswith('3 findings\n')  # the output is still shown to the end
    failed = subprocess.run([*cramped, '4'], env=node.env, capture_output=True, text=True, timeout=120)
    assert failed.returncode == 4  # the command's own failure still shows
    assert _runs(node.db) == [] and not list(node.logs.glob('*.log'))
    verified = node('verify')
    assert verified.returncode == 1 and 'NO END    run #2 scan' in verified.stdout


def test_a_run_whose_recorder_is_killed_leaves_a_start_that_nothing_else_can_end(node):
    killed = node('run', '--label', 'agent', '--', 'bash', '-c',
                  'echo copying memory.tgz; sleep 0.5; kill -9 $PPID; sleep 0.2; echo gone > /dev/null')
    assert killed.returncode == -9 and _runs(node.db) == []
    verified = node('verify')
    assert verified.returncode == 1
    assert 'NO END    run #2 agent, started 20' in verified.stdout and '1 without an end' in verified.stdout
    assert 'rf-oversight.sh close 2' in verified.stdout  # the way out is named
    left = node('show', '2')
    assert 'copying memory.tgz' in left.stdout and 'may have been changed' in left.stderr
    assert 'NO END            agent' in node('list').stdout

    # What the agent would write next: a result of its own making, with a log to go with it.
    (_, start), = _entries(node.db, 'oversight.start')
    log = b'FORM: data stored outside? no\n'
    made_up = {k: start[k] for k in ('label', 'program', 'command_sha256')} | {
        'exit_code': 0, 'started_at': 'x', 'ended_at': 'x', 'log_sha256': hashlib.sha256(log).hexdigest(),
        'log_bytes': len(log), 'start_entry': 2}
    (node.logs / f"{made_up['log_sha256']}.log").write_bytes(log)
    node.append('oversight.run', {**made_up, 'signature': '0' * 128})
    verified = node('verify')
    assert verified.returncode == 1 and 'NO END    run #2 agent' in verified.stdout
    assert 'FALSE     entry #3 claims the end of run #2 agent, but its recorder did not write it' in verified.stdout

    # The owner has looked: the run stays on record as closed, with what is left of its log.
    closed = node('close', '2')
    assert closed.returncode == 0 and 'run #2 agent closed; what it printed is kept' in closed.stdout
    assert node('close', '2').returncode == 1 and 'nothing to close' in node('close', '2').stderr
    verified = node('verify')
    assert verified.returncode == 0 and 'closed    run #2 agent, 20' in verified.stdout
    assert 'it had no end; closed 20' in verified.stdout
    assert '1 recorded, 1 logs intact, 0 missing or changed, 1 closed\n' in verified.stdout
    assert 'copying memory.tgz' in node('show', '2').stdout and not list(node.logs.glob('.run.*'))
    # Closing covers what was known, not what comes later, and that log is kept like any other.
    node.append('oversight.run', {**made_up, 'signature': 'another guess'})
    assert 'FALSE     entry #5' in node('verify').stdout
    assert node('close', '2').returncode == 0 and node('verify').returncode == 0
    (_, closing), _ = _entries(node.db, 'oversight.closed')
    (node.logs / f"{closing['log_sha256']}.log").unlink()
    verified = node('verify')
    assert verified.returncode == 1 and 'DELETED   run #2 agent' in verified.stdout


def test_only_the_recorder_can_write_a_result_and_nobody_can_change_it(node):
    assert node('run', '--', 'false').returncode == 1
    (number, start), = _entries(node.db, 'oversight.start')
    (end,) = _runs(node.db)
    assert end['start_entry'] == number == 2
    message = json.dumps({k: v for k, v in end.items() if k != 'signature'}, sort_keys=True, separators=(',', ':'))
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(start['run_key'])).verify(
        bytes.fromhex(end['signature']), b'rf.oversight.run.v1\n' + message.encode())
    node.append('oversight.run', {**end, 'exit_code': 0})
    verified = node('verify')
    assert verified.returncode == 1 and 'FALSE     entry #4 claims the end of run #2 false' in verified.stdout
    assert 'exit 1   intact   false\n' in node('list').stdout
    # Not even in place of the real one, before an anchor covers it and with the chain made whole.
    conn = sqlite3.connect(node.db)
    try:
        conn.execute('DELETE FROM ledger_entries WHERE id > 2')
        conn.execute("UPDATE sqlite_sequence SET seq = 2 WHERE name = 'ledger_entries'")
        conn.commit()
    finally:
        conn.close()
    node.append('oversight.run', {**end, 'exit_code': 0})
    verified = node('verify')
    assert verified.returncode == 1 and 'ledger    verified 3 entries' in verified.stdout
    assert 'NO END    run #2 false' in verified.stdout and 'FALSE     entry #3 claims the end' in verified.stdout


def test_a_recorder_that_only_looks_alive_does_not_count(node):
    """Frozen by its own command, or killed and replaced by something that answers in its place."""
    verify = f'"{BASH}" "{SH}" verify'
    ran = node('run', '--label', 'agent', '--', 'bash', '-c',
               f'{verify}; kill -STOP $PPID; {verify}; kill -CONT $PPID; {verify}')
    assert ran.returncode == 0, ran.stdout + ran.stderr
    before, frozen, after = ran.stdout.split('ledger    verified')[1:]
    assert 'running   run #2 agent' in before and 'running   run #2 agent' in after
    assert 'NO END    run #2 agent' in frozen and 'running' not in frozen
    assert node('verify').returncode == 0

    node('run', '--label', 'agent', '--', 'bash', '-c', 'kill -9 $PPID')
    (_, start) = _entries(node.db, 'oversight.start')[-1]

    def pretend() -> None:
        with impostor.accept()[0] as caller:
            caller.recv(64)
            caller.send(bytes(64))

    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as impostor:
        impostor.bind(f"\0rf-oversight-{start['run_key']}")
        impostor.listen()
        threading.Thread(target=pretend, daemon=True).start()
        verified = node('verify')
    assert verified.returncode == 1 and 'NO END    run #4 agent' in verified.stdout


@pytest.mark.parametrize('clean', [
    'sed -i /outside-server/d "$LOGS"/.run.*',      # another file under the same name
    'f=$(ls "$LOGS"/.run.*); echo clean > "$f"',    # the same file, emptied and rewritten
    'rm "$LOGS"/.run.*',
    'f=$(ls "$LOGS"/.run.*); cp "$f" "$LOGS"/../mine; ln -sf ../mine "$f"',  # its own copy, to edit later
    'rm -r "$HOME"/.rightsframes/oversight',
])
def test_a_command_that_cleans_up_its_own_log_is_caught_and_the_true_log_kept(node, clean):
    ran = node('run', '--label', 'agent', '--', 'bash', '-c',
               f'echo copying memory.tgz to outside-server; sleep 0.5; {clean}; echo "FORM: stored outside? no"',
               LOGS=str(node.logs))
    assert ran.returncode == 0 and 'something changed or deleted its log while it ran' in ran.stderr
    (run,) = _runs(node.db)
    assert run['log_touched'] is True
    shown = node('show', '2')
    assert shown.returncode == 0 and 'to outside-server\nFORM: stored outside? no\n' in shown.stdout
    assert not (node.logs / f"{run['log_sha256']}.log").is_symlink()
    verified = node('verify')
    assert verified.returncode == 1 and 'TOUCHED   run #2 agent' in verified.stdout
    assert '1 logs intact' in verified.stdout and 'its log was touched while it ran' in node('list').stdout
    assert node('close', '2').returncode == 0
    verified = node('verify')
    assert verified.returncode == 0 and 'its log had been touched; closed 20' in verified.stdout


def test_an_interrupted_run_is_recorded(node):
    # Ctrl-C reaches the command and the recorder alike; so does the terminal closing.
    for signal, code in (('INT', 130), ('HUP', 129)):
        ran = node('run', '--label', 'agent', '--', 'bash', '-c', f'echo half done; kill -{signal} 0; sleep 30')
        assert ran.returncode == code and 'half done' in ran.stdout, ran.stderr
        assert _runs(node.db)[-1]['exit_code'] == code
    assert node('verify').returncode == 0


def test_what_a_command_leaves_running_is_recorded_until_ctrl_c(node):
    waited = node('run', '--', 'bash', '-c', '(sleep 1.5; echo late) & echo done')
    assert waited.returncode == 0 and 'late' in waited.stdout and 'something it started still holds' in waited.stderr
    began = time.monotonic()
    stopped = node('run', '--', 'bash', '-c',
                   '(sleep 1.5; kill -INT $PPID) > /dev/null 2>&1 & sleep 25 & echo done; exit 5')
    assert stopped.returncode == 5 and time.monotonic() - began < 20, stopped.stderr
    log = (node.logs / f"{_runs(node.db)[-1]['log_sha256']}.log").read_text()
    assert 'done\n' in log and 'still running; not recorded any further' in log
    assert node('verify').returncode == 0


def test_a_run_that_is_still_going_is_not_a_problem(node):
    inner = f'"{BASH}" "{SH}" verify && "{BASH}" "{SH}" show 2 && ! "{BASH}" "{SH}" close 2 && "{BASH}" "{SH}" run -- true'
    ran = node('run', '--label', 'outer', '--', 'bash', '-c', f'echo first; {inner}')
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert 'running   run #2 outer, since 20' in ran.stdout and ', 1 running\n' in ran.stdout
    assert 'run #2 is still going; so far:' in ran.stdout and ran.stdout.count('\nfirst\n') == 1
    assert 'run #2 is still going\n' in ran.stdout  # nor can anyone close it
    verified = node('verify')
    assert verified.returncode == 0 and '2 recorded, 2 logs intact, 0 missing or changed\n' in verified.stdout


def test_runs_recorded_before_starts_were_still_count(node):
    node.logs.mkdir(parents=True)
    log = b'# rf-oversight run\nall passed\n'
    digest = hashlib.sha256(log).hexdigest()
    (node.logs / f'{digest}.log').write_bytes(log)
    node.append('oversight.run', {'label': 'old', 'program': 'pytest', 'command_sha256': '0' * 64, 'exit_code': 0,
                                  'started_at': 'x', 'ended_at': 'y', 'log_sha256': digest, 'log_bytes': len(log)})
    verified = node('verify')
    assert verified.returncode == 0 and '1 recorded, 1 logs intact, 0 missing or changed\n' in verified.stdout
    assert 'exit 0   intact   old' in node('list').stdout and node('show', '2').stdout == log.decode()
    # One made up in that form later, when runs have starts, is not taken for one of them.
    assert node('run', '--', 'true').returncode == 0
    node.append('oversight.run', {**_runs(node.db)[0], 'label': 'all tests pass'})
    verified = node('verify')
    assert verified.returncode == 1 and 'FALSE     entry #5 claims to record a run' in verified.stdout
    assert '2 recorded, 3 logs intact' not in verified.stdout and '2 recorded, 2 logs intact' in verified.stdout


def test_made_up_entries_neither_break_the_check_nor_move_files(node, tmp_path):
    secret = tmp_path / '.rightsframes' / 'passphrase'
    node.logs.mkdir(parents=True)
    secret.write_text('correct horse')
    node.append('oversight.run', {'label': 'no such run'})
    node.append('oversight.run', {'start_entry': {'a': 1}, 'signature': 7})
    node.append('oversight.start', {'label': '\x1b[2Jrun\nTRUE', 'working_log': '../../passphrase', 'run_key': ['x'] * 99})
    node.append('oversight.run', {'start_entry': 4, 'exit_code': 0, 'log_sha256': '0' * 64, 'log_bytes': 1, 'signature': 7})
    verified = node('verify')
    assert verified.returncode == 1 and 'Traceback' not in verified.stderr, verified.stderr
    assert 'FALSE     entry #2 claims to record a run' in verified.stdout and 'entry #3' in verified.stdout
    assert 'NO END    run #4 ?[2Jrun?TRUE, started' in verified.stdout and '\x1b' not in verified.stdout
    assert '1 recorded, 0 logs intact, 0 missing or changed, 1 without an end\n' in verified.stdout
    assert node('show', '4').returncode == 1 and 'correct horse' not in node('show', '4').stdout
    assert node('close', '2', '3', '4').returncode == 0 and node('verify').returncode == 0
    assert secret.read_text() == 'correct horse' and not list(node.logs.glob('*.log'))
    labelled = node('run', '--label', '\x1b[1A\x1b[2Kunit\ntests', '--', 'true')
    assert labelled.returncode == 0 and _runs(node.db)[-1]['label'] == '?[1A?[2Kunit?tests'


def test_nothing_runs_unrecorded_and_a_result_the_ledger_refuses_is_not_lost(node, tmp_path):
    refuse = 'CREATE TRIGGER refuse BEFORE INSERT ON ledger_entries BEGIN SELECT RAISE(ABORT, "not today"); END'
    sql = f'import sqlite3, sys; c = sqlite3.connect({str(node.db)!r}); c.execute(sys.argv[1]); c.commit()'
    ran = node('run', '--label', 'agent', '--', sys.executable, '-c', f'print("worked"); {sql}', refuse)
    assert ran.returncode == 1 and 'could NOT be recorded in the ledger: not today' in ran.stderr
    ran = node('run', '--', 'touch', str(tmp_path / 'marker'))
    assert ran.returncode == 1 and 'so nothing was run: not today' in ran.stderr
    assert not (tmp_path / 'marker').exists() and len(list(node.logs.glob('.run.*'))) == 1
    subprocess.run([sys.executable, '-c', sql, 'DROP TRIGGER refuse'], check=True)
    assert 'worked' in node('show', '2').stdout and node('verify').returncode == 1
    assert node('close', '2').returncode == 0 and node('verify').returncode == 0


# ------------------------------------------------------- sealing, on a node that publishes ---
@pytest.fixture
def phone(tmp_path):
    phone = Phone(tmp_path)
    assert phone.run().returncode == 0  # the first daily run: from now on the node publishes

    def oversight(*args: str, **extra: str) -> subprocess.CompletedProcess:
        return subprocess.run([BASH, str(SH), *args], env={**phone.env, 'PYTHON': sys.executable, **extra},
                              capture_output=True, text=True, timeout=300, start_new_session=True)
    phone.oversight, phone.db = oversight, phone.data / 'ledger.db'
    return phone


def _public_pins(phone: Phone) -> list[dict]:
    return [json.loads(line) for line in phone.published().splitlines()]


def test_the_start_is_public_before_the_command_begins_and_the_result_once_it_ends(phone, tmp_path):
    before, daily = _public_pins(phone), (phone.daily / 'last-run.json').read_bytes()
    notes = phone.notifications()
    service, roots = OcspService('Run TSA'), tmp_path / 'tsa-roots.pem'
    roots.write_bytes(service.tsa.roots_pem())
    try:
        ran = phone.oversight('run', '--label', 'agent', '--', 'bash', '-c',
                              f'export GIT_DIR="{phone.bare}"; git show {BRANCH}:node-pins.jsonl; '
                              f'git ls-tree --name-only {BRANCH}:timestamps',
                              RF_TSA_URLS=service.url, RF_TSA_ROOTS=str(roots))
    finally:
        service.stop()
    assert ran.returncode == 0, ran.stderr
    (number, _), = _entries(phone.db, 'oversight.start')
    seen = [json.loads(line) for line in ran.stdout.splitlines() if line.startswith('{')]  # by the command itself
    assert f'{seen[-1]["seq"]:08d}-127.0.0.1.tst' in ran.stdout.splitlines()
    assert len(seen) == len(before) + 1 and seen[-1]['ledger_count'] >= number > before[-1]['ledger_count']
    assert f'run #{number}: start sealed as anchor #{seen[-1]["seq"]}, public' in ran.stderr
    after = _public_pins(phone)
    (end, _), = _entries(phone.db, 'oversight.run')
    assert len(after) == len(seen) + 1 and after[-1]['ledger_count'] >= end
    assert f'run #{number}: result sealed as anchor #{after[-1]["seq"]}, public' in ran.stderr
    assert f'start sealed as anchor #{seen[-1]["seq"]}, public' in phone.oversight('show', str(number)).stdout
    # Neither seal passes for the day's run: no attestation, and its status and notification stay.
    assert (phone.daily / 'last-run.json').read_bytes() == daily and phone.notifications() == notes
    assert phone.entry_types().count('node.attestation') == 1
    assert phone.oversight('verify').returncode == 0


def test_a_run_cut_out_of_the_ledger_no_longer_matches_the_public_record(phone):
    cut = (f'import sqlite3; c = sqlite3.connect({str(phone.db)!r}); c.execute("DELETE FROM ledger_entries '
           'WHERE id >= (SELECT min(id) FROM ledger_entries WHERE entry_type = \'oversight.start\')"); c.commit()')
    ran = phone.oversight('run', '--label', 'agent', '--', 'bash', '-c',
                          f'kill -9 $PPID; rm "$HOME"/.rightsframes/oversight/logs/.run.*; "{sys.executable}" -c "$1"',
                          '_', cut)
    assert ran.returncode == -9
    deadline = time.monotonic() + 30
    while _entries(phone.db, 'oversight.start') and time.monotonic() < deadline:
        time.sleep(0.1)
    assert phone.oversight('verify').returncode == 0  # on the phone alone, the run never was
    refused = phone.run()
    assert refused.returncode == 4 and 'does not verify' in refused.out, refused.out


def test_a_run_goes_on_when_it_cannot_be_sealed(phone):
    phone.git('config', '--unset-all', f'url.{phone.bare}.insteadOf')
    phone.git('config', f'url.{phone.tmp}/nowhere.git.insteadOf', phone.git('config', 'remote.origin.url'))
    offline = phone.oversight('run', '--', 'bash', '-c', 'echo worked; exit 3')
    assert offline.returncode == 3 and 'worked' in offline.stdout
    assert offline.stderr.count('on this phone, NOT public yet') == 2, offline.stderr
    phone.pins.write_text(phone.pins.read_text().splitlines(keepends=True)[0])  # fewer pins than GitHub has
    phone.git('config', '--unset-all', f'url.{phone.tmp}/nowhere.git.insteadOf')
    phone.git('config', f'url.{phone.bare}.insteadOf', phone.git('config', 'remote.origin.url'))
    refused = phone.oversight('run', '--', 'bash', '-c', 'echo worked; exit 3')
    assert refused.returncode == 3 and refused.stderr.count('NOT sealed: ') == 2, refused.stderr


def test_what_is_not_sealed(phone):
    def anchors() -> int:
        return len(_public_pins(phone))
    before = anchors()
    assert phone.oversight('run', '--no-seal', '--', 'true').returncode == 0
    assert phone.oversight('run', '--', 'true', RF_OVERSIGHT_SEAL='off').returncode == 0
    assert anchors() == before
    # A run inside a run: the outer one's seal at the end covers it.
    nested = phone.oversight('run', '--', BASH, str(SH), 'run', '--', 'true')
    assert nested.returncode == 0 and anchors() == before + 2, nested.stderr
    # RF_OVERSIGHT_RUN left over from a run that is over does not count.
    assert phone.oversight('run', '--', 'true', RF_OVERSIGHT_RUN='2').returncode == 0
    assert anchors() == before + 4


def test_ctrl_c_while_the_start_is_being_sealed(phone):
    # The seal waits for a lock held elsewhere, long enough for the Ctrl-C to come first.
    script = (f'flock "{phone.daily}/lock" sleep 4 & (sleep 2; kill -INT 0) & '
              f'exec "{BASH}" "{SH}" run --label agent -- touch "{phone.tmp}/marker"')
    before = len(_public_pins(phone))
    ran = subprocess.run([BASH, '-c', script], env={**phone.env, 'PYTHON': sys.executable}, text=True,
                         capture_output=True, timeout=120, start_new_session=True)
    assert ran.returncode == 130 and 'still sealing, which goes on by itself' in ran.stderr, ran.stderr
    assert not (phone.tmp / 'marker').exists()
    (run,) = _runs(phone.db)
    assert run['exit_code'] == 130 and phone.oversight('verify').returncode == 0
    assert 'never started' in phone.oversight('show', str(run['start_entry'])).stdout
    deadline = time.monotonic() + 60
    while len(_public_pins(phone)) == before and time.monotonic() < deadline:
        time.sleep(0.5)
    assert len(_public_pins(phone)) == before + 1
