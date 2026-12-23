"""termux/rf-sync.sh against real git repositories: a bare 'GitHub' remote and a node clone.

The clone's origin is the real GitHub URL, redirected to the local bare repository with
url.<path>.insteadOf, so the origin pin is exercised exactly as on the phone. Termux:API
and runit commands are stubbed on PATH. Global and system git config are ignored.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'termux' / 'rf-sync.sh'
GITHUB_URL = 'https://github.com/cloydRightsFrames/RightsFrames-Termux.git'

BASH = shutil.which('bash')
# Python reports Termux as 'android' (3.13 and later) or 'linux' (earlier).
pytestmark = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or shutil.which('git') is None,
    reason='rf-sync targets Termux (Linux or Android, with bash and git)')


def _git_env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('GIT_', 'RF_')) or k == 'RF_SIGNATURE_SUITE'}
    env.update(HOME=str(home), GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
               GIT_AUTHOR_NAME='node', GIT_AUTHOR_EMAIL='node@example.invalid',
               GIT_COMMITTER_NAME='node', GIT_COMMITTER_EMAIL='node@example.invalid',
               RF_PQ_SIGNING='off')
    return env


def _git(env, cwd: Path, *args: str) -> str:
    return subprocess.run(['git', *args], cwd=cwd, env=env, check=True, text=True,
                          capture_output=True).stdout.strip()


class World:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.home = tmp / 'home'
        self.home.mkdir()
        self.bin = tmp / 'stubs'
        self.bin.mkdir()
        self.env = _git_env(self.home)
        self.env['PATH'] = f'{self.bin}:{os.environ["PATH"]}'
        self.env['PREFIX'] = str(tmp / 'prefix')
        # On a real node the Termux commands exist. Stand-ins come first on PATH so a
        # test run never reads the real battery or touches the stack's wake lock.
        self.wake_log = tmp / 'wake.log'
        self.stub('termux-battery-status',
                  'echo \'{"percentage": 100, "plugged": "PLUGGED_AC"}\'\n')
        self.stub('termux-wake-lock', f'echo lock >> {self.wake_log}\n')
        self.stub('termux-wake-unlock', f'echo unlock >> {self.wake_log}\n')
        self.bare = tmp / 'github.git'
        self.upstream = tmp / 'upstream'
        self.node = tmp / 'node'
        _git(self.env, tmp, 'init', '--quiet', '--bare', '--initial-branch=main', str(self.bare))
        _git(self.env, tmp, 'init', '--quiet', '--initial-branch=main', str(self.upstream))
        ignore = shutil.ignore_patterns('__pycache__', '*.pyc')
        for part in ('core', 'verifier', 'tools'):
            shutil.copytree(ROOT / part, self.upstream / part, ignore=ignore)
        (self.upstream / 'termux').mkdir()
        (self.upstream / 'termux' / 'rf-pinnacle.sh').write_text('echo v1\n', encoding='utf-8')
        (self.upstream / 'notes.txt').write_text('line one\nline two\n', encoding='utf-8')
        self.commit_upstream('initial')
        _git(self.env, tmp, 'clone', '--quiet', str(self.bare), str(self.node))
        _git(self.env, self.node, 'remote', 'set-url', 'origin', GITHUB_URL)
        _git(self.env, self.node, 'config', f'url.{self.bare}.insteadOf', GITHUB_URL)

    def commit_upstream(self, message: str, files: dict[str, str] | None = None) -> str:
        for rel, text in (files or {}).items():
            path = self.upstream / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')
        _git(self.env, self.upstream, 'add', '-A')
        _git(self.env, self.upstream, 'commit', '--quiet', '-m', message)
        _git(self.env, self.upstream, 'push', '--quiet', str(self.bare), 'HEAD:main')
        return _git(self.env, self.upstream, 'rev-parse', 'HEAD')

    def head(self) -> str:
        return _git(self.env, self.node, 'rev-parse', 'HEAD')

    def stub(self, name: str, body: str) -> None:
        path = self.bin / name
        # Absolute interpreter path: Termux has no /usr/bin/env.
        path.write_text(f'#!{BASH}\n' + body, encoding='utf-8')
        path.chmod(0o755)

    def run(self, *args: str, **extra_env: str) -> subprocess.CompletedProcess:
        env = {**self.env, 'RF_REPO_DIR': str(self.node), **extra_env}
        return subprocess.run(['bash', str(SCRIPT), *args], env=env, text=True,
                              capture_output=True, timeout=180)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_already_current(world):
    r = world.run()
    assert r.returncode == 0, r.stderr
    assert 'already at' in r.stdout
    assert 'Byte-compile' in r.stdout


def test_fast_forward_and_dry_run(world):
    before = world.head()
    target = world.commit_upstream('feature: new tool', {'tools/rf_new.py': 'print("new")\n'})
    dry = world.run('--dry-run')
    assert dry.returncode == 0, dry.stderr
    assert 'feature: new tool' in dry.stdout and 'nothing changed' in dry.stdout
    assert world.head() == before
    r = world.run()
    assert r.returncode == 0, r.stderr
    assert world.head() == target
    assert 'Update' in r.stdout and target[:10] in r.stdout


def test_local_edits_survive_a_non_conflicting_update(world):
    target = world.commit_upstream('upstream edit', {'tools/extra.txt': 'x\n'})
    notes = world.node / 'notes.txt'
    notes.write_text('line one\nline two\nlocal note\n', encoding='utf-8')
    r = world.run()
    assert r.returncode == 0, r.stderr
    assert world.head() == target
    assert notes.read_text(encoding='utf-8').endswith('local note\n')
    assert _git(world.env, world.node, 'stash', 'list') == ''


def test_conflicting_local_edits_roll_back_exactly(world):
    before = world.head()
    world.commit_upstream('upstream rewrites notes', {'notes.txt': 'upstream version\n'})
    notes = world.node / 'notes.txt'
    notes.write_text('my local version\n', encoding='utf-8')
    r = world.run()
    assert r.returncode == 2, r.stdout + r.stderr
    assert 'conflict' in r.stderr or 'conflict' in r.stdout
    assert world.head() == before
    assert notes.read_text(encoding='utf-8') == 'my local version\n'
    assert _git(world.env, world.node, 'stash', 'list') == ''


def _slow_stash_list(world: World) -> dict[str, str]:
    """git whose `stash list` keeps writing after its first line, as on a slow phone with
    a long list: a reader that quits at its match makes the later write fail (on Termux,
    SIGPIPE and exit 141). awk reads line by line, as Termux's does; mawk, Debian's
    default, reads whole blocks unless told -W interactive, and would hide the failure."""
    real_git = shutil.which('git')
    world.stub('git', 'if [[ -n ${RF_TEST_SLOW_STASH_LIST:-} && " $* " == *" stash list "* ]]; then\n'
                      f'  {real_git} "$@" || exit\n'
                      '  sleep 1\n'
                      'fi\n'
                      f'exec {real_git} "$@"\n')
    real_awk = shutil.which('awk', path=os.environ['PATH'])
    version = subprocess.run([real_awk, '-W', 'version'], capture_output=True, text=True)
    interactive = '-W interactive ' if 'mawk' in version.stdout + version.stderr else ''
    world.stub('awk', f'exec {real_awk} {interactive}"$@"\n')
    return {'RF_TEST_SLOW_STASH_LIST': '1'}


def test_dropping_the_stash_survives_a_slow_stash_list(world):
    """Re-applied edits must not be rolled back because `git stash list` died of SIGPIPE."""
    target = world.commit_upstream('upstream edit', {'tools/extra.txt': 'x\n'})
    notes = world.node / 'notes.txt'
    notes.write_text('line one\nline two\nlocal note\n', encoding='utf-8')
    r = world.run(**_slow_stash_list(world))
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'Rollback' not in r.stdout + r.stderr
    assert world.head() == target
    assert notes.read_text(encoding='utf-8').endswith('local note\n')
    assert _git(world.env, world.node, 'stash', 'list') == ''


def test_conflict_rolls_back_once_with_a_slow_stash_list(world):
    """A conflict ends with one 'Rolled back' and exit 2, not the ERR rollback and 141."""
    before = world.head()
    world.commit_upstream('upstream rewrites notes', {'notes.txt': 'upstream version\n'})
    notes = world.node / 'notes.txt'
    notes.write_text('my local version\n', encoding='utf-8')
    r = world.run(**_slow_stash_list(world))
    out = r.stdout + r.stderr
    assert r.returncode == 2, out
    assert out.count('Rolled back') == 1 and 'Rollback' not in out, out
    assert world.head() == before
    assert notes.read_text(encoding='utf-8') == 'my local version\n'
    assert _git(world.env, world.node, 'stash', 'list') == ''


def test_untracked_file_in_the_way_changes_nothing(world):
    before = world.head()
    world.commit_upstream('adds file', {'newfile.txt': 'upstream\n'})
    (world.node / 'newfile.txt').write_text('mine\n', encoding='utf-8')
    notes = world.node / 'notes.txt'
    notes.write_text('edited\n', encoding='utf-8')
    r = world.run()
    assert r.returncode == 1
    assert world.head() == before
    assert (world.node / 'newfile.txt').read_text(encoding='utf-8') == 'mine\n'
    assert notes.read_text(encoding='utf-8') == 'edited\n'
    assert _git(world.env, world.node, 'stash', 'list') == ''


def test_diverged_history_is_refused(world):
    world.commit_upstream('upstream', {'a.txt': '1\n'})
    (world.node / 'local.txt').write_text('local\n', encoding='utf-8')
    _git(world.env, world.node, 'add', 'local.txt')
    _git(world.env, world.node, 'commit', '--quiet', '-m', 'local commit')
    before = world.head()
    r = world.run()
    assert r.returncode == 3
    assert 'not an ancestor' in r.stderr
    assert world.head() == before


def test_rewritten_upstream_history_is_refused(world):
    world.commit_upstream('one', {'a.txt': '1\n'})
    assert world.run().returncode == 0
    synced = world.head()
    _git(world.env, world.upstream, 'reset', '--quiet', '--hard', 'HEAD~1')
    (world.upstream / 'b.txt').write_text('rewritten\n', encoding='utf-8')
    _git(world.env, world.upstream, 'add', '-A')
    _git(world.env, world.upstream, 'commit', '--quiet', '-m', 'rewrite')
    _git(world.env, world.upstream, 'push', '--quiet', '--force', str(world.bare), 'HEAD:main')
    r = world.run()
    assert r.returncode == 3
    assert world.head() == synced


@pytest.mark.parametrize('setup,message', [
    (lambda w: _git(w.env, w.node, 'remote', 'set-url', 'origin',
                    'https://github.com/someone-else/RightsFrames-Termux.git'), 'expected https://github.com'),
    (lambda w: _git(w.env, w.node, 'switch', '--quiet', '-c', 'feature'), "switch to main"),
    (lambda w: _git(w.env, w.node, 'checkout', '--quiet', '--detach'), 'detached'),
])
def test_preflight_refusals(world, setup, message):
    setup(world)
    r = world.run()
    assert r.returncode == 1
    assert message in r.stderr


def test_origin_pin_accepts_ssh_and_case_variants(world):
    for url in ('git@github.com:cloydrightsframes/rightsframes-termux.git',
                'https://github.com/cloydRightsFrames/RightsFrames-Termux'):
        _git(world.env, world.node, 'remote', 'set-url', 'origin', url)
        _git(world.env, world.node, 'config', f'url.{world.bare}.insteadOf', url)
        r = world.run('status')
        assert r.returncode == 0, r.stderr
        assert 'up to date' in r.stdout


def test_missing_repo_and_bad_arguments(world):
    assert 'repository not found' in world.run(RF_REPO_DIR=str(world.tmp / 'nope')).stderr
    assert world.run('--bogus').returncode == 1
    assert world.run('--restart', 'bad name!').returncode == 1
    assert 'rf-sync 1.1.3' in world.run('--version').stdout
    assert 'Fast-forward only' in world.run('--help').stdout


def test_low_battery_is_refused_unless_forced(world):
    world.stub('termux-battery-status', 'echo \'{"percentage": 5, "plugged": "UNPLUGGED"}\'\n')
    r = world.run()
    assert r.returncode == 1 and 'battery at 5%' in r.stderr
    assert not world.wake_log.exists()  # refused before the wake lock is taken
    forced = world.run('--force')
    assert forced.returncode == 0, forced.stderr
    assert world.wake_log.read_text().split() == ['lock']


def test_wake_lock_is_left_held_for_the_stack(world):
    # Termux has one uncounted wake lock, shared with the stack rf-pinnacle.sh starts:
    # a sync that released it would let Doze freeze the node.
    r = world.run()
    assert r.returncode == 0, r.stderr
    assert 'left held for the stack' in r.stdout
    assert world.wake_log.read_text().split() == ['lock']


def test_wake_lock_is_left_held_when_the_run_fails(world):
    world.commit_upstream('upstream', {'a.txt': '1\n'})
    (world.node / 'local.txt').write_text('local\n', encoding='utf-8')
    _git(world.env, world.node, 'add', 'local.txt')
    _git(world.env, world.node, 'commit', '--quiet', '-m', 'local commit')
    assert world.run().returncode == 3
    assert world.wake_log.read_text().split() == ['lock']


def test_wake_lock_is_released_on_request(world):
    r = world.run(RF_SYNC_RELEASE_WAKE_LOCK='1')
    assert r.returncode == 0, r.stderr
    assert 'held for this run' in r.stdout
    assert world.wake_log.read_text().split() == ['lock', 'unlock']
    failed = world.run('--bogus', RF_SYNC_RELEASE_WAKE_LOCK='1')
    assert failed.returncode == 1
    assert world.wake_log.read_text().split() == ['lock', 'unlock']  # never taken, never released


def test_invalid_wake_lock_setting_is_refused(world):
    r = world.run(RF_SYNC_RELEASE_WAKE_LOCK='yes')
    assert r.returncode == 1 and 'RF_SYNC_RELEASE_WAKE_LOCK must be 0 or 1' in r.stderr
    assert not world.wake_log.exists()


def test_dry_run_and_status_do_not_take_the_wake_lock(world):
    assert world.run('--dry-run').returncode == 0
    assert world.run('status').returncode == 0
    assert not world.wake_log.exists()


def test_battery_check_is_skipped_without_termux_api(world):
    for name in ('termux-battery-status', 'termux-wake-lock', 'termux-wake-unlock'):
        (world.bin / name).unlink()
    if shutil.which('termux-battery-status', path=world.env['PATH']):
        pytest.skip('Termux:API is installed on this device')
    r = world.run()
    assert r.returncode == 0, r.stderr
    assert 'Termux:API not installed' in r.stdout
    assert not world.wake_log.exists()


def test_fetch_retries_then_fails_cleanly(world):
    world.stub('sleep', 'exit 0\n')  # no real waiting in tests
    _git(world.env, world.node, 'config', f'url.{world.tmp / "missing.git"}.insteadOf', GITHUB_URL)
    _git(world.env, world.node, 'config', '--unset', f'url.{world.bare}.insteadOf')
    r = world.run(RF_SYNC_RETRIES='3')
    assert r.returncode == 1
    assert r.stdout.count('retrying') == 2 and 'after 3 attempts' in r.stderr


def test_concurrent_run_is_blocked_and_stale_lock_reclaimed(world):
    lock = world.home / '.rightsframes' / 'sync' / 'lock'
    lock.mkdir(parents=True)
    (lock / 'pid').write_text(f'{os.getpid()}\n')
    r = world.run()
    assert r.returncode == 1 and 'another rf-sync is running' in r.stderr
    assert (lock / 'pid').read_text().strip() == str(os.getpid())  # the holder's lock survives
    (lock / 'pid').write_text('999999999\n')
    r = world.run()
    assert r.returncode == 0, r.stderr
    assert 'reclaiming stale lock' in r.stdout
    assert not lock.exists()


def test_requirements_change_reinstalls_and_installer_change_is_flagged(world):
    calls = world.tmp / 'python-calls.log'
    world.stub('fake-python', f'echo "$*" >> {calls}\n'
                              f'if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then exit 0; fi\n'
                              f'exec {sys.executable} "$@"\n')
    world.commit_upstream('deps', {'core/requirements.txt': '# changed\n',
                                     'termux/rf-pinnacle.sh': 'echo v2\n'})
    r = world.run(PYTHON=str(world.bin / 'fake-python'))
    assert r.returncode == 0, r.stdout + r.stderr
    assert '-m pip install' in calls.read_text() and '--require-hashes' in calls.read_text()
    assert 'rf-pinnacle.sh changed' in r.stdout


def test_ledger_is_verified_and_torn_anchor_log_reported(world):
    data = world.tmp / 'ledger-data'
    build = ('import sys; sys.path.insert(0, sys.argv[1]); from core import rf_core; '
             "rf_core.append_entry('evt', {'n': 1}); rf_core.create_anchor()")
    subprocess.run([sys.executable, '-c', build, str(world.node)], check=True, timeout=120,
                   env={**world.env, 'RF_DATA_DIR': str(data)})
    r = world.run(RF_DATA_DIR=str(data))
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'verified 1 entries; verified 1 anchors' in r.stdout
    log = data / 'anchors.jsonl'
    log.write_bytes(log.read_bytes() + b'{"seq":')
    torn = world.run(RF_DATA_DIR=str(data))
    assert torn.returncode == 4
    assert 'torn write detected' in torn.stderr
    assert log.read_bytes().endswith(b'{"seq":')  # never repaired automatically


def test_restart_services_through_runit(world):
    calls = world.tmp / 'sv.log'
    world.stub('sv', f'echo "$*" >> {calls}\n'
                     'if [ "$1" = status ]; then echo "run: $2: (pid 1) 5s; run: log"; fi\n'
                     'if [ "$2" = broken ]; then exit 1; fi\n')
    ok = world.run('--restart', 'rf-api')
    assert ok.returncode == 0, ok.stderr
    assert 'restart rf-api' in calls.read_text()
    bad = world.run('--restart', 'broken')
    assert bad.returncode == 4 and 'sv restart failed' in bad.stderr


def test_status_and_install(world):
    world.commit_upstream('pending', {'z.txt': 'z\n'})
    (world.node / 'notes.txt').write_text('dirty\n', encoding='utf-8')
    r = world.run('status')
    assert r.returncode == 0, r.stderr
    assert '1 commit(s) behind GitHub' in r.stdout and '1 locally modified file' in r.stdout
    prefix_bin = world.tmp / 'prefix' / 'bin'
    prefix_bin.mkdir(parents=True)
    inst = world.run('--install')
    assert inst.returncode == 0, inst.stderr
    assert (prefix_bin / 'rf-sync').resolve() == SCRIPT.resolve()


def test_log_records_every_run(world):
    world.run()
    world.run('--dry-run')
    entries = (world.home / '.rightsframes' / 'sync' / 'rf-sync.log').read_text().splitlines()
    assert sum('START' in line for line in entries) == 2
    assert sum('END rc=0' in line for line in entries) == 2
    json.dumps(entries)  # plain text, no binary noise


@pytest.mark.parametrize('failure', ['install', 'check'])
def test_retry_pending_dependencies_before_any_restart(world, failure):
    calls = world.tmp / 'pip.log'
    fail_once = world.tmp / 'fail-once'
    fail_once.touch()
    world.stub('rf-python', '''if [[ $1 == -m && $2 == pip ]]; then
  echo "$3" >> "$PIP_CALLS"
  if [[ $3 == "$FAIL_PHASE" && -e $FAIL_ONCE ]]; then rm -- "$FAIL_ONCE"; exit 1; fi
  exit 0
fi
exec "$TEST_PYTHON" "$@"
''')
    service_log = world.tmp / 'services.log'
    world.stub('sv', 'echo "$*" >> "$SERVICE_LOG"\n')
    env = dict(PYTHON=str(world.bin / 'rf-python'), TEST_PYTHON=sys.executable,
               PIP_CALLS=str(calls), FAIL_ONCE=str(fail_once), FAIL_PHASE=failure,
               SERVICE_LOG=str(service_log))
    target = world.commit_upstream('new lock', {'core/requirements.txt': '# changed lock\n'})
    failed = world.run('--restart', 'rf-api', **env)
    assert failed.returncode == 4, failed.stderr
    assert world.head() == target
    assert not service_log.exists()
    count = len(calls.read_text().splitlines())
    assert world.run('status', **env).returncode == 0
    assert world.run('--dry-run', **env).returncode == 0
    assert len(calls.read_text().splitlines()) == count

    retried = world.run('--restart', 'rf-api', **env)
    assert retried.returncode == 0, retried.stderr
    assert calls.read_text().splitlines()[count:] == ['install', 'check']
    assert service_log.read_text().splitlines() == ['restart rf-api', 'status rf-api']
    assert world.run(**env).returncode == 0
    assert len(calls.read_text().splitlines()) == count + 2


EMV = ('emv 1.0.14 has requirement click==7.1.2, but you have click 8.5.1.\n'
       'emv 1.0.14 has requirement pyscard==2.0.0, but you have pyscard 2.3.2.\n')
UNREADABLE = ('WARNING: Error parsing dependencies of {}: .* suffix can only be used with `==`\n'
              '    six (>=1.0.*)\n         ~~~~~~^\n')


@pytest.mark.parametrize(('answer', 'named'), [
    (EMV, 'emv'),
    ('WARNING: Ignoring invalid distribution ~lick (/site-packages)\n' + EMV
     + 'Old_App 2 requires six, which is not installed.\n', 'emv, old-app'),
    ('other 1.0 is not supported on this platform\n', 'other'),
    (UNREADABLE.format('old.app'), 'old-app'),
    # The locked set, under any spelling of its names: this has to fail.
    (EMV + 'fastapi 0.168.1 requires starlette, which is not installed.\n', None),
    ('typing_extensions 4.16.0 is not supported on this platform\n', None),
    (UNREADABLE.format('Typing.Extensions'), None),
    # Nothing said, or something this does not understand: this has to fail too.
    ('', None),
    ('WARNING: something else\n', None),
    (EMV + 'fastapi 0.168.1 was yanked\n', None),
    ('Traceback (most recent call last):\n  File "check.py", line 1\nImportError: no\n', None),
], ids=['another-app', 'two-apps-and-a-remark', 'another-app-unsupported', 'another-app-unreadable',
        'locked', 'locked-other-spelling', 'locked-unreadable', 'silent', 'only-a-remark',
        'unknown-sentence', 'crash'])
def test_only_conflicts_in_the_locked_set_hold_the_update_back(world, answer, named):
    calls, said = world.tmp / 'pip.log', world.tmp / 'answer'
    said.write_text(answer)
    world.stub('rf-python', '''if [[ $1 == -m && $2 == pip ]]; then
  echo "$3" >> "$PIP_CALLS"
  [[ $3 != check ]] || { cat "$PIP_ANSWER"; exit 1; }
  exit 0
fi
exec "$TEST_PYTHON" "$@"
''')
    services = world.tmp / 'services.log'
    world.stub('sv', 'echo "$*" >> "$SERVICE_LOG"\n')
    env = dict(PYTHON=str(world.bin / 'rf-python'), TEST_PYTHON=sys.executable, PIP_CALLS=str(calls),
               PIP_ANSWER=str(said), SERVICE_LOG=str(services))
    world.commit_upstream('new lock', {'core/requirements.txt':
                                       'fastapi==0.168.1 \\\n    --hash=sha256:00\n'
                                       'typing-extensions==4.16.0 \\\n    --hash=sha256:00\n'})
    first = world.run('--restart', 'rf-api', **env)
    again = world.run(**env)
    log = (world.home / '.rightsframes' / 'sync' / 'rf-sync.log').read_text()
    assert answer in log                              # what pip said is kept, whatever it was
    if named is None:
        assert first.returncode == again.returncode == 4
        assert 'install or pip check failed' in first.stderr
        assert not services.exists()
        assert calls.read_text().split() == ['install', 'check'] * 2
    else:
        assert first.returncode == again.returncode == 0, first.stderr + again.stderr
        assert f'other package versions wanted by {named}; RightsFrames is not affected' in first.stdout
        assert services.read_text().splitlines()[0] == 'restart rf-api'
        assert calls.read_text().split() == ['install', 'check']   # done: not repeated every day


def test_sync_preserves_ignored_file_and_staged_edits_on_collision(world):
    before = world.head()
    local = world.node / 'device.conf'
    local.write_text('local settings\n')
    (world.node / '.git' / 'info' / 'exclude').write_text('device.conf\n')
    notes = world.node / 'notes.txt'
    notes.write_text('staged\n')
    _git(world.env, world.node, 'add', 'notes.txt')
    notes.write_text('unstaged\n')
    world.commit_upstream('track device configuration', {'device.conf': 'repository defaults\n'})
    result = world.run()
    assert result.returncode == 1, result.stdout + result.stderr
    assert world.head() == before
    assert local.read_text() == 'local settings\n'
    assert notes.read_text() == 'unstaged\n'
    assert _git(world.env, world.node, 'show', ':notes.txt') == 'staged'


def test_kernel_lock_serializes_worktree_even_with_another_sync_home(world):
    import fcntl

    fd = os.open(world.node / '.git', os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = world.run(RF_SYNC_HOME=str(world.tmp / 'other-sync'))
        assert result.returncode == 1 and 'another rf-sync' in result.stderr
    finally:
        os.close(fd)
    assert world.run().returncode == 0


def test_missing_verifier_or_configured_ledger_blocks_restarts(world):
    service_log = world.tmp / 'services.log'
    world.stub('sv', 'echo "$*" >> "$SERVICE_LOG"\n')
    for env in ({'PYTHON': str(world.tmp / 'missing-python')},
                {'RF_DATA_DIR': str(world.tmp / 'missing-ledger')}):
        result = world.run('--restart', 'rf-api', SERVICE_LOG=str(service_log), **env)
        assert result.returncode == 4, result.stdout + result.stderr
        assert not service_log.exists()


def test_sync_checks_only_public_material_and_refuses_corrupted_anchors(world):
    data = world.tmp / 'private data #1'
    env = dict(RF_DATA_DIR=str(data))
    subprocess.run([sys.executable, '-c',
                    "from core import rf_core; rf_core.append_entry('evt', {'n': 1}); "
                    "rf_core.create_anchor()"], env={**world.env, **env}, cwd=world.node, check=True)
    private_key = data / 'signing_key.pem'
    public_key = data / 'signing_key.pub.pem'
    private_key.unlink()
    data.chmod(0o750)
    service_log = world.tmp / 'services.log'
    world.stub('sv', 'echo "$*" >> "$SERVICE_LOG"\n')

    healthy = world.run(**env)
    assert healthy.returncode == 0, healthy.stderr
    assert 'verified 1 entries; verified 1 anchors' in healthy.stdout
    assert not private_key.exists()
    assert data.stat().st_mode & 0o777 == 0o750

    log = data / 'anchors.jsonl'
    original = log.read_bytes()
    anchor = json.loads(original)
    anchor['signature'] = 'AAAA'
    log.write_text(json.dumps(anchor) + '\n')
    broken = world.run('--restart', 'rf-api', SERVICE_LOG=str(service_log), **env)
    assert broken.returncode == 4 and 'signature invalid' in broken.stderr
    assert not service_log.exists()
    log.write_bytes(original)
    public_key.unlink()
    missing = world.run('--restart', 'rf-api', SERVICE_LOG=str(service_log), **env)
    assert missing.returncode == 4, missing.stdout + missing.stderr
    assert not service_log.exists() and not private_key.exists() and not public_key.exists()


def test_read_only_check_does_not_initialize_an_empty_database(world):
    import contextlib
    import sqlite3

    data = world.tmp / 'incomplete'
    data.mkdir()
    db = data / 'ledger.db'
    db.touch()
    result = world.run(RF_DATA_DIR=str(data))
    assert result.returncode == 4
    assert not (data / 'signing_key.pem').exists()
    with contextlib.closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as conn:
        assert conn.execute("SELECT name FROM sqlite_master").fetchall() == []
