"""termux/rf.sh, the one command for the node, against a simulated phone.

The phone is test_rf_daily's: a real sealed ledger, pinned with the project's own tools,
and GitHub as a local bare repository reached through url.<path>.insteadOf. Here the
checkout also holds the code (core, verifier, tools, termux) and GitHub has its main
branch, so `rf up` runs every real tool end to end from the one checkout, as on the phone:
rf-sync, rf-attest, rf-daily and the dashboard. Termux:API, crontab and termux-services
are stand-ins on PATH.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from importlib import metadata
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rf_daily import Phone  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BASH = shutil.which('bash')
pytestmark = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or shutil.which('git') is None
    or shutil.which('flock') is None,
    reason='rf targets Termux (Linux or Android, with bash, git and flock)')

CODE = ('core', 'verifier', 'tools', 'termux')


def _code_files() -> dict[str, bool | None] | None:
    """The files of CODE that the test's checkout gets: those git tracks, with whether it
    records each as executable, and new files git does not ignore (None: keep the file's own
    mode). None outside a git checkout.

    A node's checkout holds more than the code, and none of it may reach the test's checkout,
    which commits all it is given: ignored files, and nested clones, which it would commit as
    embedded repositories that rf then counts as edited files. Nor may its modes: they can lose
    their executable bit where the checkout has core.fileMode=false (cloned on shared storage,
    then moved), and `rf install`, which makes its scripts executable, would then leave an
    edited file behind."""
    tracked = subprocess.run(['git', 'ls-files', '-s', '-z', '--', *CODE], cwd=ROOT,
                             capture_output=True, text=True)
    new = subprocess.run(['git', 'ls-files', '-z', '--others', '--exclude-standard', '--', *CODE],
                         cwd=ROOT, capture_output=True, text=True)
    if tracked.returncode != 0 or new.returncode != 0:
        return None
    files: dict[str, bool | None] = {}
    for entry in filter(None, tracked.stdout.split('\0')):
        meta, rel = entry.split('\t', 1)
        mode = meta.split(' ', 1)[0]
        if mode in ('100644', '100755'):  # not a submodule or a symbolic link
            files[rel] = mode == '100755'
    for rel in filter(None, new.stdout.split('\0')):
        if not rel.endswith('/'):  # a nested clone is listed as its folder
            files.setdefault(rel, None)
    return files


class Node(Phone):
    """The phone, with the code in its checkout and GitHub's main matching it."""

    def __init__(self, tmp: Path, pq: bool = False):
        super().__init__(tmp, pq=pq)
        files = _code_files()
        if files is None:  # not a git checkout: the folders as they are
            ignore = shutil.ignore_patterns('__pycache__', '*.pyc')
            for part in CODE:
                shutil.copytree(ROOT / part, self.repo / part, ignore=ignore)
        # The repository's files and modes, not the node's: see _code_files.
        for rel, executable in (files or {}).items():
            source, path = ROOT / rel, self.repo / rel
            if not source.is_file():  # deleted in the working tree
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, path)
            if executable is not None:
                mode = path.stat().st_mode
                path.chmod(mode | stat.S_IXUSR if executable
                           else mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        (self.repo / '.gitignore').write_text('__pycache__/\n*.pyc\n')
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'code')
        self.git('push', '-q', 'origin', 'main')
        self.git('fetch', '-q', 'origin')
        self.script = self.repo / 'termux' / 'rf.sh'
        # Fail fast instead of waiting out rf-sync's backoff when GitHub is unreachable.
        self.env['RF_SYNC_RETRIES'] = '1'

    def rf(self, *args: str, cwd: Path | None = None, **env: str) -> subprocess.CompletedProcess:
        proc = subprocess.run([BASH, str(self.script), *args], cwd=cwd or self.tmp,
                              env={**self.env, **env}, text=True, capture_output=True, timeout=900)
        proc.out = proc.stdout + proc.stderr
        return proc

    def last_up(self) -> dict:
        return json.loads((self.home / '.rightsframes' / 'rf' / 'last-up.json').read_text())

    def steps(self) -> dict[str, str]:
        return {s['name']: s['status'] for s in self.last_up()['steps']}

    def upstream_commit(self, rel: str, edit) -> str:
        """Commit a change to GitHub's main from a separate clone, as a maintainer would."""
        up = self.tmp / 'upstream'
        if not up.exists():
            subprocess.run(['git', 'clone', '-q', str(self.bare), str(up)], env=self.env,
                           check=True, capture_output=True)
        path = up / rel
        path.write_text(edit(path.read_text()))
        for args in (('add', rel), ('commit', '-q', '-m', f'update {rel}'), ('push', '-q', 'origin', 'HEAD:main')):
            subprocess.run(['git', *args], cwd=up, env=self.env, check=True, capture_output=True)
        return subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=up, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()


@pytest.fixture
def node(tmp_path):
    return Node(tmp_path)


def _version() -> str:
    text = (ROOT / 'termux' / 'rf.sh').read_text(encoding='utf-8')
    return text.split('readonly RF_CLI_VERSION="', 1)[1].split('"', 1)[0]


def _bare_home(tmp_path: Path) -> dict[str, str]:
    home = tmp_path / 'home'
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(('GIT_', 'RF_'))}
    env.update(HOME=str(home), PREFIX=str(tmp_path / 'prefix'), GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM='1')
    return env


# --------------------------------------------------------------- basics ---

def test_help_version_completion_and_unknown_commands(tmp_path):
    env = _bare_home(tmp_path)
    script = ROOT / 'termux' / 'rf.sh'

    def run(*args):
        return subprocess.run([BASH, str(script), *args], env=env, text=True, capture_output=True, timeout=120)

    usage = run('help')
    assert usage.returncode == 0 and 'rf up' in usage.stdout and 'rf doctor' in usage.stdout
    assert run('--version').stdout == f'rf {_version()}\n'
    version = run('version')
    assert version.returncode == 0
    assert version.stdout.startswith('rf ') and 'rf-sync' in version.stdout and 'rf-daily' in version.stdout
    for bad in (('nosuch',), ('up', '--nosuch'), ('up', '--anchor', '--no-anchor'), ('logs', 'nosuch'),
                ('receipt', 'x'), ('proof',)):
        proc = run(*bad)
        assert proc.returncode == 1, (bad, proc.stdout, proc.stderr)
        assert proc.stderr.startswith('rf'), bad

    completion = run('completion').stdout
    check = subprocess.run([BASH, '-c', f'{completion}\ncomplete -p rf'], text=True, capture_output=True)
    assert check.returncode == 0 and '_rf' in check.stdout


def test_started_by_sh_it_runs_itself_with_bash(tmp_path):
    sh = shutil.which('sh')
    if sh is None:
        pytest.skip('no sh')
    proc = subprocess.run([sh, str(ROOT / 'termux' / 'rf.sh'), 'version'], env=_bare_home(tmp_path),
                          text=True, capture_output=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.startswith('rf ')


def test_dashboard_on_an_empty_phone_names_the_next_command(tmp_path):
    proc = subprocess.run([BASH, str(ROOT / 'termux' / 'rf.sh')], env=_bare_home(tmp_path),
                          text=True, capture_output=True, timeout=120)
    assert proc.returncode == 4, proc.stdout
    assert 'no ledger at ~/rightsframes-data/ledger.db' in proc.stdout
    assert 'never attested' in proc.stdout
    assert 'tailscale' in proc.stdout
    # Not installed as a command yet: the next command is spelled as the path.
    assert f'\u2192 next: bash {ROOT / "termux" / "rf.sh"} doctor' in proc.stdout


# ---------------------------------------------------------------- rf up ---

def test_rf_up_runs_the_whole_day_in_one_command(node):
    assert node.tip() is None
    proc = node.rf('up')
    assert proc.returncode in (0, 4), proc.out
    steps = node.steps()
    assert steps['sync'] == 'ok', proc.out
    assert steps['anchor'] in ('ok', 'warn'), proc.out
    assert steps['heal'] == 'skip' and steps['check'] == 'skip'
    assert node.last_up()['exit_code'] == proc.returncode
    # The day's anchor is signed, pinned and published with its proof chain.
    assert node.tip() is not None
    assert node.published() == node.pins.read_bytes()
    assert node.status()['result'] in ('ok', 'attention')
    assert 'node.attestation' in node.entry_types()
    # The run ends with the dashboard, which reads what the run just did.
    assert '\u2500\u2500 RightsFrames node \u2500\u2500' in proc.stdout
    assert 'all on GitHub' in proc.stdout
    assert 'already at' in proc.stdout  # rf-sync found the checkout current
    log = (node.home / '.rightsframes' / 'rf' / 'rf-up.log').read_text()
    assert 'rf-sync.sh' in log and 'rf-daily.sh run' in log


def test_a_second_rf_up_verifies_without_anchoring_again_until_forced(node):
    first = node.rf('up', '--quiet')
    assert first.returncode in (0, 4), first.out
    if node.status()['result'] != 'ok':
        pytest.skip('the first daily run needs attention on this machine; nothing to skip')
    pins = node.pin_seqs()

    again = node.rf('up', '--quiet')
    assert again.returncode in (0, 4), again.out
    assert node.pin_seqs() == pins, 'a second rf up the same day must not anchor again'
    assert node.steps()['anchor'] == 'skip'
    assert 'attest' in node.steps(), 'without an anchor, rf up still checks the node'
    assert 'not due: anchor #' in again.stdout
    assert '\u2500\u2500 RightsFrames node \u2500\u2500' not in again.stdout  # --quiet

    forced = node.rf('up', '--anchor', '--quiet')
    assert forced.returncode in (0, 4), forced.out
    assert len(node.pin_seqs()) == len(pins) + 1
    assert node.published() == node.pins.read_bytes()


def test_dry_run_changes_nothing(node):
    before = node.git('rev-parse', 'HEAD')
    proc = node.rf('up', '--dry-run', '--full', '--heal')
    assert proc.returncode in (0, 4), proc.out
    assert 'dry run' in proc.stdout
    assert 'would anchor and publish' in proc.stdout
    assert node.tip() is None, 'a dry run published nothing'
    assert not node.pins.exists(), 'a dry run pinned nothing'
    assert 'node.attestation' not in node.entry_types(), 'a dry run recorded nothing'
    assert not (node.home / '.rightsframes' / 'rf' / 'last-up.json').exists()
    assert node.git('rev-parse', 'HEAD') == before


def test_github_unreachable_keeps_the_day_on_the_phone_with_exit_5(node):
    node.git('config', f'url.{node.tmp / "nowhere.git"}.insteadOf', 'https://github.com/cloydRightsFrames/RightsFrames-Termux.git')
    # The earlier insteadOf for the bare repository would win for a longer match; drop it.
    node.git('config', '--unset', f'url.{node.bare}.insteadOf')
    proc = node.rf('up', '--quiet')
    assert proc.returncode == 5, proc.out
    steps = node.steps()
    assert steps['sync'] == 'fail', 'the failed update is reported'
    assert steps['anchor'] == 'warn'
    assert 'not pushed' in proc.stdout or 'next run pushes' in proc.stdout
    assert node.pins.exists() and node.tip() is None


def test_an_update_to_rf_itself_takes_over_the_rest_of_the_run(node):
    target = node.upstream_commit(
        'termux/rf.sh', lambda text: text.replace('readonly RF_CLI_VERSION="', 'readonly RF_CLI_VERSION="9.', 1))
    proc = node.rf('up', '--no-anchor')
    assert proc.returncode in (0, 4), proc.out
    assert node.git('rev-parse', 'HEAD') == target, proc.out
    assert 'updated itself' in proc.stdout
    # The new version finished the run: its version is in the summary and the dashboard.
    assert node.last_up()['version'].startswith('9.'), node.last_up()
    assert proc.stdout.count('\u25b8 1 sync') == 2  # announced by the old rf, resumed by the new
    assert node.steps()['sync'] == 'ok'
    assert 'rf updated itself' in [s for s in node.last_up()['steps'] if s['name'] == 'sync'][0]['detail']


def test_a_failing_step_is_explained_and_the_run_goes_on(node):
    # rf-pinnacle off Termux stops at a missing `pkg`, an error with no status mark.
    node.stub('pkg', 'echo "pkg: cannot reach the Termux mirrors" >&2; exit 100\n')
    proc = node.rf('up', '--heal', '--quiet')
    assert proc.returncode == 4, proc.out
    heal = [s for s in node.last_up()['steps'] if s['name'] == 'heal'][0]
    assert heal['status'] == 'fail'
    assert '(exit ' in heal['detail'] and heal['detail'] != '(exit 1)', heal
    # The day is anchored and published all the same.
    assert node.steps()['anchor'] in ('ok', 'warn')
    assert node.tip() is not None


def test_only_one_rf_up_at_a_time(node):
    fcntl = pytest.importorskip('fcntl')  # imported here: Windows collects this file too
    lock_dir = node.home / '.rightsframes' / 'rf'
    lock_dir.mkdir(parents=True)
    with open(lock_dir / 'up.lock', 'w') as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = node.rf('up')
    assert proc.returncode == 1
    assert 'another rf up is running' in proc.stderr
    assert node.tip() is None


# -------------------------------------------------------- doctor, install ---

def test_install_makes_the_commands_schedules_the_day_and_doctor_agrees(node):
    completions = node.prefix / 'share' / 'bash-completion' / 'completions'
    completions.mkdir(parents=True)
    before = node.rf('doctor')
    assert 'not installed: rf rf-sync rf-attest rf-daily' in before.stdout
    assert f'fix: bash {node.script} install' in before.stdout

    proc = node.rf('install')
    assert proc.returncode == 0, proc.out
    for cmd in ('rf', 'rf-all', 'rf-sync', 'rf-attest', 'rf-daily'):
        link = node.prefix / 'bin' / cmd
        assert link.is_symlink() and Path(os.readlink(link)).parent == node.repo / 'termux', cmd
    assert '# RightsFrames-Termux rf-daily' in node.crontab.read_text()
    assert (completions / 'rf').read_text().startswith('# bash completion for rf')

    after = node.rf('doctor')
    assert 'rf, rf-sync, rf-attest, rf-daily in' in after.stdout
    assert 'daily run in crontab' in after.stdout
    assert 'github.com/cloydRightsFrames/RightsFrames-Termux' in after.stdout
    assert 'keys sealed at rest' in after.stdout or 'signing key(s) sealed at rest' in after.stdout
    # The stand-in pgrep finds no crond, and nothing leaves this phone yet: that is still to do.
    assert 'crond is not running' in after.stdout
    assert re.search(r'backup +none set up: .*\n +fix: rf backup --install gdrive:RightsFrames\n', after.stdout)
    backups = node.home / '.rightsframes' / 'backup'
    backups.mkdir()
    (backups / 'targets').write_text('gdrive:RightsFrames\n/storage/ABCD-1234/rf\n')
    kept = node.rf('doctor').stdout
    assert re.search(r'backup +goes to gdrive:RightsFrames /storage/ABCD-1234/rf\n', kept)
    assert kept.splitlines()[-1] == after.stdout.splitlines()[-1], 'to have none is your choice: rf-all could never be done'

    # The timer as an earlier version installed it: a night the phone sleeps through is lost.
    assert 'a night the phone sleeps through is made up' in after.stdout
    installed = node.crontab.read_text()
    node.crontab.write_text(''.join(line for line in installed.splitlines(True) if 'catch-up' not in line))
    old = node.rf('doctor', '--strict')
    assert old.returncode == 4
    assert re.search(r'schedule +daily run in crontab, but a night the phone sleeps through is lost\n +fix: rf install\n', old.stdout)
    assert node.rf('install').returncode == 0 and node.crontab.read_text() == installed
    assert 'cron 03:17' in node.rf('status').stdout, 'the dashboard shows the time of the daily run'
    # A schedule that is not once a day has nothing to make up, and is nobody's mistake.
    node.crontab.write_text('17 3 * * 0 rf-daily.sh # RightsFrames-Termux rf-daily\n')
    assert re.search(r'schedule +daily run in crontab\n', node.rf('doctor').stdout)
    node.crontab.write_text('# ' + installed.replace('\n', '\n# ', installed.count('\n') - 1))
    assert 'the daily run is not scheduled' in node.rf('doctor').stdout, 'commented out, it never runs'
    assert 'not scheduled' in node.rf('status').stdout


def test_doctor_names_androids_own_alarm(node):
    def row() -> str:
        """The doctor's words about the alarm, with what it says to do."""
        found = re.search(r'alarm +(.*\n(?: +fix: .*\n)?)', node.rf('doctor').stdout)
        return ' '.join(found[1].split()) if found else ''

    assert row() == '', 'no timer, nothing to wake'
    assert node.rf('install').returncode == 0
    assert row() == ('after a restart of the phone, or once Android has stopped Termux, nothing runs until you open it '
                     'fix: install the app Termux:API, then: pkg install termux-api')
    # An app that sets no alarm, then one that does.
    node.stub('termux-job-scheduler', 'echo "Scheduling Job 317: script - response 0"\n')
    assert "did not set Android's own" in node.rf('install').stdout
    assert row() == 'Android itself does not wake the daily run yet fix: rf install'
    node.stub('termux-job-scheduler', 'echo "Scheduling Job 317: script - response 1"\n')
    assert node.rf('install').returncode == 0
    assert row() == 'Android itself wakes the daily run, also after a restart of the phone'
    unrung = node.home / '.rightsframes' / 'daily' / 'unrung'
    for asked, warned in (('100', True), ('99', False), ('101', True), ('0', False), ('rubbish', False)):
        unrung.write_text(asked + '\n')
        assert ('has not rung for two days' in row()) == warned, asked
    assert node.rf('daily', '--install', RF_DAILY_ALARM='off').returncode == 0
    assert row() == "Android's own is off, as you chose"


def test_doctor_flags_plaintext_keys_and_a_credential_in_the_origin(node):
    # Assembled at run time, so no credential-shaped URL appears in this file.
    secret = 'tok' + 'en' + 'Q7x' * 6
    node.git('remote', 'set-url', 'origin',
             'https://' + 'user:' + secret + '@' + 'github.com/cloydRightsFrames/RightsFrames-Termux.git')
    proc = node.rf('doctor')
    assert proc.returncode == 4
    assert 'the origin URL embeds a credential' in proc.stdout
    assert secret not in proc.out


# ------------------------------------------------------ verify, exports ---

def test_verify_catches_a_rewritten_entry(node):
    pins = node.repo / 'pins' / 'node-pins.jsonl'
    good = node.rf('verify', RF_PINS_FILE=str(pins))
    assert good.returncode == 0, good.out
    assert 'intact' in good.stdout and 'verifies against 1 pin(s)' in good.stdout
    with sqlite3.connect(node.data / 'ledger.db') as conn:
        conn.execute("UPDATE ledger_entries SET payload = '{\"n\": 99}' WHERE id = 2")
    bad = node.rf('verify', RF_PINS_FILE=str(pins))
    assert bad.returncode == 4, bad.out
    assert 'does NOT verify' in bad.stdout and 'NOT VERIFIED' in bad.stdout


def test_receipt_and_proof_export_and_verify_through_rf(tmp_path):
    node = Node(tmp_path, pq=True)
    assert node.rf('up', '--quiet').returncode in (0, 4)
    work = tmp_path / 'auditor'
    work.mkdir()
    receipt = node.rf('receipt', '1', cwd=work)
    assert receipt.returncode == 0, receipt.out
    assert (work / 'receipt-1.json').exists(), 'a relative OUT is relative to where rf ran'
    pin = receipt.stdout.rsplit('--pin-anchor ', 1)[1].split()[0]
    seq, digest = pin.split(':')
    assert seq.isdigit() and len(digest) == 64
    checked = node.rf('verify', str(work / 'receipt-1.json'), '--receipt', '--pin-anchor', pin)
    assert checked.returncode == 0, checked.out

    first = json.loads(node.pins.read_text().splitlines()[0])
    assert node.rf('up', '--anchor', '--quiet').returncode in (0, 4)
    proof = node.rf('proof', str(first['seq']), 'since.json', cwd=work)
    assert proof.returncode == 0, proof.out
    consistent = node.rf('verify', str(work / 'since.json'), '--consistency',
                         '--pin-anchor', f'{first["seq"]}:{first["anchor_hash"]}')
    assert consistent.returncode == 0, consistent.out


# ---------------------------------------------------- passthrough, logs ---

def test_the_node_scripts_pass_through_unchanged(node):
    for cmd, tool in (('sync', 'rf-sync'), ('attest', 'rf-attest'), ('daily', 'rf-daily')):
        proc = node.rf(cmd, '--version')
        assert proc.returncode == 0 and proc.stdout.startswith(tool), (cmd, proc.out)
    status = node.rf('daily', 'status')
    assert status.returncode == 0 and 'last run' in status.stdout
    usage = node.rf('rotate', '--help')
    assert usage.returncode == 0 and 'rotation' in usage.stdout.lower()


def test_logs_and_dashboard_after_a_run(node):
    assert node.rf('logs').returncode == 1  # no rf up yet
    node.rf('up', '--quiet')
    logs = node.rf('logs', 'up', '5')
    assert logs.returncode == 0 and 'rf up done' in logs.stdout
    daily = node.rf('logs', 'daily')
    assert daily.returncode == 0 and 'END rc=' in daily.stdout
    dash = node.rf()
    for label in ('code', 'ledger', 'pins', 'daily', 'security', 'services', 'phone', 'rf up'):
        assert f' {label} ' in dash.stdout, label
    assert 'keys sealed' in dash.stdout
    assert dash.returncode in (0, 4)
    strict = node.rf('status', '--strict')
    assert strict.returncode in (0, 4)


# ------------------------------------------------- an rf of the phone's own ---

LAUNCHER = 'echo "=== stack launch requested ==="\n'


def test_install_never_replaces_an_rf_command_that_is_not_this_one(node):
    launcher = node.prefix / 'bin' / 'rf'
    launcher.write_text(f'#!{BASH}\n' + LAUNCHER)
    launcher.chmod(0o755)
    before = launcher.read_bytes()

    proc = node.rf('install', '--no-cron')
    assert proc.returncode == 0, proc.out
    assert launcher.read_bytes() == before and not launcher.is_symlink(), 'the phone\'s own rf is untouched'
    assert f'taken by {launcher}: left alone' in proc.stdout
    rfn = node.prefix / 'bin' / 'rfn'
    assert rfn.is_symlink() and Path(os.readlink(rfn)) == node.script

    # Started by its own name, rf spells every suggestion with it.
    dash = subprocess.run([BASH, str(rfn)], env=node.env, text=True, capture_output=True, timeout=300)
    assert '\u2192 next: rfn ' in dash.stdout, dash.stdout
    usage = subprocess.run([BASH, str(rfn), 'help'], env=node.env, text=True, capture_output=True, timeout=60)
    assert '  rfn up ' in usage.stdout and '  rf up ' not in usage.stdout
    doctor = subprocess.run([BASH, str(rfn), 'doctor'], env=node.env, text=True, capture_output=True, timeout=300)
    assert f'rf is taken by {launcher} on this phone, so this command is rfn' in doctor.stdout
    assert 'not installed: rf-daily' in doctor.stdout, 'install --no-cron leaves rf-daily out'
    assert 'fix: rfn install' in doctor.stdout and 'fix: rfn up --anchor' in doctor.stdout

    again = node.rf('install', '--no-cron')
    assert again.returncode == 0 and rfn.is_symlink() and launcher.read_bytes() == before
    refused = node.rf('install', '--no-cron', '--name', 'rf')
    assert refused.returncode == 1 and 'taken by' in refused.stderr
    assert launcher.read_bytes() == before


def test_install_sees_an_rf_alias_or_function_in_the_shell_start_up_files(node):
    for body in ("alias rf='bash ~/stack/launch.sh'\n", 'rf() {\n  bash ~/stack/launch.sh "$@"\n}\n'):
        for name in ('rf', 'rfn'):
            (node.prefix / 'bin' / name).unlink(missing_ok=True)
        (node.home / '.bashrc').write_text('# my shell\n' + body)
        proc = node.rf('install', '--no-cron')
        assert proc.returncode == 0, proc.out
        assert 'an alias or function in ~/.bashrc' in proc.stdout
        assert not (node.prefix / 'bin' / 'rf').exists()
        assert (node.prefix / 'bin' / 'rfn').is_symlink()


def test_install_replaces_a_link_left_by_an_older_checkout(node):
    stale = node.prefix / 'bin' / 'rf'
    stale.symlink_to(node.tmp / 'old-clone' / 'termux' / 'rf.sh')
    proc = node.rf('install', '--no-cron')
    assert proc.returncode == 0, proc.out
    assert Path(os.readlink(stale)) == node.script
    assert not (node.prefix / 'bin' / 'rfn').exists()


# ------------------------------------------------------------- tailscale ---

TS_NEEDS_FLAGS = """Error: changing settings via 'tailscale up' requires mentioning all
non-default flags. To proceed, either re-run your command with --reset or
use the command below to explicitly mention the current value of
all non-default settings:

\ttailscale up --force-reauth --accept-routes --hostname=a17
"""


class Tailnet:
    """A stand-in tailscaled (a process named tailscaled, with --socket on its command
    line, as a userspace tailscaled on Android has) and a stand-in tailscale CLI that
    answers only on that socket, as the real one does on a phone."""

    def __init__(self, node: Node):
        self.node = node
        self.dir = node.tmp / 'tailnet'
        self.dir.mkdir()
        self.socket = self.dir / 'tailscaled.sock'
        self.calls = self.dir / 'calls.log'
        pgrep = shutil.which('pgrep')
        if pgrep is None:
            pytest.skip('needs pgrep')
        daemon = self.dir / 'tailscaled'
        daemon.write_text(f'#!{BASH}\nsleep 600\n')
        daemon.chmod(0o755)
        # Started in the background by a shell, so it outlives the call; close() stops it.
        self.pid = subprocess.run(
            [BASH, '-c', f'"{daemon}" --tun=userspace-networking --socket="{self.socket}" '
                         '>/dev/null 2>&1 </dev/null & echo $!'],
            check=True, text=True, capture_output=True).stdout.strip()
        # Only this stand-in: a node running its own tailscaled must not answer instead.
        node.stub('pgrep', f'case "$1 $2" in "-x "*tailscaled) echo {self.pid} ;; *) exit 1 ;; esac\n')
        node.stub('tailscale', f"""
printf '%s\\n' "$*" >> {self.calls}
sock=""
if [ "$1" = --socket ]; then sock=$2; shift 2; fi
if [ -n "$sock" ] && [ -f {self.dir / 'wrapper'} ]; then
  echo "invalid value \"$sock\" for flag -socket: flag provided multiple times" >&2; exit 2
fi
if [ "$sock" != "{self.socket}" ] && [ ! -f {self.dir / 'wrapper'} ]; then
  echo "failed to connect to local tailscaled (which appears to be running as tailscaled, pid 1). Got error: \
Failed to connect to local Tailscale daemon for /localapi/v0/status; not running? \
Error: dial unix tailscaled.sock: connect: no such file or directory" >&2; exit 1
fi
case "$1" in
  status) cat {self.dir / 'status.json'} ;;
  version) echo 1.96.0 ;;
  up)
    if [ -f {self.dir / 'flags-needed'} ] && ! printf '%s' "$*" | grep -q -- --accept-routes; then
      cat {self.dir / 'needs-flags.txt'} >&2; exit 1
    fi
    printf 'To authenticate, visit:\\n\\n\\thttps://login.tailscale.com/a/0123456789\\n\\nSuccess.\\n'
    cp {self.dir / 'renewed.json'} {self.dir / 'status.json'} ;;
  *) exit 2 ;;
esac
""")
        (self.dir / 'needs-flags.txt').write_text(TS_NEEDS_FLAGS)
        time.sleep(0.3)

    def state(self, backend: str, expires_in: timedelta | None, path: str = 'status.json') -> None:
        me = {'HostName': 'a17', 'DNSName': 'a17.tail1234.ts.net.', 'TailscaleIPs': ['100.64.0.7']}
        if expires_in is not None:
            me['KeyExpiry'] = (datetime.now(timezone.utc) + expires_in).isoformat().replace('+00:00', 'Z')
            me['Expired'] = expires_in.total_seconds() <= 0
        (self.dir / path).write_text(json.dumps({'BackendState': backend, 'Self': me, 'Health': []}))

    def close(self):
        subprocess.run(['kill', self.pid], check=False, capture_output=True)


@pytest.fixture
def tailnet(node):
    net = Tailnet(node)
    yield net
    net.close()


def test_without_tailscale_the_dashboard_says_so_quietly(node):
    dash = node.rf()
    assert 'tailscale  not installed' in dash.stdout


def test_an_expired_key_with_tailscaled_running_is_named_and_the_renewal_suggested(node, tailnet):
    tailnet.state('NeedsLogin', timedelta(hours=-2))
    dash = node.rf()
    assert 'tailscaled runs, but the node key has expired: the tailnet is unreachable' in dash.stdout
    assert dash.returncode == 4
    report = node.rf('tailscale')
    assert report.returncode == 4
    assert f'socket {tailnet.socket}' in report.stdout, 'the socket comes from the daemon\'s command line'
    # Why a launcher that runs plain `tailscale status` reports Tailscale down.
    assert 'plain `tailscale status` cannot reach tailscaled (it tries tailscaled.sock)' in report.stdout
    assert f'give scripts --socket {tailnet.socket}' in report.stdout
    assert 'helps only where it comes first in PATH' in report.stdout
    assert '/var/run' not in report.stdout
    assert 'Disable key expiry' in report.stdout
    assert 'tailscale renew' in report.stdout


@pytest.mark.parametrize('hours, status, words', [
    (20, '\u2716', 'expires in 20h'), (24 * 5, '\u25b2', 'expires in 5d'), (24 * 60, '\u25cf', 'expires in 60d')])
def test_the_key_expiry_is_counted_down(node, tailnet, hours, status, words):
    tailnet.state('Running', timedelta(hours=hours, minutes=30))
    line = [ln for ln in node.rf('tailscale').stdout.splitlines()
            if ln.lstrip()[:1] in '\u25cf\u25b2\u2716' and ' tailscale ' in ln][0]
    assert status in line and words in line and 'a17 100.64.0.7' in line, line


def test_key_expiry_turned_off_is_all_good(node, tailnet):
    tailnet.state('Running', None)
    report = node.rf('tailscale')
    assert report.returncode == 0, report.out
    assert 'running as a17 100.64.0.7; key expiry disabled' in report.stdout
    assert 'Disable key expiry' not in report.stdout


def test_renew_reauthenticates_on_the_daemons_socket_keeping_the_nodes_settings(node, tailnet):
    tailnet.state('NeedsLogin', timedelta(hours=-1))
    tailnet.state('Running', timedelta(days=180), path='renewed.json')
    (tailnet.dir / 'flags-needed').touch()
    proc = node.rf('tailscale', 'renew')
    assert proc.returncode == 0, proc.out
    assert 'https://login.tailscale.com/a/0123456789' in proc.stdout, 'the login link reaches the screen'
    calls = tailnet.calls.read_text().splitlines()
    ups = [c for c in calls if ' up ' in f' {c} ']
    assert ups[0] == f'--socket {tailnet.socket} up --force-reauth'
    assert ups[1] == f'--socket {tailnet.socket} up --force-reauth --accept-routes --hostname=a17'
    assert 'expires in 179d' in proc.stdout or 'expires in 180d' in proc.stdout


def test_renew_never_runs_a_suggested_command_that_is_not_plain_flags(node, tailnet):
    tailnet.state('NeedsLogin', timedelta(hours=-1))
    (tailnet.dir / 'flags-needed').touch()
    (tailnet.dir / 'needs-flags.txt').write_text(
        TS_NEEDS_FLAGS.replace('--hostname=a17', "--hostname='a17; touch PWNED'"))
    proc = node.rf('tailscale', 'renew')
    assert proc.returncode == 4
    assert 'run the command Tailscale printed above' in proc.stdout
    assert len([c for c in tailnet.calls.read_text().splitlines() if ' up ' in f' {c} ']) == 1
    assert not list(node.tmp.rglob('PWNED'))


def test_a_tailscale_wrapper_that_passes_the_socket_itself(node, tailnet):
    # On PATH, tailscale is a wrapper adding --socket: a second --socket is refused
    # ("flag provided multiple times"), so rf calls it without one.
    (tailnet.dir / 'wrapper').touch()
    tailnet.state('NeedsLogin', timedelta(hours=-1))
    tailnet.state('Running', timedelta(days=180), path='renewed.json')
    report = node.rf('tailscale')
    assert 'the node key has expired' in report.stdout, report.out
    assert 'passes --socket itself' in report.stdout
    renew = node.rf('tailscale', 'renew')
    assert renew.returncode == 0, renew.out
    ups = [c for c in tailnet.calls.read_text().splitlines() if ' up ' in f' {c} ']
    assert ups == ['up --force-reauth'], ups


def test_doctor_names_the_lock_by_its_full_path(node):
    lock = node.repo / 'core' / 'requirements.txt'
    name = 'cryptography'

    # The lock asks for what this Python has, but 0.0.1 of cryptography: other packages
    # that differ (a phone's Python drifts from the lock) are listed first and would push
    # cryptography out of the three the doctor names.
    def pin(match: re.Match) -> str:
        try:
            have = metadata.version(match.group(1))
        except metadata.PackageNotFoundError:
            return match.group(0)
        return f'{match.group(1)}=={"0.0.1" if match.group(1) == name else have}'

    lock.write_text(re.sub(r'^([A-Za-z0-9][A-Za-z0-9_.-]*)==([^\s;\\]+)', pin, lock.read_text(), flags=re.M))
    proc = node.rf('doctor', PYTHON=sys.executable)
    assert f'{name} ' in proc.stdout and '(locked 0.0.1)' in proc.stdout, proc.stdout
    assert 'every other app on this Python' in proc.stdout
    assert f'fix: python -m pip install --require-hashes -r {lock}' in proc.stdout
