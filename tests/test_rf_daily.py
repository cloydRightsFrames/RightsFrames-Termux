"""termux/rf-daily.sh against a real sealed ledger and a local stand-in for GitHub.

The ledger is built, sealed and pinned with the project's own tools; GitHub is a bare
repository reached through url.<path>.insteadOf, so the origin pin is checked exactly as on
the phone. The run environment carries no RF_DATA_DIR, RF_PINS_FILE or
RF_KEY_PASSPHRASE_FILE, as under cron, so the script's own defaults are what is tested.
Termux:API, crontab and termux-services are stand-ins on PATH.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tsa_stub  # noqa: E402
from conftest import node_free_path  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'termux' / 'rf-daily.sh'
GITHUB_URL = 'https://github.com/cloydRightsFrames/RightsFrames-Termux.git'
BRANCH = 'rf-node-pins'
TAG = '# RightsFrames-Termux rf-daily'
CATCH_UP_TAG = f'{TAG} catch-up'
BASH = shutil.which('bash')
pytestmark = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or shutil.which('git') is None,
    reason='rf-daily targets Termux (Linux or Android, with bash and git)')

CREDENTIAL_VARS = ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'GITHUB_TOKEN', 'GH_TOKEN',
                   'AWS_SECRET_ACCESS_KEY', 'RF_KEY_PASSPHRASE')
FAKE_AWS = 'AK' + 'IA' + 'Z3K9' * 4

MAKE_LEDGER = """
import sys
sys.path.insert(0, '.')
from core import rf_core
rf_core.init_db()
for n in range(3):
    rf_core.append_entry('test.event', {'n': n})
rf_core.create_anchor()
"""


def stamp(hours_ago: float) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours_ago)).strftime('%Y-%m-%dT%H:%M:%SZ')


class Phone:
    def __init__(self, tmp: Path, pq: bool = False):
        self.tmp = tmp
        self.home = tmp / 'home'
        self.stubs = tmp / 'stubs'
        self.prefix = tmp / 'prefix'
        self.bare = tmp / 'github.git'
        self.repo = tmp / 'checkout'
        self.data = self.home / 'rightsframes-data'
        self.secrets = self.home / '.rightsframes' / 'secrets'
        self.pins = self.home / '.rightsframes' / 'node-pins.jsonl'
        self.daily = self.home / '.rightsframes' / 'daily'
        self.notes = tmp / 'notifications.log'
        self.crontab = tmp / 'crontab.txt'
        self.wake_log = tmp / 'wake-lock.log'
        for path in (self.home, self.stubs, self.prefix / 'bin'):
            path.mkdir(parents=True)
        self.data.mkdir(mode=0o700)
        self.secrets.mkdir(parents=True, mode=0o700)
        self.env = {k: v for k, v in os.environ.items()
                    if (not k.startswith(('GIT_', 'RF_')) or k == 'RF_SIGNATURE_SUITE')
                    and k not in CREDENTIAL_VARS}
        self.env.update(
            HOME=str(self.home), PREFIX=str(self.prefix), PATH=f'{self.stubs}:{node_free_path(os.environ["PATH"])}',
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
            GIT_AUTHOR_NAME='node', GIT_AUTHOR_EMAIL='node@example.invalid',
            GIT_COMMITTER_NAME='node', GIT_COMMITTER_EMAIL='node@example.invalid',
            RF_PQ_SIGNING='on' if pq else 'off', RF_REPO_DIR=str(self.repo), RF_DAILY_RETRY_DELAYS='0',
            # Off unless a test turns it on with local stand-in services: no test reaches a real TSA.
            RF_TSA_URLS='', no_proxy='127.0.0.1,localhost', NO_PROXY='127.0.0.1,localhost')
        self.stub('sshd', 'exit 1\n')
        self.stub('apt-mark', 'exit 0\n')
        self.stub('termux-notification', f'printf "%s\\n" "$*" >> {self.notes}\n')
        self.stub('termux-notification-remove', f'echo "remove $*" >> {self.notes}\n')
        self.stub('crontab', f"""
if [ "$1" = "-l" ]; then
  [ -f {self.crontab} ] || {{ echo "no crontab for node" >&2; exit 1; }}
  cat {self.crontab}
elif [ "$1" = "-" ]; then
  cat > {self.crontab}
else
  exit 2
fi
""")
        self.stub('termux-wake-lock', f'echo lock >> {self.wake_log}\n')  # never this machine's own
        self.stub('pgrep', 'exit 1\n')
        self.stub('sv-enable', f'echo "sv-enable $*" >> {self.tmp / "sv.log"}\n')

        subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', str(self.bare)],
                       env=self.env, check=True, capture_output=True)
        self.repo.mkdir()
        self.git('init', '-q', '-b', 'main')
        (self.repo / 'README.md').write_text('node\n')
        self.git('remote', 'add', 'origin', GITHUB_URL)
        self.git('config', f'url.{self.bare}.insteadOf', GITHUB_URL)

        # The phone today: a sealed ledger with one anchor, pinned into the checkout.
        passphrase = self.secrets / 'rf_key_passphrase'
        passphrase.write_text('correct horse battery staple\n')
        passphrase.chmod(0o600)
        build = {**self.env, 'RF_DATA_DIR': str(self.data), 'RF_KEY_PASSPHRASE_FILE': str(passphrase)}
        # With a passphrase configured, rf_core seals the keys as it creates them.
        self.python(build, '-c', MAKE_LEDGER)
        (self.repo / 'pins').mkdir()
        self.python({**build, 'RF_REQUIRE_SEALED_KEYS': '1'}, 'tools/rf_pin_anchor.py', 'pin',
                    '--pins', str(self.repo / 'pins' / 'node-pins.jsonl'))
        self.git('add', 'README.md', 'pins/node-pins.jsonl')
        self.git('commit', '-q', '-m', 'init')
        self.git('update-ref', 'refs/remotes/origin/main', 'HEAD')

    def git(self, *args: str) -> str:
        return subprocess.run(['git', *args], cwd=self.repo, env=self.env, check=True,
                              text=True, capture_output=True).stdout.strip()

    def github(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(['git', '--git-dir', str(self.bare), *args], env=self.env,
                              check=check, capture_output=True)

    def python(self, env: dict, *args: str) -> str:
        return subprocess.run([sys.executable, *args], cwd=ROOT, env=env, check=True,
                              text=True, capture_output=True).stdout

    def stub(self, name: str, body: str) -> None:
        path = self.stubs / name
        path.write_text(f'#!{BASH}\n' + body)
        path.chmod(0o755)

    def run(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        proc = subprocess.run([BASH, str(SCRIPT), *args], cwd=self.tmp, env={**self.env, **env},
                              text=True, capture_output=True, timeout=600)
        proc.out = proc.stdout + proc.stderr
        return proc

    def tip(self) -> str | None:
        proc = self.github('rev-parse', '-q', '--verify', f'refs/heads/{BRANCH}', check=False)
        return proc.stdout.decode().strip() or None

    def published(self) -> bytes:
        return self.github('show', f'{BRANCH}:node-pins.jsonl').stdout

    def proofs(self, commit: str | None = None) -> dict[str, str]:
        """Published proof file name -> blob id."""
        proc = self.github('ls-tree', f'{commit or BRANCH}:proofs', check=False)
        return {line.split('\t')[1]: line.split()[2]
                for line in proc.stdout.decode().splitlines() if line}

    def timestamps(self, commit: str | None = None) -> dict[str, str]:
        """Published time-stamp token file name -> blob id."""
        proc = self.github('ls-tree', f'{commit or BRANCH}:timestamps', check=False)
        return {line.split('\t')[1]: line.split()[2]
                for line in proc.stdout.decode().splitlines() if line}

    def revocation(self, commit: str | None = None) -> dict[str, str]:
        """Published revocation evidence file name -> blob id."""
        proc = self.github('ls-tree', f'{commit or BRANCH}:revocation', check=False)
        return {line.split('\t')[1]: line.split()[2]
                for line in proc.stdout.decode().splitlines() if line}

    def anchor_hashes(self) -> dict[int, str]:
        return {json.loads(line)['seq']: json.loads(line)['anchor_hash']
                for line in self.pins.read_text().splitlines() if line.strip()}

    def parents(self, commit: str) -> list[str]:
        return self.github('rev-list', '--parents', '-n', '1', commit).stdout.decode().split()[1:]

    def anchors(self) -> list[dict]:
        path = self.data / 'anchors.jsonl'
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]

    def pin_seqs(self) -> list[int]:
        return [json.loads(line)['seq'] for line in self.pins.read_text().splitlines() if line.strip()]

    def entry_types(self) -> list[str]:
        with contextlib.closing(sqlite3.connect(self.data / 'ledger.db')) as conn:
            return [row[0] for row in conn.execute('SELECT entry_type FROM ledger_entries ORDER BY id')]

    def status(self) -> dict:
        return json.loads((self.daily / 'last-run.json').read_text())

    def last_run(self, hours_ago: float, **values) -> None:
        """Make the last daily run one that ended then, and in this way."""
        path = self.daily / 'last-run.json'
        status = self.status() if path.exists() else {'result': 'ok', 'published_commit': 'c' * 40, 'anchor_seq': 1}
        self.daily.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({**status, **values, 'finished_at': stamp(hours_ago)}, indent=2, sort_keys=True) + '\n')

    def wake_locks(self) -> int:
        return len(self.wake_log.read_text().splitlines()) if self.wake_log.exists() else 0

    def notifications(self) -> str:
        return self.notes.read_text() if self.notes.exists() else ''

    def log(self) -> str:
        return (self.daily / 'rf-daily.log').read_text()


@pytest.fixture
def phone(tmp_path):
    return Phone(tmp_path)


def test_first_run_migrates_checkout_pins_anchors_and_creates_the_branch(phone):
    migrated = (phone.repo / 'pins' / 'node-pins.jsonl').read_bytes()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert phone.pin_seqs() == [1, 2]
    local = phone.pins.read_bytes()
    assert local.startswith(migrated), 'the checkout pins are carried over byte for byte'
    assert phone.published() == local
    tip = phone.tip()
    assert phone.parents(tip) == [], 'the first publish is a root commit'
    message = phone.github('log', '-1', '--format=%B', tip).stdout.decode()
    assert message.startswith('pins: node anchor #2')
    tree = phone.github('ls-tree', '--name-only', tip).stdout.decode().split()
    assert tree == ['README.md', 'node-pins.jsonl']
    # This ledger signs Ed25519-only anchors, which an append-only proof cannot cover.
    assert 'not hybrid' in proc.out and phone.proofs() == {}
    assert 'off (RF_TSA_URLS is empty)' in proc.out and phone.timestamps() == {}

    # The attestation is recorded first, so the new anchor covers it.
    types = phone.entry_types()
    assert types[-2:] == ['node.attestation', 'audit.cli']
    assert phone.anchors()[-1]['ledger_count'] == len(types)

    status = phone.status()
    assert status['result'] == 'ok' and status['exit_code'] == 0
    assert status['anchor_seq'] == 2 and status['published_commit'] == tip
    assert status['attestation_entry'] == len(types) - 1
    assert (phone.daily / 'last-run.json').stat().st_mode & 0o777 == 0o600
    assert phone.notifications().strip() == 'remove rf-daily', 'success clears, never posts'
    assert 'published' in proc.out and 'fast-forward' in proc.out


def test_next_run_fast_forwards_the_published_branch(phone):
    assert phone.run().returncode == 0
    first = phone.tip()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    second = phone.tip()
    assert second != first
    assert phone.parents(second) == [first]
    assert phone.pin_seqs() == [1, 2, 3]
    assert phone.published() == phone.pins.read_bytes()
    assert 'extends GitHub\'s 2' in proc.out


@pytest.mark.parametrize('damage', ['rewrite', 'truncate'])
def test_pins_that_do_not_extend_github_are_refused_before_anything_is_signed(phone, damage):
    assert phone.run().returncode == 0
    assert phone.run().returncode == 0
    lines = phone.pins.read_text().splitlines(keepends=True)
    if damage == 'rewrite':
        record = json.loads(lines[0])
        record['pinned_at'] = '2026-01-01T00:00:00.000000Z'
        lines[0] = json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n'
    else:
        lines = lines[:1]
    phone.pins.write_text(''.join(lines))
    anchors, tip, entries = len(phone.anchors()), phone.tip(), len(phone.entry_types())

    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert 'does not extend GitHub' in proc.out and 'nothing anchored or pushed' in proc.out
    assert len(phone.anchors()) == anchors and phone.tip() == tip
    assert len(phone.entry_types()) == entries, 'not even the attestation is recorded'
    assert phone.status()['result'] == 'attention'
    assert 'attention' in phone.notifications()


def test_a_missing_pins_file_is_restored_from_github(phone):
    assert phone.run().returncode == 0
    published = phone.published()
    phone.pins.unlink()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert 'restored 2 pin(s) from GitHub' in proc.out
    assert phone.pins.read_bytes().startswith(published)
    assert phone.pin_seqs() == [1, 2, 3]


def test_a_tampered_ledger_stops_the_run_before_anchoring(phone):
    assert phone.run().returncode == 0
    with contextlib.closing(sqlite3.connect(phone.data / 'ledger.db')) as conn, conn:
        # Canonical JSON, so only the hash chain can catch it.
        conn.execute('UPDATE ledger_entries SET payload = ? WHERE id = 2',
                     (json.dumps({'n': 99}, sort_keys=True, separators=(',', ':')),))
    anchors, tip = len(phone.anchors()), phone.tip()
    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert 'does not verify' in proc.out and 'nothing anchored or pushed' in proc.out
    assert len(phone.anchors()) == anchors and phone.tip() == tip
    assert 'attention --content does not verify: verification against pins failed' in phone.notifications()


def test_private_parts_whose_time_has_come_are_erased_by_the_daily_run(phone):
    assert phone.run().returncode == 0
    write = ("import sys; sys.path.insert(0, 'core'); import rf_core, rf_private\n"
             "for name, days in (('Jane Roe', 1), ('John Doe', 30)):\n"
             "    part = rf_private.seal({'who': name})\n"
             "    with rf_core.write_transaction() as conn:\n"
             "        made = rf_core.append_entry_in(conn, 'case.note', rf_private.payload_with({}, part))\n"
             "        rf_private.keep(conn, made['id'], part, None, days)\n"
             "    conn.close()\n")
    phone.python({**phone.env, 'RF_DATA_DIR': str(phone.data)}, '-c', write)
    with contextlib.closing(sqlite3.connect(phone.data / 'ledger.db')) as conn, conn:
        conn.execute("UPDATE private_parts SET erase_after = '2026-01-01T00:00:00Z' WHERE content LIKE '%Roe%'")
    proc = phone.run()
    assert proc.returncode == 0 and '1 private part(s) erased: their time had come' in proc.out, proc.out
    held = b''.join(path.read_bytes() for path in phone.data.glob('ledger.db*'))
    assert b'Jane Roe' not in held and b'John Doe' in held
    # The anchor of the day covers the entry that says so.
    assert phone.anchors()[-1]['ledger_count'] > phone.entry_types().index('private.erased') + 1
    proc = phone.run()
    assert proc.returncode == 0 and 'private' not in proc.out, proc.out


def test_an_anchor_log_torn_by_a_power_loss_is_repaired_and_the_day_is_anchored(phone):
    assert phone.run().returncode == 0
    log = phone.data / 'anchors.jsonl'
    whole = log.read_bytes()
    log.write_bytes(whole + b'{"schema":"rf.anc')
    proc = phone.run(RF_ANCHOR_AUTO_REPAIR='off')
    assert proc.returncode == 4 and 'run tools/rf_repair_anchor_log.py' in proc.out
    assert log.read_bytes().endswith(b'{"schema":"rf.anc')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert 'cut short by a crash' in proc.out
    assert log.read_bytes().startswith(whole) and phone.pin_seqs() == [1, 2, 3]
    assert phone.entry_types().count('maintenance.anchor_log.repaired') == 1


def test_a_torn_log_that_also_lost_a_pinned_anchor_is_still_refused(phone):
    assert phone.run().returncode == 0
    log, tip = phone.data / 'anchors.jsonl', phone.tip()
    log.write_bytes(log.read_bytes()[:-40])  # the tear reaches into pinned anchor 2
    proc = phone.run()
    assert proc.returncode == 4 and 'does not verify' in proc.out, proc.out
    assert len(phone.anchors()) == 1 and phone.tip() == tip


def test_unreachable_github_keeps_the_pin_and_the_next_run_pushes_it(phone):
    assert phone.run().returncode == 0
    before = phone.tip()
    phone.git('config', '--unset', f'url.{phone.bare}.insteadOf')
    phone.git('config', f'url.{phone.tmp / "offline.git"}.insteadOf', GITHUB_URL)
    proc = phone.run()
    assert proc.returncode == 5, proc.out
    assert 'GitHub unreachable' in proc.out
    assert re.search(r'push to rf-node-pins failed: .*offline\.git.* \(see ~/\.rightsframes/daily/rf-daily\.log\)', proc.out), proc.out
    assert phone.pin_seqs() == [1, 2, 3], 'the pin is kept on the phone'
    assert phone.tip() == before
    assert phone.status()['result'] == 'not_pushed'
    assert 'not_pushed' in phone.notifications()

    # With no internet at all, that is what it says: nobody looks for a fault that there is not.
    phone.git('config', '--unset', f'url.{phone.tmp / "offline.git"}.insteadOf')
    phone.git('config', 'url.https://nobody.invalid/.insteadOf', GITHUB_URL)
    phone.git('config', 'remote.origin.proxy', '')
    proc = phone.run()
    assert proc.returncode == 5 and 'this phone has no internet; pin #4 is kept on the phone' in proc.out, proc.out
    assert 'this phone has no internet' in phone.run('status').out
    phone.git('config', '--unset', 'url.https://nobody.invalid/.insteadOf')
    phone.git('config', f'url.{phone.tmp / "offline.git"}.insteadOf', GITHUB_URL)

    phone.git('config', '--unset', f'url.{phone.tmp / "offline.git"}.insteadOf')
    phone.git('config', f'url.{phone.bare}.insteadOf', GITHUB_URL)
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert phone.pin_seqs() == [1, 2, 3, 4, 5]
    assert phone.published() == phone.pins.read_bytes()
    assert phone.parents(phone.tip()) == [before]


def test_a_branch_rf_daily_did_not_write_is_never_pushed_over(phone):
    other = phone.tmp / 'other'
    subprocess.run(['git', 'init', '-q', '-b', BRANCH, str(other)], env=phone.env, check=True)
    (other / 'notes.txt').write_text('someone else\n')
    subprocess.run(['git', 'add', 'notes.txt'], cwd=other, env=phone.env, check=True)
    subprocess.run(['git', 'commit', '-q', '-m', 'other'], cwd=other, env=phone.env, check=True)
    subprocess.run(['git', 'push', '-q', str(phone.bare), f'{BRANCH}:{BRANCH}'], cwd=other,
                   env=phone.env, check=True, capture_output=True)
    tip, anchors = phone.tip(), len(phone.anchors())
    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert 'has no node-pins.jsonl' in proc.out
    assert phone.tip() == tip and len(phone.anchors()) == anchors


def test_a_failing_attestation_check_is_reported_but_the_day_is_still_anchored(phone):
    env_file = phone.home / 'app' / '.env'
    env_file.parent.mkdir()
    env_file.write_text(f'AWS_ACCESS_KEY_ID={FAKE_AWS}\n')
    env_file.chmod(0o644)
    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert 'secrets.files' in proc.out
    assert phone.published() == phone.pins.read_bytes(), 'anchored and published anyway'
    status = phone.status()
    assert status['result'] == 'attention' and status['anchor_seq'] == 2
    assert any('secrets.files' in line for line in status['attention'])
    assert 'secrets.files' in phone.notifications()
    for text in (proc.out, phone.log(), json.dumps(status), phone.notifications()):
        assert FAKE_AWS not in text


def test_anchor_mode_publishes_without_standing_in_for_the_daily_run(phone):
    first = phone.run('anchor')
    assert first.returncode == 0, first.out
    assert phone.published() == phone.pins.read_bytes() and 'left to the daily run' in first.out
    assert not (phone.daily / 'last-run.json').exists() and 'node.attestation' not in phone.entry_types()
    status = json.loads((phone.daily / 'last-anchor.json').read_text())
    assert status['result'] == 'ok' and status['anchor_seq'] == 2 and status['published_commit'] == phone.tip()
    assert status['attestation'] is None
    # The daily run's failure stays on the screen until a daily run succeeds.
    assert phone.run(RF_KEY_PASSPHRASE_FILE=str(phone.tmp / 'nowhere')).returncode == 1
    daily, shown = phone.status(), phone.notifications()
    assert daily['result'] == 'error' and 'is not readable' in shown
    assert phone.run('anchor').returncode == 0
    assert phone.run('anchor', RF_KEY_PASSPHRASE_FILE=str(phone.tmp / 'nowhere')).returncode == 1
    assert phone.status() == daily and phone.notifications() == shown
    assert phone.run().returncode == 0 and phone.status()['result'] == 'ok'


def test_a_run_waits_for_the_one_before_it(phone):
    phone.daily.mkdir(parents=True)
    env = {**phone.env, 'SCRIPT': str(SCRIPT), 'LOCK': str(phone.daily / 'lock')}
    both = subprocess.run([BASH, '-c', 'flock "$LOCK" sleep 2 & sleep 0.5; "$BASH" "$SCRIPT" anchor'], env=env,
                          text=True, capture_output=True, timeout=300)
    assert both.returncode == 0 and 'another rf-daily is running; waiting' in both.stdout, both.stdout + both.stderr
    assert phone.published() == phone.pins.read_bytes()


# ------------------------------------------------ nights the phone sleeps through ---

def test_a_night_the_phone_slept_through_is_made_up_once(phone):
    assert phone.run().returncode == 0
    assert phone.pin_seqs() == [1, 2]
    # Twice an hour cron asks. On a day that has its run, that does nothing and says nothing.
    quiet = phone.run('catch-up')
    assert (quiet.returncode, quiet.out) == (0, '')
    assert phone.pin_seqs() == [1, 2]

    phone.last_run(hours_ago=27)
    proc = phone.run('catch-up')
    assert proc.returncode == 0, proc.out
    assert 'the last run ended at' in proc.out and 'making up for it now' in proc.out
    assert phone.pin_seqs() == [1, 2, 3]
    assert phone.published() == phone.pins.read_bytes()
    assert phone.status()['result'] == 'ok' and phone.status()['anchor_seq'] == 3
    assert phone.entry_types().count('node.attestation') == 2, 'the whole daily run, attestation included'
    assert phone.run('catch-up').out == '' and phone.pin_seqs() == [1, 2, 3]


def switched_on(phone, hours_ago: float) -> str:
    """Let the phone's clock say that it was switched on then."""
    then = stamp(hours_ago)
    phone.stub('python3', f"""case "$1 $2" in
  -c*CLOCK_BOOTTIME*) if [[ {then} > $3 ]]; then echo {then}; fi ;;
  *) exec {sys.executable} "$@" ;;
esac
""")
    return then


def test_a_restart_of_the_phone_is_named_as_the_reason(phone):
    # As a phone did it on 2026-12-30: it restarted an hour before the run, and nobody opened Termux.
    assert phone.run().returncode == 0
    phone.last_run(hours_ago=40)
    ended, restarted = phone.status()['finished_at'], switched_on(phone, 30)
    assert f'the phone was restarted at {restarted}, after the last run' in phone.run('status').out
    proc = phone.run('catch-up')
    assert proc.returncode == 0, proc.out
    why = f'the last run ended at {ended}, and the phone was restarted at {restarted}: making up for it now'
    assert why in proc.out and f' CATCH-UP {why}\n' in phone.log()
    assert 'was restarted' not in phone.run('status').out, 'there was a run since'

    # A phone that slept, and one whose clock says nothing.
    phone.last_run(hours_ago=29)
    assert 'was restarted' not in phone.run('status').out
    proc = phone.run('catch-up')
    assert proc.returncode == 0 and 'making up for it now' in proc.out and 'was restarted' not in proc.out
    phone.stub('python3', f'case "$2" in *CLOCK_BOOTTIME*) exit 1 ;; *) exec {sys.executable} "$@" ;; esac\n')
    phone.last_run(hours_ago=40)
    assert phone.run('status').returncode == 0
    proc = phone.run('catch-up')
    assert proc.returncode == 0 and 'making up for it now' in proc.out and 'was restarted' not in proc.out


def test_the_phones_clock_says_when_it_was_switched_on():
    program = re.search(r"readonly PY_RESTARTED='\n(.*?)'\n", SCRIPT.read_text(encoding='utf-8'), re.S)[1]
    def ask(ended: str) -> str:
        return subprocess.run([sys.executable, '-c', program, ended], capture_output=True, text=True, check=True).stdout.strip()

    on = dt.datetime.strptime(ask('2000-01-01T00:00:00Z'), '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
    measured = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
    assert abs(on.timestamp() - measured) < 5
    assert ask('2999-01-01T00:00:00Z') == ''


@pytest.mark.parametrize('hours, last, due', [
    (23.9, {}, False),   # tonight's own run is still to come
    (24.2, {}, True),
    # An alarm about a day that was published: the next night looks again.
    (12, {'result': 'attention'}, False),
    # No anchor went out, whatever the reason: again after two hours, not at once.
    (1.9, {'result': 'attention', 'published_commit': None, 'anchor_seq': None}, False),
    (2.1, {'result': 'attention', 'published_commit': None, 'anchor_seq': None}, True),
    (1.9, {'result': 'error', 'published_commit': None, 'anchor_seq': None}, False),
    (2.1, {'result': 'error', 'published_commit': None, 'anchor_seq': None}, True),
    (1.9, {'result': 'not_pushed', 'published_commit': None}, False),
    (2.1, {'result': 'not_pushed', 'published_commit': None}, True),
])
def test_catch_up_runs_the_day_only_when_it_is_overdue(phone, hours, last, due):
    phone.last_run(hours, **last)
    # Without a ledger a run stops as soon as it has started, which is all this looks at.
    proc = phone.run('catch-up', RF_DATA_DIR=str(phone.tmp / 'nowhere'))
    assert ('── RightsFrames daily' in proc.out) is due, proc.out
    assert proc.returncode == (1 if due else 0)
    if due:
        assert '--alert-once' in phone.notifications(), 'failing every two hours makes one sound, not twelve a day'


def test_an_anchor_that_could_not_be_pushed_is_published_once_the_phone_is_online(phone):
    assert phone.run().returncode == 0
    away = phone.tmp / 'unreachable'
    phone.bare.rename(away)
    assert phone.run().returncode == 5
    assert phone.pin_seqs() == [1, 2, 3]
    attested = {key: phone.status()[key] for key in ('attestation', 'attestation_entry')}
    assert all(attested.values())
    phone.last_run(hours_ago=5)
    proc = phone.run('catch-up')
    assert (proc.returncode, proc.out) == (0, ''), 'still offline: nothing to try'

    away.rename(phone.bare)
    proc = phone.run('catch-up')
    assert proc.returncode == 0, proc.out
    assert 'did not publish its anchor: publishing it now' in proc.out
    assert phone.pin_seqs() == [1, 2, 3] and phone.published() == phone.pins.read_bytes()
    assert phone.entry_types().count('node.attestation') == 2, 'one for each day, none for the second try'
    status = phone.status()
    assert (status['result'], status['anchor_seq'], status['published_commit']) == ('ok', 3, phone.tip())
    assert {key: status[key] for key in attested} == attested
    assert phone.github('log', '-1', '--format=%s', BRANCH).stdout.decode().strip() == 'pins: node anchor #3'


def test_a_push_that_github_refuses_is_repeated_without_a_new_anchor(phone):
    # An expired token: GitHub answers, and takes nothing. The day also had a failing check.
    hook = phone.bare / 'hooks' / 'pre-receive'
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f'#!{BASH}\nexit 1\n')
    hook.chmod(0o755)
    assert phone.run().returncode == 5
    alarm = 'attest: ports 8765 open · tailnet'
    phone.last_run(hours_ago=3, attention=[alarm, 'pins not pushed to GitHub; the next run retries'])
    for _ in range(2):
        proc = phone.run('catch-up')
        assert proc.returncode == 5 and '#2 over' in proc.out, proc.out
        assert phone.pin_seqs() == [1, 2] and phone.entry_types().count('node.attestation') == 1
        assert phone.run('catch-up').out == '', 'not again within two hours'
        phone.last_run(hours_ago=3)
    hook.unlink()
    proc = phone.run('catch-up')
    assert proc.returncode == 4 and phone.published() == phone.pins.read_bytes(), proc.out
    assert phone.status()['attention'] == [alarm], 'the day is out, its alarm stays'
    assert phone.run('catch-up').out == ''


def test_the_first_run_is_the_timers_or_yours(phone):
    proc = phone.run('catch-up')
    assert (proc.returncode, proc.out) == (0, '')
    assert phone.tip() is None


def test_a_run_android_stopped_is_made_up_and_named(phone):
    # As a phone left it on 2026-12-24: the run began when it woke at 6:20, and no more.
    phone.last_run(hours_ago=30)
    log = (f'{stamp(30.1)} START rf-daily 1.5.0 data=x\n{stamp(30)} END rc=0 result=ok seq=1\n'
           '%s START rf-daily 1.5.0 data=x\n  check: trust_level: anchor_pinned\n')
    (phone.daily / 'rf-daily.log').write_text(log % stamp(1.9))
    assert phone.run('catch-up').out == '', 'if every run is stopped, not every half hour one more'
    began = stamp(2.1)
    (phone.daily / 'rf-daily.log').write_text(log % began)
    proc = phone.run('catch-up')
    assert proc.returncode == 0, proc.out
    assert f'the run that started at {began} never ended' in proc.out
    assert phone.pin_seqs() == [1, 2]
    phone.last_run(hours_ago=30)
    assert 'never ended' not in phone.run('catch-up').out


def together(phone, first: str, then: str) -> str:
    """Start one run, and others while it is at work; what cron.out and the terminal got."""
    running, cron_out = phone.tmp / 'running', phone.daily / 'cron.out'
    phone.stub('termux-wake-lock', f'touch {running}; sleep 1\n')
    phone.daily.mkdir(parents=True, exist_ok=True)
    script = f'''rf() {{ "$BASH" {SCRIPT} "$@"; }}; cron() {{ rf "$@" >>{cron_out} 2>&1; }}
{first} & until [ -e {running} ]; do sleep 0.02; done; {then}; wait'''
    proc = subprocess.run([BASH, '-c', script], text=True, capture_output=True, timeout=300, cwd=phone.tmp, env=phone.env)
    return (cron_out.read_text() if cron_out.exists() else '') + proc.stdout + proc.stderr


def test_a_phone_that_wakes_up_makes_one_run_of_all_the_timers_it_missed(phone):
    # Cron then starts the daily run and every catch-up it missed at once.
    phone.last_run(hours_ago=26.4)
    out = together(phone, 'cron catch-up', 'cron & for i in 1 2 3; do cron catch-up & done')
    assert out.count('── RightsFrames daily') == 1, out
    assert 'the other run has published the day: nothing left to do' in out
    assert phone.pin_seqs() == [1, 2] and phone.published() == phone.pins.read_bytes()


def test_a_run_you_ask_for_is_made_even_right_after_the_timers(phone):
    # As rf-kit does to publish a key rotation: the anchor it needs may be newer than the timer's.
    phone.last_run(hours_ago=26.4)
    out = together(phone, 'cron catch-up', 'rf | cat')
    assert 'another rf-daily is running; waiting' in out and 'nothing left to do' not in out, out
    assert phone.pin_seqs() == [1, 2, 3] and phone.published() == phone.pins.read_bytes()


def test_the_timers_run_does_the_day_even_right_after_a_seal(phone):
    assert phone.run().returncode == 0
    out = together(phone, 'rf anchor', 'cron')
    assert 'another rf-daily is running; waiting' in out and 'nothing left to do' not in out, out
    assert phone.pin_seqs() == [1, 2, 3, 4]
    assert phone.entry_types().count('node.attestation') == 2


def test_catch_up_leaves_a_run_that_is_under_way_alone(phone):
    import fcntl  # not on Windows, where this file is read and skipped

    phone.last_run(hours_ago=27)
    with (phone.daily / 'lock').open('w') as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        started = time.monotonic()
        proc = phone.run('catch-up')
    assert (proc.returncode, proc.out) == (0, '')
    assert time.monotonic() - started < 30, 'it does not wait for the lock'
    assert phone.tip() is None and not phone.pins.exists()


def test_a_run_keeps_the_phone_awake_and_a_new_crond_gets_the_lock_again(phone):
    assert phone.run().returncode == 0
    assert phone.wake_locks() == 1
    assert phone.run('anchor', RF_DAILY_WAKE_LOCK='off').returncode == 0
    assert phone.wake_locks() == 1
    assert phone.run('status').returncode == 0
    assert phone.wake_locks() == 1

    # Android stopped Termux and you opened it again: a new crond, and the lock is gone.
    phone.stub('pgrep', f'echo {os.getpid()}\n')
    for _ in range(2):  # but a lock you released yourself is not taken back every half hour
        assert phone.run('catch-up').out == ''
        assert phone.wake_locks() == 2
    phone.stub('pgrep', f'echo {os.getppid()}\n')
    assert phone.run('catch-up', RF_DAILY_WAKE_LOCK='off').out == '' and phone.wake_locks() == 2
    assert phone.run('catch-up').out == '' and phone.wake_locks() == 3


def test_a_wake_lock_that_fails_does_not_stop_the_run(phone):
    phone.stub('termux-wake-lock', 'exit 1\n')
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert 'termux-wake-lock failed' in proc.out
    phone.stub('pgrep', f'echo {os.getpid()}\n')
    assert phone.run('catch-up').out == '', 'not a line in the log every half hour'


def test_a_missing_passphrase_is_a_setup_error_that_notifies(phone):
    proc = phone.run(RF_KEY_PASSPHRASE_FILE=str(phone.tmp / 'nowhere'))
    assert proc.returncode == 1, proc.out
    assert 'is not readable' in proc.out
    assert phone.status()['result'] == 'error'
    assert 'error' in phone.notifications()
    assert phone.tip() is None


def test_install_is_idempotent_and_keeps_other_cron_jobs(phone):
    phone.crontab.write_text('0 * * * * echo other-job\n')
    (phone.home / '.bashrc').write_text('alias ll=ls\n')
    for _ in range(2):
        proc = phone.run('--install')
        assert proc.returncode == 0, proc.out
    jobs = phone.crontab.read_text().splitlines()
    assert jobs[0] == '0 * * * * echo other-job'
    ours = [line for line in jobs if line.endswith(TAG)]
    assert len(ours) == 1
    assert ours[0].startswith(f'17 3 * * * {BASH} {SCRIPT} >>')
    assert jobs[2:] == [f'7,37 0-23 * * * {BASH} {SCRIPT} catch-up >>{phone.daily}/cron.out 2>&1 {CATCH_UP_TAG}']
    # Taken while you look at the screen, since Android may ask there about the battery.
    assert phone.wake_locks() == 2 and 'Battery, Unrestricted' in proc.out
    bashrc = (phone.home / '.bashrc').read_text().splitlines()
    assert bashrc.count(f'export RF_PINS_FILE="$HOME/.rightsframes/node-pins.jsonl" {TAG}') == 1
    assert bashrc[0] == 'alias ll=ls'
    link = phone.prefix / 'bin' / 'rf-daily'
    assert link.is_symlink() and link.resolve() == SCRIPT.resolve()
    assert 'sv-enable crond' in (phone.tmp / 'sv.log').read_text()

    proc = phone.run('--install', RF_DAILY_SCHEDULE='5 22 * * *')
    assert proc.returncode == 0, proc.out
    ours = [line for line in phone.crontab.read_text().splitlines() if line.endswith(TAG)]
    assert len(ours) == 1 and ours[0].startswith('5 22 * * * ')
    # The time you chose stays when it is installed again, as rf doctor may ask for.
    chosen = phone.crontab.read_text()
    assert '\n25,55 0-23 * * * ' in chosen
    # A timer that is already right is neither written nor saved again.
    saved = sorted(phone.daily.glob('crontab.before-*'))
    phone.crontab.chmod(0o400)
    proc = phone.run('--install')
    assert proc.returncode == 0 and 'previous crontab saved' not in proc.out, proc.out
    assert phone.crontab.read_text() == chosen and sorted(phone.daily.glob('crontab.before-*')) == saved


@pytest.mark.parametrize('schedule', ['17 3 * * 0', '17 3,15 * * *', '17 */6 * * *'])
def test_catch_up_is_only_for_a_run_once_a_day(phone, schedule):
    assert phone.run('--install').returncode == 0
    assert CATCH_UP_TAG in phone.crontab.read_text()
    assert phone.run('--install', RF_DAILY_SCHEDULE=schedule).returncode == 0
    (job,) = phone.crontab.read_text().splitlines()
    assert job.startswith(f'{schedule} ') and job.endswith(TAG)
    assert 'catch-up' not in phone.run('status').out


def test_install_replaces_only_its_own_lines_never_another_tools_rf_daily(phone):
    # The phone's real crontab: another tool's daily job with the same "# rf-daily" tag,
    # plus this script's line as rf-daily 1.0.0 wrote it.
    foreign = ('7 8 * * * /data/data/com.termux/files/usr/bin/bash '
               '/data/data/com.termux/files/home/rf_scripts/rf-daily.sh now >/dev/null 2>&1 # rf-daily')
    legacy = f'17 3 * * * {BASH} {SCRIPT} >>{phone.daily}/cron.out 2>&1 # rf-daily'
    phone.crontab.write_text(f'{foreign}\n{legacy}\n')
    (phone.home / '.bashrc').write_text(
        'alias rfd="bash ~/rf_scripts/rf-daily.sh now" # rf-daily\n'
        'export RF_PINS_FILE="$HOME/.rightsframes/node-pins.jsonl" # rf-daily\n')

    proc = phone.run('--install')
    assert proc.returncode == 0, proc.out
    jobs = phone.crontab.read_text().splitlines()
    assert jobs[0] == foreign, "another tool's job is kept as it was"
    assert legacy not in jobs
    assert [line for line in jobs if line.endswith(TAG)] == [
        f'17 3 * * * {BASH} {SCRIPT} >>{phone.daily}/cron.out 2>&1 {TAG}']
    assert len(jobs) == 3 and jobs[2].endswith(CATCH_UP_TAG)
    assert 'kept 1 other job(s)' in proc.out
    (backup,) = phone.daily.glob('crontab.before-*')
    assert backup.read_text() == f'{foreign}\n{legacy}\n'
    assert backup.stat().st_mode & 0o777 == 0o600
    bashrc = (phone.home / '.bashrc').read_text().splitlines()
    assert bashrc == ['alias rfd="bash ~/rf_scripts/rf-daily.sh now" # rf-daily',
                      f'export RF_PINS_FILE="$HOME/.rightsframes/node-pins.jsonl" {TAG}']

    # status reads this script's line even though the other tool's job comes first.
    proc = phone.run('status')
    assert '17 3 * * * (cron)' in proc.out and '7 8 * * *' not in proc.out


# --------------------------------------------------------- Android's own alarm ---

ALARM = ['--job-id', '317', '--period-ms', '3600000', '--network', 'any',
         '--battery-not-low', 'false', '--persisted', 'true']


def android(phone, answer: str = 'Scheduling Job 317: script - response 1') -> Path:
    """Termux:API's job scheduler: it writes down what it was asked, and answers as the app does."""
    asked = phone.tmp / 'android.log'
    phone.stub('termux-job-scheduler', f'printf "%s\\n" "$*" >> {asked}\necho "{answer}"\n')
    return asked


def termux_services(phone) -> Path:
    """Termux's services, which take crond with them when Android stops Termux."""
    running = phone.tmp / 'crond-runs'
    phone.stub('pgrep', f'[ -e {running} ] && echo {os.getpid()}\n')
    profile = phone.prefix / 'etc' / 'profile.d' / 'start-services.sh'
    profile.parent.mkdir(parents=True)
    profile.write_text(f'export SVDIR=$PREFIX/var/service\ntouch {running}\n')
    return running


def ring(phone, **env: str) -> subprocess.CompletedProcess:
    """Android runs the script as it is, in an environment of its own, which names no TMPDIR."""
    (phone.prefix / 'tmp').mkdir(exist_ok=True)  # as Termux has it: there is no /tmp on a phone
    kept = {name: phone.env[name] for name in phone.env
            if name.startswith(('GIT_', 'RF_', 'no_proxy', 'NO_PROXY'))}
    return subprocess.run([str(phone.daily / 'wake')], cwd='/', text=True, capture_output=True, timeout=600,
                          env={**kept, 'PATH': phone.env['PATH'], **env})


def test_android_itself_wakes_the_daily_run(phone):
    asked, crond = android(phone), termux_services(phone)
    crond.touch()
    proc = phone.run('--install')
    assert proc.returncode == 0, proc.out
    assert 'last rang: not yet' in proc.out
    (line,) = asked.read_text().splitlines()
    words = line.split()
    wake = phone.daily / 'wake'
    assert words[words.index('--script') + 1] == str(wake) and wake.stat().st_mode & 0o777 == 0o700
    del words[words.index('--script'):words.index('--script') + 2]
    assert words == ALARM

    # Android stopped Termux at night: no crond, and nobody has opened Termux since.
    assert phone.run().returncode == 0
    phone.last_run(hours_ago=27)
    asked.write_text('')
    crond.unlink()
    phone.wake_log.unlink()
    published = phone.tip()
    proc, said = ring(phone), (phone.daily / 'cron.out').read_text()
    assert (proc.returncode, proc.stdout + proc.stderr) == (0, ''), said
    assert crond.exists(), "Termux's services run again"
    assert phone.status()['result'] == 'ok' and phone.tip() != published
    assert phone.wake_locks() >= 1, 'without the lock, Termux would end with the script'
    anchored = phone.status()['anchor_seq']
    assert anchored == 3

    # It rings every hour, and the day is done.
    proc = ring(phone)
    assert proc.returncode == 0 and phone.status()['anchor_seq'] == anchored
    assert (phone.daily / 'cron.out').read_text() == said, 'not a line every hour'
    assert re.search(r'alarm +Android.s own, .*last rang: \d{4}-', phone.run('status').out)

    # Each day's run sets the alarm anew, since Android forgets it with a forced stop.
    before = len(asked.read_text().splitlines())
    assert phone.run().returncode == 0
    assert len(asked.read_text().splitlines()) == before + 1
    assert phone.run('anchor').returncode == 0 and phone.run('catch-up').returncode == 0
    assert len(asked.read_text().splitlines()) == before + 1


def test_a_phone_that_was_set_up_before_the_alarm_gets_it_with_the_next_run(phone):
    termux_services(phone)
    assert phone.run('--install').returncode == 0
    assert not (phone.daily / 'wake').exists()
    assert 'nothing runs until you open it' in phone.run('status').out
    asked = android(phone)
    assert "Android's own is not set" in phone.run('status').out
    assert phone.run().returncode == 0
    assert (phone.daily / 'wake').exists() and len(asked.read_text().splitlines()) == 1
    # Without a timer of your own, a run by hand sets none.
    (phone.daily / 'wake').unlink()
    phone.crontab.unlink()
    assert phone.run().returncode == 0
    assert not (phone.daily / 'wake').exists() and len(asked.read_text().splitlines()) == 1


def test_the_alarm_is_your_choice_and_stays_it(phone):
    asked = android(phone)
    termux_services(phone)
    assert phone.run('--install').returncode == 0
    proc = phone.run('--install', RF_DAILY_ALARM='off')
    assert proc.returncode == 0 and 'as you chose' in proc.out, proc.out
    assert asked.read_text().splitlines()[-1] == '--cancel --job-id 317'
    assert not (phone.daily / 'wake').exists()
    cancelled = asked.read_text()
    assert 'as you chose' in phone.run('--install').out
    assert phone.run().returncode == 0
    assert asked.read_text() == cancelled, 'neither an update nor the daily run asks for it again'
    assert phone.run('--install', RF_DAILY_ALARM='on').returncode == 0
    assert (phone.daily / 'wake').exists() and '--script' in asked.read_text().splitlines()[-1]


def test_an_alarm_that_cannot_be_set_is_named_and_stops_nothing(phone):
    termux_services(phone)
    android(phone, 'Scheduling Job 317: script - response 0')
    proc = phone.run('--install')
    assert proc.returncode == 0 and "did not set Android's own" in proc.out
    assert not (phone.daily / 'wake').exists() and "Android's own is not set" in phone.run('status').out
    proc = phone.run()
    assert proc.returncode == 0 and "did not set Android's alarm" in proc.out
    assert phone.status()['result'] == 'ok'


def test_an_alarm_that_never_rings_is_named(phone):
    android(phone)
    termux_services(phone).touch()
    assert phone.run('--install').returncode == 0
    assert phone.run().returncode == 0
    counted = phone.daily / 'unrung'
    for n in (1, 2):
        assert phone.run('catch-up').returncode == 0
        assert counted.read_text() == f'{n}\n'
    counted.write_text('98\n')
    assert phone.run('catch-up').returncode == 0
    assert 'has not rung' not in phone.run('status').out
    assert phone.run('catch-up').returncode == 0
    assert 'has not rung for two days (last: not yet)' in phone.run('status').out
    assert ring(phone).returncode == 0
    assert not counted.exists() and 'has not rung' not in phone.run('status').out


def test_status_reports_the_last_run_and_schedule(phone):
    proc = phone.run('status')
    assert proc.returncode == 0, proc.out
    assert 'none yet' in proc.out and 'not scheduled' in proc.out
    assert phone.run().returncode == 0
    assert phone.run('--install').returncode == 0
    proc = phone.run('status')
    assert proc.returncode == 0, proc.out
    assert 'ok (exit 0)' in proc.out and 'anchor     #2' in proc.out
    assert '17 3 * * * (cron)' in proc.out
    assert 'made up once it wakes' in proc.out
    # The timer as rf-daily 1.5.0 installed it.
    phone.crontab.write_text(phone.crontab.read_text().splitlines()[0] + '\n')
    assert 'a night the phone sleeps through is lost' in phone.run('status').out
    phone.crontab.write_text('#' + phone.crontab.read_text())
    assert 'not scheduled' in phone.run('status').out
    assert f'{BRANCH} ' in proc.out


@pytest.mark.parametrize('env', [
    {'RF_DAILY_SCHEDULE': '* * *'},
    {'RF_DAILY_SCHEDULE': '17 3 * * * rm -rf ~'},
    {'RF_DAILY_BRANCH': '../main'},
    {'RF_DAILY_BRANCH': '-rf'},
    {'RF_DAILY_RETRY_DELAYS': '30;reboot'},
    {'RF_TSA_URLS': 'file:///etc/passwd'},
    {'RF_TSA_URLS': 'http://timestamp.example/;reboot'},
    {'RF_TSA_URLS': 'http://a.example/one http://a.example/two'},
])
def test_bad_settings_are_usage_errors(phone, env):
    proc = phone.run(**env)
    assert proc.returncode == 1, proc.out
    assert 'internal error' not in proc.out
    assert phone.tip() is None


def buyer_check(phone: Phone, *args: str) -> tuple[subprocess.CompletedProcess, dict]:
    buyer, out = phone.tmp / 'buyer', phone.tmp / 'report'
    if not buyer.exists():
        subprocess.run(['git', 'init', '-q', str(buyer)], env=phone.env, check=True)
        subprocess.run(['git', '-C', str(buyer), 'remote', 'add', 'origin', str(phone.bare)],
                       env=phone.env, check=True)
    proc = subprocess.run([sys.executable, str(ROOT / 'tools' / 'rf_buyer_check.py'), '--repo', str(buyer),
                           '--out-dir', str(out), '--skip-github', '--skip-demo', *args],
                          env=phone.env, text=True, capture_output=True, timeout=600)
    proc.out = proc.stdout + proc.stderr
    return proc, json.loads((out / 'rf-buyer-report.json').read_text())


def test_hybrid_runs_publish_a_verified_proof_a_day_that_the_buyer_check_accepts(tmp_path):
    phone = Phone(tmp_path, pq=True)
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    first = phone.proofs()
    assert list(first) == ['00000001-00000002.json']
    assert '1 new append-only proof(s), each verified against both pins' in proc.out
    for _ in range(2):
        proc = phone.run()
        assert proc.returncode == 0, proc.out
    proofs = phone.proofs()
    assert list(proofs) == ['00000001-00000002.json', '00000002-00000003.json', '00000003-00000004.json']
    assert proofs['00000001-00000002.json'] == first['00000001-00000002.json'], 'never redone'
    assert phone.pin_seqs() == [1, 2, 3, 4]
    message = phone.github('log', '-1', '--format=%B', phone.tip()).stdout.decode()
    assert 'proofs: 3\n' in message
    assert phone.status()['proofs'] == 3
    readme = phone.github('show', f'{BRANCH}:README.md').stdout.decode()
    assert 'rf-buyer-check.ps1' in readme and 'rf_buyer_check.py' in readme
    assert 'proofs       3 append-only proof(s) on GitHub' in phone.run('status').out
    # A proof discloses no ledger entry: no payload of the ledger appears in it.
    for name in proofs:
        blob = phone.github('show', f'{BRANCH}:proofs/{name}').stdout
        assert b'payload' not in blob and b'test.event' not in blob

    check, report = buyer_check(phone)
    assert check.returncode == 0, check.out
    assert report['verdict'] == 'VERIFIED'
    record = report['record']
    assert record['proofs_verified'] == record['longest_run'] == 3
    assert (record['run_first_anchor'], record['run_last_anchor']) == (1, 4)

    # The next day only grows the branch, which a buyer holding today's tip can confirm.
    assert phone.run().returncode == 0
    check, report2 = buyer_check(phone, '--since', report['tip'])
    assert check.returncode == 0, check.out
    assert report2['record']['proofs_verified'] == 4


def test_a_proof_that_fails_is_held_back_and_published_by_the_next_run(tmp_path):
    phone = Phone(tmp_path, pq=True)
    wrapper = phone.stubs / 'python-failing-proofs'
    wrapper.write_text(f"""#!{BASH}
for arg in "$@"; do
  if [ "$arg" = tools/rf_pin_proofs.py ]; then
    echo "FAILED: 00000001-00000002.json: simulated export failure"; exit 1
  fi
done
exec {sys.executable} "$@"
""")
    wrapper.chmod(0o755)
    proc = phone.run(PYTHON=str(wrapper))
    assert proc.returncode == 4, proc.out
    assert 'simulated export failure; that proof is not published' in proc.out
    assert phone.published() == phone.pins.read_bytes(), 'the pin is published anyway'
    assert phone.proofs() == {}
    assert phone.status()['result'] == 'attention'
    assert 'append-only proof could not be exported' in phone.notifications()

    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert list(phone.proofs()) == ['00000001-00000002.json', '00000002-00000003.json']



# ------------------------------------------------------------- time-stamps ---
class Service:
    """A local stand-in time-stamp service that can be switched off or made to lie."""

    def __init__(self, tsa: tsa_stub.StubTSA, host: str):
        self.tsa, self.mode, self.requests = tsa, 'ok', []
        self.impostor = tsa_stub.StubTSA(name='Impostor')
        url, self.stop = tsa_stub.serve(self.answer)
        self.url = url.replace('127.0.0.1', host)

    def answer(self, body: bytes, headers) -> tuple[int, str, bytes]:
        self.requests.append(body)
        if self.mode == 'down':
            return 503, 'text/plain', b'service unavailable'
        if self.mode == 'impostor':  # a well-formed token from a TSA nobody pinned
            return 200, 'application/timestamp-reply', self.impostor.answer(body)
        return tsa_stub.tsa_handler(self.tsa)(body, headers)


@pytest.fixture
def services(tmp_path):
    a = Service(tsa_stub.StubTSA(name='TSA A'), '127.0.0.1')
    b = Service(tsa_stub.StubTSA(name='TSA B'), 'localhost')
    roots = tmp_path / 'tsa-roots.pem'
    roots.write_bytes(a.tsa.roots_pem() + b.tsa.roots_pem())
    yield a, b, {'RF_TSA_URLS': f'{a.url} {b.url}', 'RF_TSA_ROOTS': str(roots)}
    a.stop()
    b.stop()


def _names(seqs, hosts=('127.0.0.1', 'localhost')) -> set[str]:
    return {f'{seq:08d}-{host}.tst' for seq in seqs for host in hosts}


def test_each_run_publishes_independent_time_stamps_of_its_anchor(phone, services):
    a, b, env = services
    proc = phone.run(**env)
    assert proc.returncode == 0, proc.out
    stamps = phone.timestamps()
    assert set(stamps) == _names([1, 2]), 'the new anchor and the migrated one'
    assert 'anchor #2 time-stamped by 127.0.0.1 (' in proc.out and ', localhost (' in proc.out

    # Each token verifies on its own, over its pin's anchor hash, to the right service.
    verifier = tsa_stub.load_verifier()
    roots = verifier.load_roots(env['RF_TSA_ROOTS'])
    hashes = phone.anchor_hashes()
    for name in stamps:
        token = phone.github('show', f'{BRANCH}:timestamps/{name}').stdout
        result = verifier.verify_token(token, bytes.fromhex(hashes[int(name[:8])]), roots)
        assert result['tsa'] == ('TSA A Signer' if '127.0.0.1' in name else 'TSA B Signer')
    # Only an anchor hash ever leaves the phone.
    for body in a.requests + b.requests:
        assert len(body) < 100 and any(bytes.fromhex(h) in body for h in hashes.values())

    message = phone.github('log', '-1', '--format=%B', phone.tip()).stdout.decode()
    assert 'timestamps: 4\n' in message
    assert phone.status()['timestamps'] == 4
    readme = phone.github('show', f'{BRANCH}:README.md').stdout.decode()
    assert 'timestamps/SSSSSSSS-HOST.tst' in readme
    assert 'timestamps   4 independent time-stamp(s) on GitHub' in phone.run('status').out

    # The next day asks only about the new anchor; published tokens are never redone.
    asked = len(a.requests)
    proc = phone.run(**env)
    assert proc.returncode == 0, proc.out
    after = phone.timestamps()
    assert set(after) == _names([1, 2, 3])
    assert all(after[name] == blob for name, blob in stamps.items())
    assert len(a.requests) == asked + 1


def test_a_time_stamp_outage_is_reported_and_the_gap_is_filled_later(phone, services):
    a, b, env = services
    b.mode = 'down'
    proc = phone.run(**env)
    assert proc.returncode == 0, proc.out
    assert set(phone.timestamps()) == _names([1, 2], ['127.0.0.1'])
    assert 'request(s) to a time-stamp service failed' in proc.out and 'HTTP 503' in proc.out

    a.mode = 'down'
    proc = phone.run(**env)
    assert proc.returncode == 4, proc.out
    assert 'no time-stamp for anchor #3' in proc.out
    assert phone.published() == phone.pins.read_bytes(), 'the pin is published anyway'
    assert phone.status()['result'] == 'attention'
    assert 'has no independent time-stamp yet' in phone.notifications()

    a.mode = b.mode = 'ok'
    proc = phone.run(**env)
    assert proc.returncode == 0, proc.out
    stamps = set(phone.timestamps())
    assert _names([3, 4]) <= stamps, 'the missed anchor is time-stamped by the next run'
    assert '00000001-localhost.tst' not in stamps, 'an anchor with a token is not asked about again'


def test_a_time_stamp_that_does_not_verify_is_never_published(phone, services):
    a, b, env = services
    a.mode = b.mode = 'impostor'
    proc = phone.run(**env)
    assert proc.returncode == 4, proc.out
    assert 'does not chain to a pinned TSA root' in proc.out
    assert phone.timestamps() == {}
    assert phone.published() == phone.pins.read_bytes()


def test_the_buyer_check_confirms_the_time_stamps_rf_daily_publishes(tmp_path, services):
    phone = Phone(tmp_path, pq=True)
    _a, _b, env = services
    for _ in range(2):
        proc = phone.run(**env)
        assert proc.returncode == 0, proc.out
    check, report = buyer_check(phone, '--tsa-roots', env['RF_TSA_ROOTS'])
    assert check.returncode == 0, check.out
    assert report['verdict'] == 'VERIFIED'
    assert {c['name']: c['status'] for c in report['checks']}['timestamps'] == 'pass', check.out
    record = report['record']
    assert record['timestamped_pins'] == 3 and record['timestamped_on_time'] == 3
    assert record['tsa_hosts'] == ['127.0.0.1', 'localhost']
    assert 'independently time-stamped on 1 day)' in check.out



class OcspService:
    """A time-stamp service whose CA answers OCSP about its certificate, on one server."""

    def __init__(self, name: str):
        self.ocsp_mode = 'ok'
        self.base, self.stop, self.log = tsa_stub.serve_routes(
            post={'tsa': lambda body: (200, 'application/timestamp-reply', self.tsa.answer(body)),
                  'ocsp': self._ocsp}, get={})
        self.tsa = tsa_stub.StubTSA(name=name, leaf={'extra': tsa_stub.revocation_locations(
            self.base + 'ocsp', None)})
        self.url = self.base + 'tsa'

    def _ocsp(self, body: bytes) -> tuple[int, str, bytes]:
        if self.ocsp_mode == 'down':
            return 503, 'text/plain', b'busy'
        if self.ocsp_mode == 'revoked':
            return 200, 'application/ocsp-response', self.tsa.ocsp(
                status='revoked', revoked_at=tsa_stub.now() - dt.timedelta(days=1))
        return 200, 'application/ocsp-response', self.tsa.ocsp()


def test_revocation_evidence_is_published_and_filled_in_by_later_runs(tmp_path):
    service = OcspService('OCSP TSA')
    try:
        phone = Phone(tmp_path, pq=True)
        roots = tmp_path / 'tsa-roots.pem'
        roots.write_bytes(service.tsa.roots_pem())
        env = {'RF_TSA_URLS': service.url, 'RF_TSA_ROOTS': str(roots)}

        # Day 1: the CA's responder is down. The tokens are published all the same.
        service.ocsp_mode = 'down'
        proc = phone.run(**env)
        assert proc.returncode == 0, proc.out
        assert set(phone.timestamps()) == _names([1, 2], ['127.0.0.1'])
        assert phone.revocation() == {}
        assert 'no revocation evidence yet for 2 time-stamp(s)' in proc.out
        assert 'later runs look again' in proc.out

        # Day 2: the responder is back. The new token gets evidence, and so do the two
        # published ones; nothing published is changed.
        service.ocsp_mode = 'ok'
        stamps = phone.timestamps()
        proc = phone.run(**env)
        assert proc.returncode == 0, proc.out
        evidence = phone.revocation()
        assert set(evidence) == {f'{seq:08d}-127.0.0.1.ocsp' for seq in (1, 2, 3)}
        assert all(phone.timestamps()[name] == blob for name, blob in stamps.items())
        assert '3 OCSP/CRL record(s) kept' in proc.out
        message = phone.github('log', '-1', '--format=%B', phone.tip()).stdout.decode()
        assert 'revocation: 3\n' in message and 'rf-daily 1.8.0\n' in message
        assert phone.status()['revocation'] == 3
        assert 'revocation/SSSSSSSS-HOST.ocsp' in phone.github('show', f'{BRANCH}:README.md').stdout.decode()
        assert 'revocation   3 of them with revocation evidence' in phone.run('status').out

        # Each piece of evidence verifies for its token, offline.
        verifier = tsa_stub.load_verifier()
        hashes = phone.anchor_hashes()
        for name in evidence:
            token = phone.github('show', f'{BRANCH}:timestamps/{name[:-5]}.tst').stdout
            ocsp = phone.github('show', f'{BRANCH}:revocation/{name}').stdout
            result = verifier.verify_token(token, bytes.fromhex(hashes[int(name[:8])]), [service.tsa.root],
                                           ocsp=ocsp)
            assert result['revocation']['status'] == 'good'

        # Day 3 asks only about the new token.
        asked = sum(1 for _, route in service.log if route == 'ocsp')
        proc = phone.run(**env)
        assert proc.returncode == 0, proc.out
        assert sum(1 for _, route in service.log if route == 'ocsp') == asked + 1
        assert len(phone.revocation()) == 4

        # And anyone can check all of it.
        check, report = buyer_check(phone, '--tsa-roots', str(roots), '--require-revocation-evidence')
        assert check.returncode == 0, check.out
        assert {c['name']: c['status'] for c in report['checks']}['timestamps'] == 'pass', check.out
        assert report['record']['revocation_evidence'] == 4 and report['record']['timestamped_pins'] == 4
    finally:
        service.stop()


def test_a_token_revoked_before_it_was_signed_is_held_back_and_reported(tmp_path):
    service = OcspService('Revoked TSA')
    try:
        phone = Phone(tmp_path, pq=True)
        roots = tmp_path / 'tsa-roots.pem'
        roots.write_bytes(service.tsa.roots_pem())
        service.ocsp_mode = 'revoked'
        proc = phone.run(RF_TSA_URLS=service.url, RF_TSA_ROOTS=str(roots))
        assert proc.returncode == 4, proc.out
        assert phone.timestamps() == {} and phone.revocation() == {}
        assert 'certificate revoked before it signed: 00000002-127.0.0.1.tst' in proc.out
        assert 'no time-stamp for anchor #2: ' in proc.out and 'REVOKED' not in proc.out.split('no time-stamp')[1].split('\n')[0]
        assert any('revoked BEFORE it signed' in line for line in phone.status()['attention'])
        assert phone.published() == phone.pins.read_bytes(), 'the pin is published anyway'
    finally:
        service.stop()


# --------------------------------------------------------------- witnesses ---
def _load_witness():
    import importlib.util
    spec = importlib.util.spec_from_file_location('rf_witness_daily', ROOT / 'verifier' / 'rf_witness.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Witness:
    """The reference witness (verifier/rf_witness.py) on 127.0.0.1; it can be stopped and
    started again on the same port, with its state on disk."""

    def __init__(self, directory: Path, name: str):
        import threading
        self.threading = threading
        self.module = _load_witness()
        self.dir, self.port, self.server = directory, 0, None
        self.vkey = self.module.init_witness(directory, name)

    def trust(self, log_vkey: str) -> None:
        self.module.add_log(self.dir, log_vkey)

    def start(self) -> None:
        self.server = self.module.make_server(self.module.Witness(self.dir), '127.0.0.1', self.port)
        self.port = self.server.server_address[1]
        self.threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f'http://127.0.0.1:{self.port}/'

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


@pytest.fixture
def witness(tmp_path):
    service = Witness(tmp_path / 'witness', 'witness.test/daily')
    yield service
    service.stop()


def _checkpoints(phone: Phone) -> dict[str, str]:
    proc = phone.github('ls-tree', f'{BRANCH}:checkpoints', check=False)
    return {line.split('\t')[1]: line.split()[2] for line in proc.stdout.decode().splitlines() if line}


def _witnessed_phone(tmp_path: Path, witness: Witness, pq: bool = False, listed: bool = True) -> Phone:
    """A phone whose anchor log the witness cosigns, set up as docs/WITNESSING.md says;
    with listed=False the witness runs but has not been told about this log yet."""
    phone = Phone(tmp_path, pq=pq)
    env = {**phone.env, 'RF_DATA_DIR': str(phone.data),
           'RF_KEY_PASSPHRASE_FILE': str(phone.secrets / 'rf_key_passphrase'), 'RF_REQUIRE_SEALED_KEYS': '1'}
    tool = ['tools/rf_checkpoint.py', '--data-dir', str(phone.data)]
    out = phone.python(env, *tool, 'init')
    assert 'custody: sealed file' in out, 'sealed with the anchor keys\' passphrase'
    log_vkey = next(line.split(': ', 1)[1] for line in out.splitlines()
                    if line.startswith('log verifier key: '))
    phone.log_vkey = log_vkey
    if listed:
        witness.trust(log_vkey)
    witness.start()
    phone.python(env, *tool, 'add-witness', '--vkey', witness.vkey, '--url', witness.url)
    return phone


def test_witnesses_cosign_the_anchor_log_every_run_and_the_buyer_check_holds_the_pins_to_them(
        tmp_path, witness):
    phone = _witnessed_phone(tmp_path, witness, pq=True)
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert ('anchors #1 to #2 cosigned by 1 witness(es), quorum 1; publishing 00000002.checkpoint'
            in proc.out)
    first = _checkpoints(phone)
    assert set(first) == {'00000002.checkpoint', '00000002.leaves'}
    hashes = phone.anchor_hashes()
    leaves = phone.github('show', f'{BRANCH}:checkpoints/00000002.leaves').stdout.decode()
    assert leaves == f'1 {hashes[1]}\n2 {hashes[2]}\n'
    published = phone.github('show', f'{BRANCH}:checkpoints/00000002.checkpoint').stdout
    assert published == (phone.data / 'witnessed_checkpoint.txt').read_bytes()
    assert b'\n\xe2\x80\x94 witness.test/daily ' in published
    message = phone.github('log', '-1', '--format=%B', phone.tip()).stdout.decode()
    assert 'checkpoints: 1\n' in message and 'rf-daily 1.8.0\n' in message
    assert phone.status()['checkpoints'] == 1 and phone.status()['witnessed_size'] == 2
    readme = phone.github('show', f'{BRANCH}:README.md').stdout.decode()
    assert 'checkpoints/SSSSSSSS.checkpoint' in readme and '--witness VKEY' in readme
    shown = phone.run('status').out
    assert 'checkpoints  1 witness-cosigned checkpoint(s) on GitHub' in shown
    assert 'witnessed  anchors #1 to #2' in shown

    # The witness is down: the day is still anchored, pinned and published, and the
    # phone says the checkpoint is waiting.
    witness.stop()
    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert '0 of 1 required cosignature(s): witness.test/daily unreachable' in proc.out
    assert phone.published() == phone.pins.read_bytes()
    assert _checkpoints(phone) == first
    assert phone.status()['result'] == 'attention'
    assert 'too few witnesses cosigned anchor #3' in phone.notifications()

    # Back up: one checkpoint covers both days, with the proof from what the witness
    # cosigned before, and its leaves continue exactly where the published ones end.
    witness.start()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    after = _checkpoints(phone)
    assert set(after) == set(first) | {'00000004.checkpoint', '00000004.leaves'}
    assert all(after[name] == blob for name, blob in first.items()), 'published files never change'
    hashes = phone.anchor_hashes()
    leaves = phone.github('show', f'{BRANCH}:checkpoints/00000004.leaves').stdout.decode()
    assert leaves == f'3 {hashes[3]}\n4 {hashes[4]}\n'

    check, report = buyer_check(phone, '--witness', witness.vkey)
    assert check.returncode == 0, check.out
    assert {c['name']: c['status'] for c in report['checks']}['witnesses'] == 'pass', check.out
    assert report['record']['witnessed_size'] == 4 and report['record']['witness_checkpoints'] == 2
    assert 'Witnessed through anchor #4 by 1 witness you named.' in check.out
    assert report['next_check'].endswith(f'--witness {witness.vkey}')
    # Without a witness key the cosignatures are listed, never relied on.
    check, report = buyer_check(phone)
    assert check.returncode == 0, check.out
    assert {c['name']: c['status'] for c in report['checks']}['witnesses'] == 'warn'
    assert 'cosigned by witness.test/daily, but those cosignatures were not checked' in check.out


def test_only_the_daily_run_asks_the_witnesses(tmp_path, witness):
    # The seals of recorded agent runs do not, however many there are: the witnesses are
    # promised at most 24 checkpoints a day. So a seal works with the witnesses down.
    phone = _witnessed_phone(tmp_path, witness)
    assert phone.run().returncode == 0
    first = _checkpoints(phone)
    assert set(first) == {'00000002.checkpoint', '00000002.leaves'}
    witness.stop()
    for _ in range(2):
        proc = phone.run('anchor')
        assert proc.returncode == 0, proc.out
        assert 'witnesses' in proc.out and 'cosignature' not in proc.out
        assert phone.published() == phone.pins.read_bytes() and _checkpoints(phone) == first
    witness.start()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert 'anchors #1 to #5 cosigned by 1 witness(es), quorum 1; publishing 00000005.checkpoint' in proc.out
    hashes = phone.anchor_hashes()
    leaves = phone.github('show', f'{BRANCH}:checkpoints/00000005.leaves').stdout.decode()
    assert leaves == ''.join(f'{seq} {hashes[seq]}\n' for seq in (3, 4, 5)), 'the seals are covered too'


def test_a_new_log_waits_quietly_for_the_witnesses_to_list_it(tmp_path, witness):
    # Witnesses added before the witness network lists the log: each run says it is
    # waiting, without an alarm, until the witness knows the log; then it cosigns.
    phone = _witnessed_phone(tmp_path, witness, listed=False)
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert ('waiting for the witnesses to list this log: 0 of 1 required cosignature(s) so far; '
            'the next run asks again') in proc.out
    assert phone.status()['result'] == 'ok'
    assert phone.notifications().strip() == 'remove rf-daily', 'no alarm is posted'
    assert phone.published() == phone.pins.read_bytes(), 'the day is anchored and published'
    assert _checkpoints(phone) == {}
    assert 'witnesses: waiting: yes' in phone.log()
    witness.stop()
    witness.trust(phone.log_vkey)  # the witness network lists the log
    witness.start()
    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert 'anchors #1 to #3 cosigned by 1 witness(es), quorum 1; publishing 00000003.checkpoint' in proc.out
    assert set(_checkpoints(phone)) == {'00000003.checkpoint', '00000003.leaves'}
    # From now on the same answer is an alarm: a witness that cosigned this log and no
    # longer knows it is not waiting for anything.
    witness.stop()
    config = witness.dir / witness.module.CONFIG_NAME
    config.write_text(json.dumps({**json.loads(config.read_text()), 'logs': []}))
    witness.start()
    proc = phone.run()
    assert proc.returncode == 4, proc.out
    assert 'witness.test/daily refused: the witness does not know this log' in proc.out
    assert 'too few witnesses cosigned anchor #4' in phone.notifications()


@pytest.mark.parametrize('damage, message', [
    ('half', '00000002.checkpoint was not written with its leaves; nothing published'),
    ('crash', 'the witness checkpoint failed'),
])
def test_a_checkpoint_pair_that_was_not_written_whole_is_never_published(tmp_path, witness, damage, message):
    phone = _witnessed_phone(tmp_path, witness)
    wrapper = phone.stubs / 'python-breaking-checkpoints'
    wrapper.write_text(f"""#!{BASH}
case " $* " in
  *" tools/rf_checkpoint.py "*) ;;
  *) exec {sys.executable} "$@" ;;
esac
out_dir="" prev=""
for arg in "$@"; do [ "$prev" = --out-dir ] && out_dir=$arg; prev=$arg; done
{sys.executable} "$@"; rc=$?
case $RF_TEST_DAMAGE in
  half) rm -f "$out_dir"/*.checkpoint ;;  # the leaves were written, the checkpoint was not
  crash) rc=1 ;;  # both were written, then the tool died
esac
exit $rc
""")
    wrapper.chmod(0o755)
    proc = phone.run(PYTHON=str(wrapper), RF_TEST_DAMAGE=damage)
    assert proc.returncode == 4, proc.out
    assert message in proc.out + phone.notifications()
    assert _checkpoints(phone) == {}, 'nothing of the pair is published'
    assert phone.published() == phone.pins.read_bytes(), 'the day is published anyway'

    proc = phone.run()
    assert proc.returncode == 0, proc.out
    assert set(_checkpoints(phone)) == {'00000003.checkpoint', '00000003.leaves'}
    hashes = phone.anchor_hashes()
    leaves = phone.github('show', f'{BRANCH}:checkpoints/00000003.leaves').stdout.decode()
    assert leaves == ''.join(f'{seq} {hashes[seq]}\n' for seq in (1, 2, 3))
