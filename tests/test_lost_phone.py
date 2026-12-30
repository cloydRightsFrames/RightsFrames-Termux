"""The phone is gone. What the owner can still do, and what whoever has it cannot.

Each test plays one loss through from end to end, with the node's own scripts, a stand-in
for GitHub, and the buyer's check as the judge: it knows nothing but the public record and
the commit that it checked last, which it is given with --since. docs/CONTINUITY.md has the
same steps for the owner to follow.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT)]
from core import rf_core  # noqa: E402
from test_rf_backup import (  # noqa: E402
    BASH, RCLONE, archives, backup, entries, new_phone, on_a_terminal, published_node)
from test_rf_buyer_check import Github  # noqa: E402
from test_rf_cli import Node  # noqa: E402
from test_rf_daily import Phone  # noqa: E402

pytestmark = [
    pytest.mark.skipif(sys.platform not in ('linux', 'android') or not all(map(shutil.which, ('bash', 'git', 'flock'))),
                       reason='the node runs on Termux (Linux or Android, with bash, git and flock)'),
    pytest.mark.skipif(not rf_core.pq_available(), reason='cryptography build lacks ML-DSA')]


@pytest.fixture
def phone(tmp_path):
    """A hybrid node with a backup of anchor #2 off the phone, and a buyer who has checked the record."""
    node = published_node(tmp_path, pq=True)
    assert backup(node, targets=str(node.card)).returncode == 0
    node.checked = check(node)['tip']
    return node


def check(node: Phone, *args: str, code: int = 0) -> dict:
    """The buyer's check of the public record, on the buyer's own computer."""
    buyer, out = node.tmp / 'buyer', node.tmp / 'buyer-report'
    if not buyer.exists():
        subprocess.run(['git', 'init', '-q', str(buyer)], env=node.env, check=True)
        subprocess.run(['git', '-C', str(buyer), 'remote', 'add', 'origin', str(node.bare)], env=node.env, check=True)
    proc = subprocess.run([sys.executable, 'tools/rf_buyer_check.py', '--repo', str(buyer), '--out-dir', str(out),
                           '--skip-demo', '--skip-github', *args], cwd=ROOT, env=node.env,
                          capture_output=True, text=True, timeout=300)
    assert proc.returncode == code, proc.stdout + proc.stderr
    return json.loads((out / 'rf-buyer-report.json').read_text(encoding='utf-8'))


def failed(report: dict) -> dict[str, str]:
    assert report['verdict'] == 'FAILED'
    return {check['name']: check['summary'] for check in report['checks'] if check['status'] == 'fail'}


def replace(node: Phone) -> Phone:
    """Another phone: a new home that holds the passphrase, a clone of the code, and nothing else."""
    env = {**node.env, **new_phone(node)}
    home = Path(env['HOME'])
    new = object.__new__(Phone)
    new.__dict__.update(node.__dict__)
    new.home, new.env = home, env
    new.data, new.secrets = home / 'rightsframes-data', home / '.rightsframes' / 'secrets'
    new.pins, new.daily = home / '.rightsframes' / 'node-pins.jsonl', home / '.rightsframes' / 'daily'
    new.repo = node.tmp / 'new-checkout'
    shutil.copytree(node.repo, new.repo, symlinks=True)
    env['RF_REPO_DIR'] = str(new.repo)
    return new


def rotate(node: Phone, *args: object, code: int = 0) -> str:
    env = {**node.env, 'RF_KEY_PASSPHRASE_FILE': str(node.secrets / 'rf_key_passphrase'), 'RF_REQUIRE_SEALED_KEYS': '1'}
    proc = subprocess.run([sys.executable, 'tools/rf_rotate_keys.py', '--data-dir', str(node.data), *map(str, args)],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert proc.returncode == code, proc.stdout + proc.stderr
    return proc.stdout + proc.stderr


def test_the_record_goes_on_from_the_backup_on_another_phone(phone):
    before = entries(phone.data)
    new = replace(phone)
    shutil.rmtree(phone.home)  # the phone is gone

    proc = backup(new, 'restore', str(phone.card))
    assert proc.returncode == 0, proc.out
    # The backup itself was recorded after its archive was made, and that is all that is lost.
    assert entries(new.data) == before[:-1] and before[-1][2] == 'node.backup'
    proc = new.run()
    assert proc.returncode == 0, proc.out
    assert [anchor['seq'] for anchor in new.anchors()] == [1, 2, 3]

    report = check(new, '--since', phone.checked)
    assert report['verdict'] == 'VERIFIED' and report['record']['pins'] == 3
    assert report['record']['key_sets'] == 1 and report['record']['current_run'] == 2  # the same keys, no gap


def test_a_stolen_phone_cannot_go_on_once_the_owner_rotates_with_the_kit(phone):
    """The thief has everything the phone had: the ledger, the keys and the passphrase."""
    kit, next_kit = phone.tmp / 'pc' / 'kit-1', phone.tmp / 'pc' / 'kit-2'
    rotate(phone, 'prepare', '--kit', kit)  # kept on the PC, never on the phone
    assert phone.run().returncode == 0
    assert backup(phone, targets=str(phone.card)).returncode == 0
    checked = check(phone)['tip']

    new = replace(phone)
    assert backup(new, 'restore', str(phone.card)).returncode == 0
    for name in ('signing_key.pem', rf_core.PQ_PRIVATE_KEY_NAME):
        (new.data / name).unlink()  # the kit alone must do
    rotate(new, 'rotate', '--recovery', '--kit', kit, '--new-kit', next_kit)
    assert new.run().returncode == 0

    record = check(new, '--since', checked)['record']
    assert record['key_sets'] == 2 and len(record['key_rotation_anchors']) == 1
    published = phone.tip()

    # The thief goes on with the old keys: GitHub has another history, and rf-daily stops.
    proc = phone.run()
    assert proc.returncode == 4 and 'nothing anchored or pushed' in proc.out, proc.out
    assert phone.tip() == published and [anchor['seq'] for anchor in phone.anchors()] == [1, 2, 3]
    # Without rf-daily, the old keys do sign, and the thief's own anchor #4 is whole in itself.
    phone.python({**phone.env, 'RF_DATA_DIR': str(phone.data), 'RF_REQUIRE_SEALED_KEYS': '1',
                  'RF_KEY_PASSPHRASE_FILE': str(phone.secrets / 'rf_key_passphrase')},
                 'tools/rf_pin_anchor.py', 'pin', '--create-anchor', '--pins', str(phone.pins))
    assert phone.pin_seqs() == [1, 2, 3, 4]
    github = Github(phone.bare, phone.env)

    def theirs(files: dict[str, bytes]) -> dict[str, bytes]:
        return {**files, 'node-pins.jsonl': phone.pins.read_bytes()}

    # On top of the owner's record it contradicts what is published there.
    github.append(theirs)
    assert 'rewrites node-pins.jsonl instead of appending to it' in failed(check(new, code=1))['history']
    # In the place of the owner's record it lacks what the buyer has seen.
    github.set_tip(github.commit(theirs(github.files(checked)), [checked], 'pins: anchor #4'))
    assert 'the branch was rewritten since then' in failed(check(new, '--since', published, code=1))['history']
    github.set_tip(published)
    assert check(new, '--since', checked)['verdict'] == 'VERIFIED'


def test_a_backup_behind_the_public_record_forks_nothing(phone):
    """The one loss that ends a record: a public anchor that no backup holds."""
    assert phone.run(RF_BACKUP_FIRST='off').returncode == 0  # anchor #3 is public, and the backup ends at #2
    published = phone.tip()
    new = replace(phone)
    proc = backup(new, 'restore', str(phone.card))
    assert proc.returncode == 4 and 'ends 1 anchor(s) behind the public pins' in proc.out, proc.out
    proc = new.run()
    assert proc.returncode == 4 and 'nothing anchored or pushed' in proc.out, proc.out
    assert [anchor['seq'] for anchor in new.anchors()] == [1, 2] and phone.tip() == published
    # What was published stays as good as it was.
    assert check(new, '--since', phone.checked)['verdict'] == 'VERIFIED'


@pytest.mark.parametrize('lost', ['after it was published', 'before it was published', 'before it was saved'])
def test_the_backup_before_an_anchor_is_published_leaves_no_such_gap(phone, lost):
    """Whenever the phone is lost, the newest backup holds every public anchor."""
    (phone.home / '.rightsframes' / 'backup' / 'targets').write_text(f'{phone.card}\n')
    phone.crontab.write_text('23 5 * * * rf-backup # RightsFrames-Termux rf-backup\n')
    away = {'after': None, 'before it was published': phone.bare, 'before it was saved': phone.card.parent}.get(lost)
    if away is not None:
        away.rename(phone.tmp / 'away')
    proc = phone.run()
    assert proc.returncode == (0 if away is None else 5) and phone.pin_seqs() == [1, 2, 3], proc.out
    new = replace(phone)
    shutil.rmtree(phone.home)
    if away is not None:
        (phone.tmp / 'away').rename(away)
    saved = 2 if lost == 'before it was saved' else 3
    assert archives(phone.card)[-1].name.endswith(f'-a{saved:08d}.rfb')
    proc = backup(new, 'restore', str(phone.card))
    assert proc.returncode == 0, proc.out
    proc = new.run()
    assert proc.returncode == 0, proc.out
    # The anchor that nobody has seen is made anew if no backup held it, and nothing contradicts anything.
    record = check(new, '--since', phone.checked)['record']
    assert record['pins'] == new.pin_seqs()[-1] == saved + 1


def plan() -> list[str]:
    """The commands that docs/CONTINUITY.md gives for a new phone, as they are pasted."""
    text = (ROOT / 'docs' / 'CONTINUITY.md').read_text(encoding='utf-8')
    section = text.split('\n## If the phone is lost or stolen\n', 1)[1].split('\n## ', 1)[0]
    return [block.strip() for block in section.split('```')[1::2]]


def test_the_two_commands_of_the_plan_bring_the_node_back_on_an_empty_phone(tmp_path):
    """Only Termux's packages and the sign-ins at Google and GitHub are stand-ins."""
    old = Node(tmp_path, pq=True)
    old.stub('rclone', RCLONE)
    old.env['REMOTE_DIR'] = str(tmp_path / 'remote')
    drive = tmp_path / 'remote' / 'RightsFrames'
    assert old.rf('up').returncode == 0
    assert backup(old, targets='gdrive:RightsFrames').returncode == 0
    checked = check(old)['tip']

    # The phone is gone, and on the new one there is nothing but Termux.
    shutil.rmtree(old.home)
    old.crontab.unlink(missing_ok=True)
    home, prefix = tmp_path / 'new', tmp_path / 'new-prefix'
    home.mkdir()
    (prefix / 'bin').mkdir(parents=True)
    calls = tmp_path / 'calls'
    for program in ('pkg', 'gh'):
        old.stub(program, f'echo "{program} $*" >> {calls}\n')
    old.stub('rclone', f"""if [ "$1" = --config ]; then
  config=$2; shift 2
  echo "rclone $*" >> {calls}
  [ "$1" = config ] && : > "$config"; exit
fi
[ "$RCLONE_CONFIG" = "$HOME/.rightsframes/backup/rclone.conf" ] || exit 1
""" + RCLONE)
    env = {name: value for name, value in old.env.items() if name != 'RF_REPO_DIR'}
    env.update(HOME=str(home), PREFIX=str(prefix), GIT_CONFIG_COUNT='1',
               GIT_CONFIG_KEY_0=f'url.{old.bare}.insteadOf',
               GIT_CONFIG_VALUE_0='https://github.com/cloydRightsFrames/RightsFrames-Termux')

    first, second = plan()
    code, screen = on_a_terminal([BASH, '-c', first], env, (b'key passphrase: ', 'correct horse battery staple'))
    assert code == 0 and 'passes the independent verifier' in screen, screen
    proc = subprocess.run([BASH, '-c', second], cwd=home, env=env, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert calls.read_text().splitlines() == [
        'pkg upgrade -y', 'pkg install -y git python python-cryptography rclone',
        'rclone config create --no-output gdrive drive scope=drive.file',
        'pkg install -y gh', 'gh auth login', 'gh auth setup-git']

    # The same record goes on, the day runs by itself again, and its anchor is in a backup.
    report = check(old, '--since', checked)
    assert report['verdict'] == 'VERIFIED' and report['record']['key_sets'] == 1
    assert archives(drive)[-1].name.endswith(f'-a{report["record"]["run_last_anchor"]:08d}.rfb')
    timers = old.crontab.read_text()
    assert all(name in timers for name in ('rf-daily.sh >>', 'rf-daily.sh catch-up', 'rf-backup.sh >>')), timers
