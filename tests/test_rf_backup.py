"""termux/rf-backup.sh against a real sealed ledger, a local stand-in for GitHub and folder
or rclone targets: a backup counts only once it is proven, and a restore overwrites nothing."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT)]
from core import rf_backup  # noqa: E402
from test_rf_daily import BASH, GITHUB_URL, Phone, stamp  # noqa: E402

SCRIPT = ROOT / 'termux' / 'rf-backup.sh'
pytestmark = pytest.mark.skipif(
    sys.platform not in ('linux', 'android') or BASH is None or shutil.which('git') is None,
    reason='rf-backup targets Termux (Linux or Android, with bash and git)')

# rclone, with the remote gdrive: kept in a folder. CORRUPT changes what is read back.
RCLONE = """
args=()
for arg; do case $arg in --*) ;; *) args+=("$arg") ;; esac; done
path="$REMOTE_DIR/${args[1]#*:}"
case ${args[0]} in
  listremotes) echo gdrive: ;;
  copyto) path="$REMOTE_DIR/${args[2]#*:}"; mkdir -p "${path%/*}"; cp -- "${args[1]}" "$path" ;;
  cat) cat "$path"; [ -z "${CORRUPT:-}" ] || printf x ;;
  lsf) [ -d "$path" ] || exit 3; ls "$path" ;;
  deletefile) rm "$path" ;;
  *) exit 9 ;;
esac
"""


def published_node(tmp_path: Path, pq: bool = False) -> Phone:
    """A node whose anchors #1 and #2 are published, with the code in its checkout."""
    node = Phone(tmp_path, pq)
    for name in ('core', 'verifier', 'tools'):
        shutil.copytree(ROOT / name, node.repo / name, ignore=shutil.ignore_patterns('__pycache__'))
    node.before = tmp_path / 'data-before'
    shutil.copytree(node.data, node.before)
    assert node.run().returncode == 0
    node.card = tmp_path / 'card' / 'backups'
    node.card.parent.mkdir()
    node.env['REMOTE_DIR'] = str(tmp_path / 'remote')
    return node


@pytest.fixture
def phone(tmp_path):
    return published_node(tmp_path)


def backup(node: Phone, *args: str, targets: str | None = None, **env: str) -> subprocess.CompletedProcess:
    if targets is not None:
        env['RF_BACKUP_TARGETS'] = targets
    proc = subprocess.run([BASH, str(SCRIPT), *args], cwd=node.tmp, env={**node.env, **env},
                          text=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
    proc.out = proc.stdout + proc.stderr
    return proc


def next_second() -> None:
    """A backup's name counts seconds, and here one takes less than that."""
    time.sleep(1.001 - time.time() % 1)


def archives(folder: Path) -> list[Path]:
    return sorted(folder.glob('*.rfb'))


def new_phone(node: Phone) -> dict[str, str]:
    """The environment of a replacement phone that holds only the passphrase."""
    secrets = node.tmp / 'new' / '.rightsframes' / 'secrets'
    secrets.mkdir(parents=True, mode=0o700)
    shutil.copy(node.secrets / 'rf_key_passphrase', secrets)
    return {'HOME': str(node.tmp / 'new')}


def entries(data: Path) -> list[tuple]:
    with contextlib.closing(sqlite3.connect(data / 'ledger.db')) as conn:
        return conn.execute('SELECT * FROM ledger_entries ORDER BY id').fetchall()


def test_a_backup_is_proven_recorded_and_restores_on_a_new_phone(phone):
    before = entries(phone.data)
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0, proc.out
    assert 'passes the independent verifier' in proc.out and '2 public pin(s) matched' in proc.out
    [archive] = archives(phone.card)
    assert archive.stat().st_mode & 0o077 == 0
    assert b'SQLite format' not in archive.read_bytes() and b'PRIVATE KEY' not in archive.read_bytes()
    assert phone.entry_types()[-1] == 'node.backup'
    assert backup(phone, 'status', targets=str(phone.card)).returncode == 0

    env = new_phone(phone)
    proc = backup(phone, 'restore', str(phone.card), **env)
    assert proc.returncode == 0, proc.out
    restored = Path(env['HOME'])
    assert entries(restored / 'rightsframes-data') == before
    assert (restored / '.rightsframes' / 'node-pins.jsonl').read_bytes() == phone.pins.read_bytes()
    keys = sorted(p.name for p in phone.data.glob('*.pem'))
    assert keys and sorted(p.name for p in (restored / 'rightsframes-data').glob('*.pem')) == keys


def on_a_terminal(argv: list[str], env: dict[str, str], *steps: tuple[bytes, str]) -> tuple[int, str]:
    """Runs a command on a terminal of its own and types each answer once it asks: (exit code, screen)."""
    import pty  # not on Windows, where this file is read and skipped
    child, terminal = pty.fork()
    if child == 0:
        try:
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    screen, asked, waiting = b'', 0, list(steps)
    with contextlib.suppress(OSError):  # the terminal is gone once the command has ended
        while part := os.read(terminal, 4096):
            screen += part
            while waiting and waiting[0][0] in screen[asked:]:
                question, answer = waiting.pop(0)
                asked = screen.index(question, asked) + len(question)
                os.write(terminal, answer.encode() + b'\n')
    os.close(terminal)
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), screen.decode()


def test_a_new_phone_asks_for_the_passphrase_and_keeps_the_one_that_opens_the_backup(phone):
    before = entries(phone.data)
    assert backup(phone, targets=str(phone.card)).returncode == 0
    env = {**phone.env, **new_phone(phone)}
    home = Path(env['HOME'])
    kept = home / '.rightsframes' / 'secrets' / 'rf_key_passphrase'
    kept.unlink()  # it holds nothing at all
    restore = [BASH, str(SCRIPT), 'restore', str(phone.card)]

    code, screen = on_a_terminal(restore, env, (b'key passphrase: ', 'not the right passphrase'))
    assert code == 4 and 'the key passphrase does not open it' in screen, screen
    assert not kept.exists() and not (home / 'rightsframes-data').exists()

    code, screen = on_a_terminal(restore, env, (b'key passphrase: ', 'correct horse battery staple'))
    assert code == 0 and 'correct horse' not in screen, screen
    assert f'bash {phone.repo}/termux/rf.sh install' in screen
    assert kept.read_text() == 'correct horse battery staple\n' and kept.stat().st_mode & 0o077 == 0
    assert entries(home / 'rightsframes-data') == before


def test_the_passphrase_is_never_in_a_backup_wherever_it_is_kept(phone):
    elsewhere = phone.home / '.rightsframes' / 'rf' / 'my-passphrase'  # among the records a backup holds
    elsewhere.parent.mkdir(exist_ok=True)
    shutil.copy(phone.secrets / 'rf_key_passphrase', elsewhere)
    (phone.home / '.rightsframes' / 'backup').mkdir(exist_ok=True)
    (phone.home / '.rightsframes' / 'backup' / 'also').write_text('secrets\n')  # not even by name
    assert backup(phone, targets=str(phone.card), RF_KEY_PASSPHRASE_FILE=str(elsewhere)).returncode == 0
    env = new_phone(phone)
    out = phone.tmp / 'unpacked'
    (Path(env['HOME']) / 'rightsframes-data').mkdir()
    (Path(env['HOME']) / 'rightsframes-data' / 'mine').write_text('x')
    assert backup(phone, 'restore', str(phone.card), str(out), **env).returncode == 0
    everywhere = [p for root in (out, Path(env['HOME'])) for p in root.rglob('*') if p.is_file()]
    holding = [p for p in everywhere if b'correct horse battery staple' in p.read_bytes()]
    assert holding == [Path(env['HOME']) / '.rightsframes' / 'secrets' / 'rf_key_passphrase']


def sparse(path: Path, mb: int) -> Path:
    """A file of that size that takes no space on the disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'wb') as handle:
        handle.truncate(mb << 20)
    return path


def restored_state(node: Phone) -> Path:
    env = new_phone(node)
    proc = backup(node, 'restore', str(node.card), **env)
    assert proc.returncode == 0, proc.out
    return Path(env['HOME']) / '.rightsframes'


def test_another_tools_folders_stay_out_and_are_named(phone):
    state = phone.home / '.rightsframes'
    sparse(state / 'vault' / 'archives' / 'old.tar.age', 600)
    (state / 'ops' / 'pgdata').mkdir(parents=True)
    (state / 'ops' / 'pgdata' / 'PG_VERSION').write_text('18')
    (state / 'oversight' / 'logs').mkdir(parents=True)
    (state / 'oversight' / 'logs' / 'run.log').write_text('kept')
    (state / 'legal').mkdir()
    (state / 'legal' / 'signed.md').write_text('/s/')  # legal/sign_declaration.py keeps them here
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0, proc.out
    assert 'ops, vault' in proc.out
    restored = restored_state(phone)
    assert (restored / 'oversight' / 'logs' / 'run.log').read_text() == 'kept'
    assert (restored / 'legal' / 'signed.md').read_text() == '/s/'
    assert (restored / 'daily' / 'last-run.json').is_file() and (restored / 'node-pins.jsonl').is_file()
    assert not (restored / 'vault').exists() and not (restored / 'ops').exists()


def test_another_tools_folder_is_backed_up_once_it_is_named(phone):
    state = phone.home / '.rightsframes'
    for name in ('one', 'two', 'three'):
        (state / name).mkdir()
        (state / name / 'file').write_text(name)
    (state / 'backup').mkdir(exist_ok=True)
    (state / 'backup' / 'also').write_text('one\ntwo\n')
    (state / 'backup' / 'rclone.conf').write_text('the login to the drive\n')
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0 and ': three' in proc.out, proc.out
    restored = restored_state(phone)
    assert [name for name in ('one', 'two', 'three') if (restored / name / 'file').is_file()] == ['one', 'two']
    assert (restored / 'daily').is_dir()
    # The new phone goes on taking them, and nothing else of rf-backup's own came along.
    assert (restored / 'backup' / 'also').read_text() == 'one\ntwo\n'
    assert sorted(path.name for path in (restored / 'backup').iterdir()) == ['also', 'rf-backup.log']


def test_another_tools_keys_are_pointed_out_with_a_command_that_adds_them(phone):
    state, keys = phone.home / '.rightsframes', ['age.key', 'agent_keys', 'my signing.pem', 'zz_signatures.jsonl']
    others = [f'a{n:02}' for n in range(20)]  # so many that the line cannot name them all
    for name in keys + others:
        (state / name).write_text(name)
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0 and all(name in proc.out for name in keys), proc.out
    assert (state / 'backup' / 'left-out').read_text().splitlines() == sorted(keys + others)
    command = re.search(r"printf '%s.*", proc.out).group(0)
    subprocess.run([BASH, '-c', command], env=phone.env, check=True, timeout=30)
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0 and 'printf' not in proc.out, proc.out
    assert (state / 'backup' / 'left-out').read_text().splitlines() == others
    restored = restored_state(phone)
    assert [name for name in keys + others if (restored / name).exists()] == keys
    assert all((restored / name).read_text() == name for name in keys)


def test_every_record_the_nodes_own_scripts_keep_is_in_a_backup():
    """A new tool's folder in ~/.rightsframes is either backed up or left out on purpose."""
    used = {name for script in (ROOT / 'termux').glob('*.sh')
            for name in re.findall(r'(?:HOME|~)/\.rightsframes/([\w-]+(?:\.jsonl)?)', script.read_text(encoding='utf-8'))}
    used.add('legal')  # the signed papers of legal/sign_declaration.py
    assert used - set(rf_backup.STATE) == {'pinnacle', 'secrets'}  # service logs, the passphrase
    assert set(rf_backup.STATE) <= used


def test_a_record_too_big_gives_way_to_the_ledger_and_needs_attention(phone):
    logs = phone.home / '.rightsframes' / 'oversight' / 'logs'
    sparse(logs / 'big.log', 600)
    (logs / 'small.log').write_text('kept')
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 4 and 'home/oversight/logs/big.log (600 MB)' in proc.out, proc.out
    assert 'copy read back byte for byte' in proc.out
    assert 'left_out' in str(entries(phone.data)[-1])
    restored = restored_state(phone) / 'oversight' / 'logs'
    assert [p.name for p in restored.iterdir()] == ['small.log']


def test_the_data_directory_goes_whatever_its_size(phone):
    """RF_BACKUP_MAX_MB limits the node's logs and papers. Without its ledger a backup is none."""
    sparse(phone.data / 'old' / 'copy.bin', 600)
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0 and 'copy read back byte for byte' in proc.out, proc.out
    restored = restored_state(phone).parent / 'rightsframes-data' / 'old' / 'copy.bin'
    assert restored.stat().st_size == 600 << 20


def test_a_restore_overwrites_nothing(phone):
    assert backup(phone, targets=str(phone.card)).returncode == 0
    ledger, pins = entries(phone.data), phone.pins.read_bytes()
    phone.pins.write_bytes(pins + b'\n')
    proc = backup(phone, 'restore', str(phone.card))
    assert proc.returncode == 0 and 'left as it is' in proc.out, proc.out
    assert entries(phone.data) == ledger and phone.pins.read_bytes() == pins + b'\n'


@pytest.mark.parametrize('damage', ['changed', 'truncated', 'wrong passphrase'])
def test_an_archive_that_does_not_prove_restores_nothing(phone, damage):
    assert backup(phone, targets=str(phone.card)).returncode == 0
    [archive] = archives(phone.card)
    env, blob = new_phone(phone), bytearray(archive.read_bytes())
    if damage == 'changed':
        blob[-40] ^= 1
    elif damage == 'truncated':
        del blob[-100:]
    else:
        (Path(env['HOME']) / '.rightsframes/secrets/rf_key_passphrase').write_text('another passphrase entirely\n')
    archive.write_bytes(blob)
    proc = backup(phone, 'restore', str(archive), **env)
    assert proc.returncode == 4, proc.out
    assert not (Path(env['HOME']) / 'rightsframes-data').exists()


def test_a_ledger_behind_the_public_pins_is_refused_and_good_backups_stay(phone):
    assert backup(phone, targets=str(phone.card)).returncode == 0
    good = archives(phone.card)
    shutil.rmtree(phone.data)
    shutil.copytree(phone.before, phone.data)  # the phone lost anchor #2
    proc = backup(phone, targets=str(phone.card), RF_BACKUP_KEEP='1')
    assert proc.returncode == 4 and 'behind the public pins' in proc.out, proc.out
    assert archives(phone.card) == good


def test_a_tampered_ledger_is_refused(phone):
    with contextlib.closing(sqlite3.connect(phone.data / 'ledger.db')) as conn:
        triggers = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")]
        for name in triggers:
            conn.execute(f'DROP TRIGGER "{name}"')
        conn.execute("UPDATE ledger_entries SET entry_type = 'forged' WHERE id = 2")
        conn.commit()
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 4 and 'independent verifier rejects it' in proc.out, proc.out
    assert archives(phone.card) == []


def test_an_unreachable_target_is_incomplete_and_the_others_are_still_written(phone):
    missing = phone.tmp / 'no-card' / 'backups'
    proc = backup(phone, targets=f'{missing} {phone.card}')
    assert proc.returncode == 2 and 'is the card or drive in?' in proc.out, proc.out
    assert len(archives(phone.card)) == 1


def test_an_rclone_copy_is_read_back_and_a_different_one_is_deleted(phone):
    phone.stub('rclone', RCLONE)
    remote = phone.tmp / 'remote' / 'RightsFrames'
    proc = backup(phone, targets='gdrive:RightsFrames', CORRUPT='1')
    assert proc.returncode == 4 and 'read back differs' in proc.out, proc.out
    assert archives(remote) == [] and 'node.backup' not in phone.entry_types()
    proc = backup(phone, targets='gdrive:RightsFrames')
    assert proc.returncode == 0, proc.out
    assert len(archives(remote)) == 1
    env = new_phone(phone)
    assert backup(phone, 'restore', 'gdrive:RightsFrames', **env).returncode == 0
    assert (Path(env['HOME']) / 'rightsframes-data' / 'ledger.db').is_file()


def test_retention_keeps_the_newest_and_the_first_of_each_month(phone):
    phone.card.mkdir()
    old = [f'rf-backup-2025{month:02d}{day:02d}T000000Z-a00000001.rfb' for month in range(1, 13) for day in (1, 2)]
    for name in [*old, 'mine.txt']:
        (phone.card / name).write_text('old')
    assert backup(phone, targets=str(phone.card), RF_BACKUP_KEEP='1').returncode == 0
    names = [p.name for p in archives(phone.card)]
    # Twelve first-of-month backups: this month's, and the eleven before it.
    assert names[:-1] == [name for name in old if '01T' in name][1:]
    assert (phone.card / 'mine.txt').exists(), 'only backups are ever pruned'


def test_retention_keeps_the_last_backup_of_each_day(phone):
    phone.card.mkdir()
    old = [f'rf-backup-202501{day:02d}T{hour:02d}0000Z-a00000001.rfb' for day in range(1, 11) for hour in (1, 9, 17)]
    for name in old:
        (phone.card / name).write_text('old')
    assert backup(phone, targets=str(phone.card), RF_BACKUP_KEEP='4').returncode == 0
    names = [p.name for p in archives(phone.card)]
    # The first of the month; the last one of days 8, 9 and 10, and today's; the newest four.
    assert names[:-1] == [old[0], *[name for name in old if name[16:21] in ('08T17', '09T17')], *old[27:]]


def test_status_needs_attention_without_a_recent_backup(phone):
    proc = backup(phone, 'status', targets=str(phone.tmp / 'no-card' / 'backups'))
    assert proc.returncode == 2 and 'is the card or drive in?' in proc.out, proc.out
    phone.card.mkdir()
    assert backup(phone, 'status', targets=str(phone.card)).returncode == 4
    (phone.card / 'rf-backup-20250101T000000Z-a00000001.rfb').write_text('old')
    assert backup(phone, 'status', targets=str(phone.card)).returncode == 4


def test_install_keeps_other_cron_jobs_and_checks_its_targets(phone):
    phone.crontab.write_text('0 1 * * * other-job\n')
    phone.stub('rclone', RCLONE)
    assert backup(phone, '--install', 'relative/folder').returncode == 1
    assert backup(phone, '--install', 'nosuch:RightsFrames').returncode == 1
    assert phone.crontab.read_text() == '0 1 * * * other-job\n'
    script = phone.repo / 'termux' / 'rf-backup.sh'  # --install sets the mode of the script it links
    script.parent.mkdir()
    shutil.copy(SCRIPT, script)
    for _ in range(2):
        proc = subprocess.run([BASH, str(script), '--install', 'gdrive:RightsFrames'], env=phone.env,
                              text=True, capture_output=True, timeout=60)
        assert proc.returncode == 0, proc.stdout + proc.stderr
    jobs = phone.crontab.read_text().splitlines()
    assert jobs[0] == '0 1 * * * other-job' and len(jobs) == 2 and jobs[1].startswith('23 5 * * * ')
    assert os.path.realpath(phone.prefix / 'bin' / 'rf-backup') == str(script)


# ------------------------------------------------ nights the phone sleeps through ---

def installed(node: Phone, *targets: Path, schedule: str = '23 5 * * *') -> Path:
    """What --install leaves: the targets, and the cron line of the nightly backup."""
    home = node.home / '.rightsframes' / 'backup'
    home.mkdir(exist_ok=True)
    (home / 'targets').write_text(''.join(f'{target}\n' for target in targets))
    node.crontab.write_text(f'{schedule} {BASH} {SCRIPT} >>{home}/cron.out 2>&1 # RightsFrames-Termux rf-backup\n')
    return home


ARCHIVE = 'ok archive rf-backup-20261229T031800Z-a{:08d}.rfb: 9 files, 0.9 MB sealed'
PROVEN = 'ok gdrive:RightsFrames copy read back byte for byte'


def logged(home: Path, hours_ago: float, *lines: str) -> None:
    """Make these lines the log's last backup, begun then."""
    (home / 'rf-backup.log').write_text(''.join(f'{stamp(hours_ago)} {line}\n' for line in lines if line))


def last_backup(home: Path, hours_ago: float, end: str = 'END rc=0', anchors: int = 2) -> None:
    """The last backup began then, ended in this way ('': not at all), and one target has its copy."""
    logged(home, hours_ago, f'START rf-backup 1.3.0 anchors={anchors} data=x', ARCHIVE.format(anchors), PROVEN, end)


def test_a_night_the_phone_slept_through_is_backed_up_once_after_the_days_anchor(phone):
    home = installed(phone, phone.card)
    assert backup(phone).returncode == 0
    last_backup(home, hours_ago=25)
    phone.last_run(hours_ago=27)
    # Cron asks rf-daily twice an hour, and nothing else has to be scheduled for the backup.
    proc = phone.run('catch-up')
    assert proc.returncode == 0 and phone.pin_seqs() == [1, 2, 3], proc.out
    assert proc.out.index('anchor #3 is in a proven backup') < proc.out.index('● published')
    assert [path.name[-12:] for path in archives(phone.card)] == ['00000002.rfb', '00000003.rfb'], 'with the anchor of the day'
    assert phone.run('catch-up').out == ''
    assert phone.entry_types().count('node.backup') == 2 and phone.pin_seqs() == [1, 2, 3]


def test_catch_up_backs_up_only_when_it_is_overdue(phone):
    home = installed(phone, phone.card)
    nowhere = str(phone.tmp / 'nowhere')  # without a ledger a run stops once it has started, which is all this looks at
    assert backup(phone, 'catch-up', RF_DATA_DIR=nowhere).out == '', 'nothing to save yet'
    for hours, end, due in (
            (23.9, 'END rc=0', False),  # tonight's own run is still to come
            (24.2, 'END rc=0', True),
            (24.2, 'END rc=4', True),
            (3, 'END rc=4', False),     # an archive that does not prove: it needs you, not a try every two hours
            (1.9, '', False),
            (2.1, '', True)):           # Android stopped it half way
        last_backup(home, hours, end)
        proc = backup(phone, 'catch-up', RF_DATA_DIR=nowhere)
        assert ('── RightsFrames backup' in proc.out) is due, (hours, end, proc.out)
        assert proc.returncode == (1 if due else 0) and (due or proc.out == ''), proc.out
    assert '--alert-once' in phone.notifications(), 'the same failure again makes no second sound'
    # The last of them stopped with an error of the setup. That needs you, too: no try every two hours.
    log = home / 'rf-backup.log'
    log.write_text(re.sub(r'^\S+', stamp(3), log.read_text(), flags=re.MULTILINE))
    assert backup(phone, 'catch-up', RF_DATA_DIR=nowhere).out == ''


def test_a_target_that_was_out_of_reach_gets_its_copy_once_it_answers(phone):
    drive = phone.tmp / 'drive' / 'backups'
    home = installed(phone, phone.card, drive)
    assert backup(phone).returncode == 2
    assert backup(phone, 'catch-up').out == '', 'not again within two hours'
    last_backup(home, 3, 'END rc=2')
    assert backup(phone, 'catch-up').out == '', 'still out of reach: nothing to try'
    drive.parent.mkdir()
    proc = backup(phone, 'catch-up')
    assert proc.returncode == 0 and f'answering now: {drive}' in proc.out, proc.out
    assert len(archives(drive)) == 1
    assert len(archives(phone.card)) == 1, 'a copy every two hours would push the older days out'
    assert phone.notifications().endswith('remove rf-backup\n'), 'the warning goes with its cause'
    last_backup(home, 3)
    assert backup(phone, 'catch-up').out == ''


def test_one_target_that_answers_does_not_wait_for_another(phone):
    phone.stub('rclone', RCLONE.replace('case ${args[0]} in', '[ -e "$REMOTE_DIR" ] || exit 1\ncase ${args[0]} in'))
    drive = phone.tmp / 'drive' / 'backups'
    home = installed(phone, Path('gdrive:RightsFrames'), drive)
    assert backup(phone).returncode == 2
    drive.parent.mkdir()
    last_backup(home, 3, 'END rc=2')
    assert backup(phone, 'catch-up').returncode == 0 and len(archives(drive)) == 1
    (phone.tmp / 'remote').mkdir()
    last_backup(home, 3)
    proc = backup(phone, 'catch-up')
    assert proc.returncode == 0 and 'answering now: gdrive:RightsFrames' in proc.out, proc.out
    assert len(archives(phone.tmp / 'remote' / 'RightsFrames')) == len(archives(drive)) == 1


def held(node: Phone) -> list[int]:
    """The newest anchor of each backup on the card."""
    return [int(path.name[-12:-4]) for path in archives(node.card)]


def public(node: Phone) -> list[int]:
    return [json.loads(line)['seq'] for line in node.published().splitlines()]


def take_the_card(node: Phone) -> None:
    node.card.parent.rename(node.tmp / 'no-card')


def put_the_card_back(node: Phone) -> None:
    (node.tmp / 'no-card').rename(node.card.parent)


def pinned_earlier(node: Phone, hours: float) -> None:
    """The newest anchor, which is not public yet, was made that long ago."""
    *others, newest = node.pins.read_text().splitlines()
    newest = json.dumps({**json.loads(newest), 'anchor_created_at': stamp(hours)}, sort_keys=True, separators=(',', ':'))
    node.pins.write_text('\n'.join([*others, newest]) + '\n')


def test_an_anchor_becomes_public_once_a_proven_backup_holds_it(phone):
    """A phone lost with a public anchor in no backup could not continue the record."""
    installed(phone, phone.card)
    proc = phone.run()
    assert proc.returncode == 0 and held(phone) == public(phone)[-1:] == [3], proc.out
    assert proc.out.index('● backup     anchor #3 is in a proven backup') < proc.out.index('● published')
    # An anchor in between, as a recorded agent run makes it, is no exception.
    proc = phone.run('anchor')
    assert proc.returncode == 0 and held(phone) == [3, 4] and public(phone)[-1] == 4, proc.out
    assert phone.run('catch-up').out == '' and held(phone) == [3, 4]


def test_an_anchor_stays_on_the_phone_while_no_backup_can_be_made(phone):
    installed(phone, phone.card)
    take_the_card(phone)
    services = {'RF_TSA_URLS': 'http://127.0.0.1:9/'}
    proc = phone.run(**services)
    assert proc.returncode == 5 and phone.pin_seqs() == [1, 2, 3] and public(phone) == [1, 2], proc.out
    assert 'is published once a backup holds it' in proc.out and 'is the card or drive in?' in proc.out, proc.out
    assert 'timestamps' not in proc.out and 'witnesses' not in proc.out, 'nobody else has seen it either'
    assert 'RightsFrames daily: not_pushed' in phone.notifications() and 'RightsFrames backup: exit 2' in phone.notifications()
    # Two hours later the card is in again. The same anchor is saved and published, and none is added.
    assert phone.run('catch-up').out == ''
    put_the_card_back(phone)
    phone.last_run(hours_ago=2.1)
    proc = phone.run('catch-up')
    assert proc.returncode == 0 and phone.pin_seqs() == public(phone) == [1, 2, 3], proc.out
    assert held(phone) == [3] and proc.out.count('✖') == 0


# What Termux's rclone 1.76.1 says on a phone without a network (tried there).
NO_WAY_OUT = r"""
cat >&2 <<'SAID'
2027/01/01 23:01:23 CRITICAL: Failed to create file system for destination "gdrive:RightsFrames/": couldn't find root directory \
ID: Get "https://www.googleapis.com/drive/v3/files/root?alt=json&fields=id&prettyPrint=false&supportsAllDrives=true": \
dial tcp: lookup www.googleapis.com: no such host
SAID
exit 1
""".replace('\\\n', '')


def test_a_night_without_internet_is_called_that(phone):
    """The backup goes first, so it is the one that finds no way out. A target at fault is still named."""
    home = installed(phone, 'gdrive:RightsFrames')
    phone.stub('rclone', NO_WAY_OUT)
    proc = phone.run()
    assert proc.returncode == 5 and 'once a backup holds it: gdrive:RightsFrames not backed up: ' in proc.out, proc.out
    assert 'no such host' in proc.out and 'no internet' not in proc.out, 'GitHub answered: something else is wrong'

    phone.git('config', '--unset', f'url.{phone.bare}.insteadOf')
    phone.git('config', 'url.https://nobody.invalid/.insteadOf', GITHUB_URL)
    phone.git('config', 'remote.origin.proxy', '')
    proc = phone.run()
    assert proc.returncode == 5 and phone.pin_seqs() == [1, 2, 3, 4] and public(phone) == [1, 2], proc.out
    assert 'anchor #4 is signed and pinned, and is published once a backup holds it: this phone has no internet\n' in proc.out
    assert 'this phone has no internet' in phone.run('status').out

    take_the_card(phone)
    (home / 'targets').write_text(f'{phone.card}\n')
    proc = phone.run()
    assert proc.returncode == 5 and 'is the card or drive in?' in proc.out and 'no internet' not in proc.out, proc.out


@pytest.mark.parametrize('first, hours, code, last', [
    ('', 11.9, 5, 2), ('', 12.1, 4, 3), ('0', 0, 4, 3), ('always', 300, 5, 2), ('off', 0, 0, 3)])
def test_how_long_an_anchor_waits_for_a_backup_that_fails(phone, first, hours, code, last):
    installed(phone, phone.card)
    take_the_card(phone)
    if hours:
        assert phone.run(RF_BACKUP_FIRST='always').returncode == 5
        pinned_earlier(phone, hours)
        phone.last_run(hours_ago=2.1)
        proc = phone.run('catch-up', RF_BACKUP_FIRST=first)
    else:
        proc = phone.run(RF_BACKUP_FIRST=first)
    assert proc.returncode == code and phone.pin_seqs() == [1, 2, 3] and public(phone)[-1] == last, proc.out
    waited = f'anchor #3 waited {hours:.0f} h for one and is published without: ' in proc.out
    assert waited is (code == 4), proc.out
    assert ('no backup holds anchor #3' in str(phone.status()['attention'])) is (code != 0)


def test_a_recorded_runs_anchor_does_not_wait_for_a_backup_that_fails(phone):
    """The start of a recorded run has to be public before its command may begin."""
    installed(phone, phone.card)
    take_the_card(phone)
    proc = phone.run('anchor')
    assert proc.returncode == 0 and public(phone)[-1] == 3, proc.out
    assert 'no backup holds anchor #3 yet, and it is published all the same: ' in proc.out, proc.out
    # Nor does it try to make one if nothing is published anyway.
    phone.bare.rename(phone.tmp / 'no-github')
    proc = phone.run('anchor')
    assert proc.returncode == 5 and 'without GitHub nothing is published now' in proc.out, proc.out
    (phone.tmp / 'no-github').rename(phone.bare)
    # The next daily run saves and publishes both.
    put_the_card_back(phone)
    proc = phone.run()
    assert proc.returncode == 0 and held(phone) == [5] and public(phone) == [1, 2, 3, 4, 5], proc.out


def test_without_a_backup_target_the_daily_run_publishes_and_says_what_that_means(phone):
    proc = phone.run()
    assert proc.returncode == 0 and public(phone)[-1] == 3, proc.out
    assert '▲ backup     no backup target is set up: if this phone is lost, its record ends' in proc.out, proc.out
    proc = phone.run(RF_BACKUP_FIRST='always')
    assert proc.returncode == 5 and public(phone)[-1] == 3 and 'no backup target is set up' in proc.out, proc.out
    assert phone.run(RF_BACKUP_FIRST='soon').returncode == 1


def test_an_anchor_that_a_backup_holds_already_is_not_saved_again(phone):
    home = installed(phone, phone.card)
    asked = lambda number, **env: backup(phone, 'anchor', number, **env)  # noqa: E731
    assert asked('2').returncode == 0 and held(phone) == [2]
    proc = asked('2')
    assert proc.returncode == 0 and 'is in a proven backup already' in proc.out and len(archives(phone.card)) == 1
    assert asked('3').returncode == 4, 'there is no such anchor, so no backup can hold it'
    assert asked('x').returncode == asked('0').returncode == 1
    # One of two targets is enough, and the other one is still reported.
    (home / 'rf-backup.log').unlink()
    proc = asked('2', RF_BACKUP_TARGETS=f'{phone.tmp}/no-card/x {phone.card}')
    assert proc.returncode == 0 and 'incomplete' in proc.out and 'is the card or drive in?' in proc.out, proc.out
    (home / 'targets').unlink()
    assert asked('2').returncode == 3


def test_an_anchor_waits_for_a_backup_that_is_under_way(phone):
    import fcntl  # not on Windows, where this file is read and skipped

    home = installed(phone, phone.card)
    with ThreadPoolExecutor() as pool, (home / 'lock').open('w') as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        waiting = pool.submit(backup, phone, 'anchor', '2')
        time.sleep(1)
        assert not waiting.done()
        last_backup(home, hours_ago=0.01)  # that one saved the anchor
        other.close()
        proc = waiting.result(timeout=60)
    assert proc.returncode == 0 and 'is in a proven backup already' in proc.out and not phone.card.exists(), proc.out


def test_catch_up_backs_up_an_anchor_that_was_published_without_one(phone):
    installed(phone, phone.card)
    assert backup(phone).returncode == 0
    assert held(phone) == [2] and backup(phone, 'catch-up').out == ''
    assert phone.run('anchor', RF_BACKUP_FIRST='off').returncode == 0 and held(phone) == [2]
    proc = backup(phone, 'status')
    assert proc.returncode == 0 and 'anchors to #2 of #3' in proc.out, proc.out
    proc = phone.run('catch-up')
    assert proc.returncode == 0 and 'anchor #3 is in no backup yet' in proc.out, proc.out
    assert held(phone) == [2, 3] and phone.run('catch-up').out == ''
    # So does the daily run itself, once its anchor is public, and that has an exit code of its own.
    proc = phone.run(RF_BACKUP_FIRST='off')
    assert proc.returncode == 0 and proc.out.index('● published') < proc.out.index('anchor #4 is in no backup yet'), proc.out
    assert held(phone) == [2, 3, 4]


def test_a_new_anchor_does_not_hurry_a_backup_that_needs_something_else_first(phone):
    home = installed(phone, phone.card)
    for hours, end, due in ((1.9, 'END rc=2', False), (2.1, 'END rc=2', True),  # a target out of reach: every two hours
                            (0.1, 'END rc=4', True),    # saved, with a warning: the ledger still goes
                            (0.1, 'END rc=0', True), (0.1, '', False)):  # under way, or broken off
        last_backup(home, hours, end, anchors=1)
        proc = backup(phone, 'catch-up', RF_KEY_PASSPHRASE_FILE='/nowhere')
        assert ('anchor #2 is in no backup yet' in proc.out) is due, (hours, end, proc.out)


@pytest.mark.parametrize('lines', [
    ['bad backup it was changed', 'END rc=4'],
    [ARCHIVE.format(2), 'bad gdrive:RightsFrames the copy read back differs from what was sent, and was deleted', 'END rc=4'],
    ['END rc=1'],
])
def test_a_backup_that_failed_is_tried_once_for_each_new_anchor(phone, lines):
    """It needs you, not a try every half hour. But the next anchor is no more in a backup than this one."""
    home = installed(phone, phone.card)
    logged(home, 0.1, 'START rf-backup 1.3.0 anchors=2 data=x', *lines)
    assert backup(phone, 'catch-up').out == ''
    logged(home, 0.1, 'START rf-backup 1.3.0 anchors=1 data=x', *lines)  # anchor #2 came after it began
    for due in (True, False):
        proc = backup(phone, 'catch-up', RF_KEY_PASSPHRASE_FILE='/nowhere')
        assert ('anchor #2 is in no backup yet' in proc.out) is due, proc.out
    # An older version did not write down how many anchors there were. What it saved counts all the same.
    logged(home, 0.1, 'START rf-backup 1.2.0 data=x', ARCHIVE.format(2), PROVEN, 'END rc=0')
    assert backup(phone, 'catch-up').out == ''


def test_the_timers_own_run_saves_what_came_without_an_anchor(phone):
    """The API and the signing of the papers write to the ledger, and an anchor covers that a day later."""
    home = installed(phone, phone.card)
    command = f'{BASH} {SCRIPT} >>{home}/cron.out 2>&1'  # the job as cron runs it
    for count in (1, 2):
        next_second()
        assert subprocess.run([BASH, '-c', command], cwd=phone.tmp, env=phone.env, timeout=300, stdin=subprocess.DEVNULL).returncode == 0
        assert len(archives(phone.card)) == count, (home / 'cron.out').read_text()


def test_a_drill_restores_the_newest_backup_and_throws_it_away(phone):
    installed(phone, phone.card)
    proc = backup(phone, 'drill')
    assert proc.returncode == 4 and 'no backup here yet' in proc.out, proc.out
    assert backup(phone).returncode == 0
    before = {p: p.read_bytes() for p in phone.home.rglob('*') if p.is_file() and 'backup' not in p.parts}
    proc = backup(phone, 'drill')
    assert proc.returncode == 0, proc.out
    assert 'passes the independent verifier' in proc.out and 'fetched and restored in' in proc.out
    # Only the ledger has changed: it records the drill, and this is no backup.
    after = {p: p.read_bytes() for p in phone.home.rglob('*') if p.is_file() and 'backup' not in p.parts}
    assert {p.name for p in after if after[p] != before.get(p)} <= {'ledger.db', 'ledger.db-wal', 'ledger.db-shm'}
    entry_id, _, kind, payload, *_ = entries(phone.data)[-1]
    assert kind == 'node.backup.drill' and f'entry {entry_id} records the drill' in proc.out
    [archive] = archives(phone.card)
    drilled = json.loads(payload)['targets'][str(phone.card)]
    assert (drilled['result'], drilled['archive'], drilled['anchors']) == ('restored', archive.name, 2)
    assert not list(phone.home.glob('rightsframes-restore-*'))
    # rf-all asks once a month.
    monthly = lambda: backup(phone, 'drill', '--monthly').out.count('passes the independent verifier')  # noqa: E731
    assert monthly() == 0 and len(entries(phone.data)) == entry_id
    last = phone.home / '.rightsframes' / 'backup' / 'drilled'
    os.utime(last, (last.stat().st_atime, last.stat().st_mtime - 31 * 86400))
    assert (monthly(), monthly()) == (1, 0)
    # A new target has never been tried, and one tried by name says nothing about the others.
    drive = phone.tmp / 'card' / 'drive'
    installed(phone, phone.card, drive)
    assert backup(phone).returncode == 0 and backup(phone, 'drill', str(drive)).returncode == 0
    assert (monthly(), monthly()) == (2, 0)


def test_a_drill_finds_what_would_not_restore(phone):
    installed(phone, phone.card)
    assert backup(phone).returncode == 0
    [archive] = archives(phone.card)
    good = archive.read_bytes()
    archive.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
    proc = backup(phone, 'drill')
    assert proc.returncode == 4 and 'it was changed' in proc.out, proc.out
    assert json.loads(entries(phone.data)[-1][3])['targets'] == {str(phone.card): {'result': 'failed'}}
    assert not (phone.home / '.rightsframes' / 'backup' / 'drilled').exists()
    archive.write_bytes(good)
    # The backup of another history, though it holds together in itself.
    with contextlib.closing(sqlite3.connect(phone.data / 'ledger.db')) as conn, conn:
        conn.execute('DROP TRIGGER IF EXISTS ledger_no_update')
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
            conn.execute(f'DROP TRIGGER {name}')
        count = json.loads(entries(phone.data)[-2][3])['entries']
        conn.execute('UPDATE ledger_entries SET entry_hash = ? WHERE id = ?', ('0' * 64, count))
    proc = backup(phone, 'drill', RF_BACKUP_RECORD='0')
    assert proc.returncode == 4 and 'holds another history than the ledger of this node' in proc.out, proc.out
    assert backup(phone, 'drill', str(phone.tmp / 'no-card' / 'x')).returncode == 2
    assert backup(phone, 'drill', 'one', 'two').returncode == 1


@pytest.mark.parametrize('schedule', ['23 5 * * 0', '23 5,17 * * *', '#23 5 * * *'])
def test_catch_up_is_only_for_a_backup_once_a_day(phone, schedule):
    last_backup(installed(phone, phone.card, schedule=schedule), hours_ago=300)
    proc = backup(phone, 'catch-up')
    assert (proc.returncode, proc.out) == (0, '') and not phone.card.exists()


def test_a_crontab_that_lost_the_backups_line_does_not_end_the_backups(phone):
    installed(phone, phone.card)
    phone.crontab.unlink()
    for reason in ('this phone has made no backup yet', 'anchor #3 is in no backup yet'):
        proc = backup(phone, 'catch-up')
        assert proc.returncode == 0 and reason in proc.out, proc.out
        assert backup(phone, 'catch-up').out == ''
        assert phone.run('anchor', RF_BACKUP_FIRST='off').returncode == 0


def test_catch_up_leaves_a_backup_that_is_under_way_alone(phone):
    import fcntl  # not on Windows, where this file is read and skipped

    home = installed(phone, phone.card)
    last_backup(home, hours_ago=30)
    with (home / 'lock').open('w') as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        proc = backup(phone, 'catch-up')
        assert (proc.returncode, proc.out) == (0, '')
        assert backup(phone).returncode == 1, 'one that you ask for says that another is running'
    assert backup(phone, 'catch-up').returncode == 0 and len(archives(phone.card)) == 1


def test_rf_backup_is_a_subcommand_of_rf(phone):
    proc = subprocess.run([BASH, str(ROOT / 'termux' / 'rf.sh'), 'backup', '--version'], env=phone.env,
                          text=True, capture_output=True, timeout=60)
    assert proc.returncode == 0 and proc.stdout.startswith('rf-backup '), proc.stdout + proc.stderr
