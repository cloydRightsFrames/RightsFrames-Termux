"""termux/rf-backup.sh against a real sealed ledger, a local stand-in for GitHub and folder
or rclone targets: a backup counts only once it is proven, and a restore overwrites nothing."""
from __future__ import annotations

import contextlib
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rf_daily import BASH, Phone  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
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
  rcat) mkdir -p "${path%/*}"; cat > "$path" ;;
  cat) cat "$path"; [ -z "${CORRUPT:-}" ] || printf x ;;
  lsf) [ -d "$path" ] || exit 3; ls "$path" ;;
  deletefile) rm "$path" ;;
  *) exit 9 ;;
esac
"""


@pytest.fixture
def phone(tmp_path):
    """A node whose anchors #1 and #2 are published, with the code in its checkout."""
    node = Phone(tmp_path)
    for name in ('core', 'verifier', 'tools'):
        shutil.copytree(ROOT / name, node.repo / name, ignore=shutil.ignore_patterns('__pycache__'))
    node.before = tmp_path / 'data-before'
    shutil.copytree(node.data, node.before)
    assert node.run().returncode == 0
    node.card = tmp_path / 'card' / 'backups'
    node.card.parent.mkdir()
    node.env['REMOTE_DIR'] = str(tmp_path / 'remote')
    return node


def backup(node: Phone, *args: str, targets: str | None = None, **env: str) -> subprocess.CompletedProcess:
    if targets is not None:
        env['RF_BACKUP_TARGETS'] = targets
    proc = subprocess.run([BASH, str(SCRIPT), *args], cwd=node.tmp, env={**node.env, **env},
                          text=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)
    proc.out = proc.stdout + proc.stderr
    return proc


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
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0, proc.out
    assert 'ops, vault' in proc.out
    restored = restored_state(phone)
    assert (restored / 'oversight' / 'logs' / 'run.log').read_text() == 'kept'
    assert (restored / 'daily' / 'last-run.json').is_file() and (restored / 'node-pins.jsonl').is_file()
    assert not (restored / 'vault').exists() and not (restored / 'ops').exists()


def test_another_tools_folder_is_backed_up_once_it_is_named(phone):
    state = phone.home / '.rightsframes'
    for name in ('one', 'two', 'three'):
        (state / name).mkdir()
        (state / name / 'file').write_text(name)
    (state / 'backup').mkdir(exist_ok=True)
    (state / 'backup' / 'also').write_text('one\ntwo\n')
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 0 and ': three' in proc.out, proc.out
    restored = restored_state(phone)
    assert [name for name in ('one', 'two', 'three') if (restored / name / 'file').is_file()] == ['one', 'two']
    assert (restored / 'daily').is_dir()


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
    taken = set(re.search(r"^STATE = f'([^{]+)", SCRIPT.read_text(encoding='utf-8'), re.M).group(1).split())
    assert used - taken == {'backup', 'pinnacle', 'secrets'}  # its own files, service logs, the passphrase
    assert taken <= used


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


def test_a_data_directory_over_the_limit_names_its_largest_files(phone):
    sparse(phone.data / 'old' / 'copy.bin', 600)
    proc = backup(phone, targets=str(phone.card))
    assert proc.returncode == 4 and 'data/old/copy.bin (600 MB)' in proc.out, proc.out
    assert archives(phone.card) == []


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


def test_status_needs_attention_without_a_recent_backup(phone):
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


def test_rf_backup_is_a_subcommand_of_rf(phone):
    proc = subprocess.run([BASH, str(ROOT / 'termux' / 'rf.sh'), 'backup', '--version'], env=phone.env,
                          text=True, capture_output=True, timeout=60)
    assert proc.returncode == 0 and proc.stdout.startswith('rf-backup '), proc.stdout + proc.stderr
