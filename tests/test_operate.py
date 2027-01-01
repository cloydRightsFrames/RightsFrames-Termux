"""core/operate.py: a node on a server that signs, backs up, publishes and watches itself.

Each test runs whole rounds of the real program, in this process and against a real git
repository, and breaks something: the place where the record is published, the backups, the
node, the clock. Time-stamp authorities and witnesses are the stand-ins of their own tests.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'core'), str(Path(__file__).resolve().parent)]
import operate  # noqa: E402
import rf_backup  # noqa: E402
import rf_core  # noqa: E402
import rf_keyseal  # noqa: E402
import rf_private  # noqa: E402
import rf_record  # noqa: E402
import tsa_stub  # noqa: E402
from test_rf_buyer_check import Buyer, WitnessService  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which('git') is None, reason='needs git')
HOUR, DAY = dt.timedelta(hours=1), dt.timedelta(days=1)
needs_links = pytest.mark.skipif(os.name == 'nt', reason='a link needs a right of its own on Windows')


def git(repo: Path, *args: str, data: bytes | None = None) -> str:
    who = {f'GIT_{who}_{what}': 'x@example.org' for who in ('AUTHOR', 'COMMITTER') for what in ('NAME', 'EMAIL')}
    done = subprocess.run(['git', f'--git-dir={repo}', *args], input=data, capture_output=True, check=True,
                          env={**os.environ, **who})
    return done.stdout.decode().strip()


class Server:
    """A node with its operator, and the places it writes to."""

    def __init__(self, tmp: Path, monkeypatch, caplog) -> None:
        self.tmp, self.monkeypatch, self.caplog, self.ahead = tmp, monkeypatch, caplog, dt.timedelta(0)
        self.data, self.places = tmp / 'node' / 'data', tmp / 'places'
        self.bare, self.backups, self.copy = (self.places / name for name in ('record.git', 'backups', 'copy'))
        self.places.mkdir()
        (tmp / 'passphrase').write_text('correct horse battery staple\n')
        (tmp / 'passphrase').chmod(0o600)
        self.env = {'RF_DATA_DIR': str(self.data), 'RF_KEY_PASSPHRASE_FILE': str(tmp / 'passphrase'),
                    'RF_PUBLISH_TO': str(self.bare), 'RF_BACKUP_TO': str(self.backups), 'RF_TSA_URLS': ''}
        monkeypatch.setenv('RF_KEY_PASSPHRASE_FILE', self.env['RF_KEY_PASSPHRASE_FILE'])
        monkeypatch.setattr(operate, '_now', self.now)
        monkeypatch.setattr(rf_core, '_utc_now', lambda: self.now().isoformat(timespec='microseconds').replace('+00:00', 'Z'))
        self.live_in(self.data)

    def now(self) -> dt.datetime:
        return dt.datetime.now(dt.timezone.utc) + self.ahead

    def live_in(self, data: Path) -> None:
        """Point the node's code at this data directory."""
        self.data = data
        self.env['RF_DATA_DIR'] = str(data)
        for name, leaf in (('DATA_DIR', '.'), ('DB_PATH', 'ledger.db'), ('PRIVATE_KEY_PATH', 'signing_key.pem'),
                           ('PUBLIC_KEY_PATH', 'signing_key.pub.pem'), ('KEY_ID_PATH', 'signing_key.id'),
                           ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
            self.monkeypatch.setattr(rf_core, name, data / leaf)

    def settings(self, **env: str) -> operate.Settings:
        self.env.update(env)
        return operate.settings_from(self.env)

    def round(self, later: dt.timedelta = dt.timedelta(0), **env: str) -> int:
        self.ahead += later
        self.caplog.clear()
        with self.caplog.at_level(logging.INFO):
            return operate.once(self.settings(**env))

    def write(self, count: int = 3) -> None:
        for n in range(count):
            rf_core.append_entry('agent.action', {'n': n})

    @property
    def said(self) -> str:
        return '\n'.join(record.getMessage() for record in self.caplog.records)

    @property
    def state(self) -> dict:
        return operate.read_state(self.data)

    @property
    def problems(self) -> dict[str, str]:
        return {what: item['text'] for what, item in self.state['problems'].items()}

    def anchors(self) -> int:
        return len((self.data / 'anchors.jsonl').read_text().splitlines())

    def pins(self) -> list[int]:
        """The anchors that the published branch names."""
        return [json.loads(line)['seq'] for line in git(self.bare, 'show', f'{rf_record.BRANCH}:node-pins.jsonl').splitlines()]

    def published(self) -> set[str]:
        return set(git(self.bare, 'ls-tree', '-r', '--name-only', rf_record.BRANCH).splitlines())

    def tip(self) -> str:
        return git(self.bare, 'rev-parse', rf_record.BRANCH)

    def saved(self) -> list[int]:
        """The anchors at which the backups end."""
        return [int(name[-12:-4]) for name in sorted(os.listdir(self.backups))] if self.backups.is_dir() else []

    def lose(self) -> None:
        """The machine is gone, with all that the node had there."""
        for path in self.data.rglob('*'):
            path.chmod(0o700)  # git's objects are read-only, and Windows deletes no such file
        shutil.rmtree(self.data)

    def types(self) -> list[str]:
        with contextlib.closing(sqlite3.connect(self.data / 'ledger.db')) as conn:
            return [row[0] for row in conn.execute('SELECT entry_type FROM ledger_entries ORDER BY id')]

    def buyer_check(self) -> tuple[int, str]:
        shutil.rmtree(self.tmp / 'buyer', ignore_errors=True)
        checked = Buyer(self.tmp, self.bare).check('--skip-demo')
        return checked.returncode, checked.out


@pytest.fixture
def server(tmp_path, monkeypatch, caplog):
    """A new node; the key derivation is a cheap one, whose cost is tested elsewhere."""
    monkeypatch.setattr(rf_keyseal, 'ARGON2_DEFAULT', {'name': 'argon2id', 'memory_cost': 19456, 'iterations': 2, 'lanes': 1})
    monkeypatch.setattr(rf_keyseal, 'SCRYPT_DEFAULT', {'name': 'scrypt', 'n': 1 << 15, 'r': 8, 'p': 1})
    monkeypatch.setattr('tempfile.tempdir', None)
    return Server(tmp_path, monkeypatch, caplog)


# --- when all goes well ---

def test_a_new_node_signs_saves_publishes_and_practises_at_once(server):
    server.write()
    assert server.round(RF_PUBLISH_COPIES=str(server.copy)) == 0, server.said
    assert server.anchors() == 1 and server.pins() == [1] and server.saved() == [1]
    assert server.types()[-3:] == ['audit.cli', 'node.backup', 'node.backup.drill']
    assert {path.name for path in server.copy.iterdir()} == {'node-pins.jsonl', 'README.md'} == server.published()
    assert server.state['published']['commit'] == server.tip() and server.problems == {}
    # Nothing is left of the copies that it made, and none of its keys is a plain file.
    assert not list((server.data / 'tmp').iterdir())
    assert all(rf_keyseal.is_sealed(path.read_bytes()) for path in server.data.glob('*.pem') if '.pub' not in path.name)


def test_it_signs_when_it_is_time_and_there_is_something_new(server):
    server.write()
    assert server.round(RF_ANCHOR_EVERY='1h') == 0
    before = (server.tip(), server.types())
    # The entries it writes itself are no reason to sign, or it would never come to rest.
    assert server.round(2 * HOUR) == 0 and server.said == ''
    assert (server.tip(), server.types()) == before and server.anchors() == 1
    server.write()
    assert server.round() == 0 and server.anchors() == 2, server.said
    server.write()
    assert server.round(HOUR / 2) == 0 and server.anchors() == 2  # not yet
    assert server.round(HOUR / 2) == 0 and server.anchors() == 3
    assert server.round(DAY - HOUR) == 0 and server.anchors() == 3
    assert server.round(HOUR) == 0 and server.anchors() == 4  # a day in which nothing happened
    assert server.pins() == [1, 2, 3, 4] and server.saved() == [1, 2, 3, 4]
    assert server.published() == {'README.md', 'node-pins.jsonl', *(f'proofs/0000000{n}-0000000{n + 1}.json' for n in (1, 2, 3))}
    code, said = server.buyer_check()
    assert code == 0 and 'VERIFIED: 3 consecutive append-only proofs verify (anchors #1 to #4' in said, said


def test_an_anchor_that_somebody_else_asked_for_is_saved_and_published(server):
    assert server.round() == 0
    server.write()
    rf_core.create_anchor()
    rf_core.create_anchor()
    assert server.round() == 0 and server.pins() == [1, 3] and server.saved() == [1, 3], server.said
    assert 'proofs/00000001-00000003.json' in server.published()


def test_every_new_file_reaches_the_copies(server):
    for _ in range(3):
        server.write()
        assert server.round(DAY, RF_PUBLISH_COPIES=f'{server.copy} {server.places / "second"}') == 0, server.said
    for copy in (server.copy, server.places / 'second'):
        assert {path.relative_to(copy).as_posix() for path in copy.rglob('*') if path.is_file()} == server.published()
        for name in server.published():
            assert (copy / name).read_text().strip() == git(server.bare, 'show', f'{rf_record.BRANCH}:{name}')


def test_without_a_place_to_publish_and_to_save_it_signs_and_rests(server):
    server.write()
    assert server.round(RF_PUBLISH_TO='none', RF_BACKUP_TO='none', RF_PUBLISH_COPIES=str(server.copy)) == 0
    assert server.anchors() == 1 and (server.copy / 'node-pins.jsonl').exists() and not server.bare.exists()
    assert server.round() == 0 and server.said == ''


def test_private_parts_are_erased_when_their_time_has_come(server):
    secret = 'Jane Roe, 4 Elm Street'
    assert server.round() == 0
    with rf_core.write_transaction() as conn:
        part = rf_private.seal({'who': secret})
        entry = rf_core.append_entry_in(conn, 'case.note', rf_private.payload_with({'n': 1}, part))
        rf_private.keep(conn, entry['id'], part, 'case-7', 30)
    assert server.round(29 * DAY) == 0 and 'private.erased' not in server.types()
    assert server.round(DAY + HOUR) == 0, server.said
    assert server.types().count('private.erased') == 1
    assert not any(secret.encode() in path.read_bytes() for path in server.data.glob('ledger.db*'))


# --- when a place cannot be reached ---

def test_a_record_that_cannot_be_published_goes_out_later_with_every_proof(server):
    assert server.round(RF_PUBLISH_COPIES=str(server.copy)) == 0
    server.places.rename(server.tmp / 'away')
    (server.tmp / 'away' / 'backups').rename(server.tmp / 'backups')
    for _ in range(2):
        server.write()
        assert server.round(DAY, RF_BACKUP_TO=str(server.tmp / 'backups')) == 4  # the copies are out of reach too
    assert set(server.problems) == {'publish', 'copies'} and 'cannot be reached' in server.problems['publish']
    assert server.round(DAY, RF_PUBLISH_COPIES='') == 5, server.said
    assert server.anchors() == 4 and set(server.problems) == {'publish'}
    since = server.state['problems']['publish']['since']
    (server.tmp / 'away').rename(server.places)
    assert server.pins() == [1]
    assert server.round(HOUR) == 0, server.said
    assert since < server.state['published']['at']
    assert server.pins() == [1, 2, 3, 4] and server.buyer_check()[0] == 0


def test_it_tries_again_soon_and_then_more_seldom(server):
    assert server.round() == 0
    server.bare.rename(server.tmp / 'away')
    server.bare.write_text('no repository')
    server.write()
    assert server.round(DAY) == 5
    minutes, tries = 0, []
    while len(tries) < 6:
        assert server.round(dt.timedelta(minutes=1)) == 5
        minutes += 1
        if 'a round begins: something went wrong before' in server.said:
            tries.append(minutes)
    assert [b - a for a, b in zip([0, *tries], tries)] == [5, 10, 20, 40, 60, 60]
    # A new anchor is not kept waiting by that.
    server.write()
    assert server.round(DAY) == 5 and 'an anchor is due' in server.said and server.anchors() == 3


def test_an_anchor_waits_for_its_backup_before_it_is_public(server):
    assert server.round() == 0
    server.backups.rename(server.tmp / 'away')
    server.backups.write_text('no folder')
    server.write()
    assert server.round(DAY) == 4 and server.anchors() == 2 and server.pins() == [1]
    assert 'anchor #2 waits until a backup holds it' in server.said and set(server.problems) == {'backup'}
    assert server.round(11 * HOUR) == 4 and server.pins() == [1]
    assert server.round(2 * HOUR) == 4 and server.pins() == [1, 2]
    assert 'published although no backup holds it' in server.problems['backup']
    server.backups.unlink()
    (server.tmp / 'away').rename(server.backups)
    assert server.round(HOUR) == 0 and server.saved() == [1, 2] and server.problems == {}


def test_how_long_an_anchor_waits_is_a_setting(server):
    server.write()
    server.backups.write_text('no folder')
    assert server.round(RF_BACKUP_FIRST='always') == 4 and server.anchors() == 1
    assert server.round(20 * DAY) == 4 and server.anchors() == 2 and not git(server.bare, 'for-each-ref')
    assert server.round(HOUR, RF_BACKUP_FIRST='0') == 4 and server.pins() == [1, 2]


def test_published_first_it_makes_one_backup_a_day(server):
    server.write()
    assert server.round(RF_BACKUP_FIRST='off', RF_ANCHOR_EVERY='1h') == 0 and server.saved() == [1]
    for _ in range(23):
        server.write(1)
        assert server.round(HOUR) == 0
    assert server.pins() == list(range(1, 25)) and server.saved() == [1]
    server.write(1)
    assert server.round(HOUR) == 0 and server.saved() == [1, 25]


def test_one_backup_is_enough_to_publish_and_only_the_other_is_made_up_for(server):
    second = server.places / 'drive' / 'backups'
    server.write()
    assert server.round(RF_BACKUP_TO=f'{server.backups} {second}') == 4, server.said
    assert server.pins() == [1] and server.saved() == [1] and str(second.parent) in server.problems['backup']
    second.parent.mkdir()
    assert server.round(HOUR) == 0, server.said
    assert server.saved() == [1] and len(os.listdir(second)) == 1


def test_a_disk_without_room_for_a_backup_is_named(server, monkeypatch):
    monkeypatch.setattr(rf_backup, 'pack', lambda *_: (_ for _ in ()).throw(rf_backup.BadBackup('no space left in /x')))
    server.write()
    assert server.round() == 4 and 'no space left in /x' in server.problems['backup'] and server.anchors() == 1


# --- when somebody else writes ---

def test_a_second_node_with_the_same_keys_is_refused_before_it_signs(server):
    server.write()
    assert server.round() == 0
    second = server.tmp / 'second' / 'data'
    shutil.copytree(server.data, second)  # a volume that was cloned, say
    server.write()
    assert server.round(DAY) == 0 and server.pins() == [1, 2]
    server.live_in(second)
    server.write()
    assert server.round(DAY) == 4 and server.anchors() == 1, server.said
    assert 'goes on to anchor #2, and this node ends at #1' in server.problems['record']
    assert server.pins() == [1, 2]


def test_two_nodes_that_signed_apart_are_told_apart(server):
    server.write()
    assert server.round() == 0
    first, second = server.data, server.tmp / 'second' / 'data'
    shutil.copytree(first, second)
    server.write()
    assert server.round(DAY) == 0
    server.live_in(second)
    server.bare.rename(server.tmp / 'away')
    server.bare.write_text('out of reach')
    server.write()
    assert server.round(HOUR) == 5 and server.anchors() == 2  # it could not know
    server.bare.unlink()
    (server.tmp / 'away').rename(server.bare)
    tip = server.tip()
    assert server.round(DAY) == 4 and 'two histories' in server.problems['record'] and server.anchors() == 2
    assert server.tip() == tip
    server.live_in(first)
    assert server.round() == 0 and server.pins() == [1, 2, 3], server.said


def commit(server: Server, **files: str) -> str:
    """Somebody else's commit on the published branch."""
    lines = [line for line in git(server.bare, 'ls-tree', rf_record.BRANCH).splitlines()
             if line.partition('\t')[2] not in files]
    lines += [f'100644 blob {git(server.bare, "hash-object", "-w", "--stdin", data=text.encode())}\t{name}'
              for name, text in files.items()]
    tree = git(server.bare, 'mktree', data=('\n'.join(lines) + '\n').encode())
    made = git(server.bare, 'commit-tree', tree, '-p', server.tip(), '-m', 'by hand')
    git(server.bare, 'update-ref', f'refs/heads/{rf_record.BRANCH}', made)
    return made


def test_a_note_by_somebody_else_on_the_branch_stays_and_the_record_goes_on(server):
    server.write()
    assert server.round() == 0
    made = commit(server, **{'NOTES.txt': 'seen by the auditors'})
    server.write()
    assert server.round(DAY) == 0 and server.pins() == [1, 2], server.said
    assert git(server.bare, 'rev-parse', f'{rf_record.BRANCH}^') == made and 'NOTES.txt' in server.published()


def test_what_was_made_while_the_branch_moved_on_is_not_lost(server):
    server.write()
    assert server.round() == 0
    server.bare.rename(server.tmp / 'away')
    server.bare.write_text('out of reach')
    server.write()
    assert server.round(DAY) == 5
    server.bare.unlink()
    (server.tmp / 'away').rename(server.bare)
    kept = git(server.data / 'operator' / 'record.git', 'rev-parse', f'{rf_record.BRANCH}:proofs/00000001-00000002.json')
    commit(server, **{'README.md': 'another text'})
    assert server.round(HOUR) == 0 and server.pins() == [1, 2], server.said
    assert git(server.bare, 'rev-parse', f'{rf_record.BRANCH}:proofs/00000001-00000002.json') == kept
    assert git(server.bare, 'rev-list', '--count', rf_record.BRANCH) == '3'


@pytest.mark.parametrize('change', [lambda text: text.replace('"seq":1', '"seq":7'), lambda text: '', None])
def test_pins_that_somebody_changed_stop_the_node(server, change):
    server.write()
    assert server.round() == 0
    pins = (server.data / 'operator' / 'node-pins.jsonl').read_text()
    commit(server, **{'node-pins.jsonl': change(pins)} if change else {'node-pins.jsonl': pins + pins.replace('"seq":1', '"seq":2')})
    server.write()
    code = server.round(DAY)
    if change and not change(pins):  # an empty file is the beginning of every history, and is filled again
        assert code == 0 and server.pins() == [1, 2]
        return
    assert code == 4 and server.anchors() == 1 and 'record' in server.problems, server.said


def test_a_branch_that_was_deleted_is_published_again_and_reported(server):
    server.write()
    assert server.round() == 0
    git(server.bare, 'update-ref', '-d', f'refs/heads/{rf_record.BRANCH}')
    server.write()
    assert server.round(DAY) == 5 and 'was deleted' in server.problems['publish'] and server.pins() == [1, 2]
    assert server.round(HOUR) == 0 and server.buyer_check()[0] == 0


def test_its_own_repository_takes_nobody_back(server):
    """The folder that it makes for the record itself refuses a rewrite, as a hosted one should."""
    server.write()
    assert server.round() == 0
    tree = git(server.bare, 'rev-parse', f'{rf_record.BRANCH}^{{tree}}')
    other = git(server.bare, 'commit-tree', tree, '-m', 'another history')
    for refspec in (f'+{other}:refs/heads/{rf_record.BRANCH}', f':refs/heads/{rf_record.BRANCH}'):
        with pytest.raises(subprocess.CalledProcessError):
            git(server.bare, 'push', str(server.bare), refspec)


# --- when the node breaks ---

def test_a_lost_node_is_restored_and_goes_on_with_its_record(server, capsys):
    server.write()
    assert server.round() == 0
    server.write()
    assert server.round(DAY) == 0
    types = server.types()
    server.lose()
    # The place where a new volume is mounted cannot be replaced by a folder, and is not quite empty.
    (server.data / 'lost+found').mkdir(parents=True)
    assert operate.restore(server.settings(), str(server.backups)) == 0, capsys.readouterr().out
    assert server.types() == types[:types.index('node.backup', 5)] and not list((server.data / 'tmp').iterdir())
    server.write()
    assert server.round(DAY) == 0 and server.pins() == [1, 2, 3], server.said
    assert server.buyer_check()[0] == 0


def test_an_old_backup_is_restored_with_a_warning_and_signs_nothing(server, capsys):
    server.write()
    assert server.round() == 0
    [old] = server.backups.iterdir()
    server.write()
    assert server.round(DAY) == 0
    server.lose()
    assert operate.restore(server.settings(), str(old)) == 4
    assert 'ends 1 anchor(s) behind the public pins' in capsys.readouterr().out
    server.write()
    assert server.round(DAY) == 4 and server.anchors() == 1 and 'Restore the newest backup' in server.problems['record']


def test_a_restore_replaces_nothing_and_needs_to_know_what_is_published(server, capsys):
    server.write()
    assert server.round() == 0
    before = (server.data / 'ledger.db').read_bytes()
    assert operate.restore(server.settings(), str(server.backups)) == 1 and 'already holds a node' in capsys.readouterr().out
    assert (server.data / 'ledger.db').read_bytes() == before
    server.live_in(server.tmp / 'new' / 'data')
    server.bare.rename(server.tmp / 'away')
    server.bare.write_text('out of reach')
    assert operate.restore(server.settings(), str(server.backups)) == 4 and 'cannot be read' in capsys.readouterr().out
    assert not (server.data / 'ledger.db').exists()


@needs_links
def test_an_empty_data_directory_does_not_begin_a_new_record_where_one_was_lost(server, capsys):
    def prepare(source: str = '') -> tuple[int, str]:
        return operate.prepare(server.settings(), source), capsys.readouterr().out

    assert prepare() == (0, f'ok   prepare     {server.data} is empty: a new node may begin\n')
    assert os.readlink(server.data / 'ledger.db') == os.path.join('ledger', 'ledger.db')
    server.write()
    assert server.round() == 0
    assert prepare() == (0, f'ok   prepare     {server.data} holds a node\n')
    entries = server.types()
    server.lose()
    code, said = prepare()
    assert code == 4 and '1 anchor(s) of a node are published' in said and 'RF_RESTORE_FROM' in said
    server.bare.rename(server.tmp / 'away')
    server.bare.write_text('out of reach')
    code, said = prepare()
    assert code == 4 and 'whether a node was here before cannot be seen' in said
    assert [path.name for path in server.data.iterdir()] == ['tmp']
    server.bare.unlink()
    (server.tmp / 'away').rename(server.bare)
    assert prepare(str(server.backups))[0] == 0 and server.types() == entries[:len(server.types())]
    assert (server.data / 'ledger.db').is_symlink()
    assert prepare(str(server.backups)) == (0, f'ok   prepare     {server.data} holds a node\n')
    server.write()
    assert server.round(DAY) == 0 and server.pins() == [1, 2] and server.saved() == [1, 2]


@needs_links
def test_the_ledger_of_a_node_moves_into_the_folder_that_the_server_may_write(server, capsys):
    server.write()
    assert server.round() == 0  # a node as on a phone, with ledger.db among the other files
    entries, name = server.types(), Path('ledger', 'ledger.db')
    with contextlib.closing(sqlite3.connect(server.data / 'ledger.db')) as reader:
        reader.execute('BEGIN')
        reader.execute('SELECT * FROM ledger_entries LIMIT 1').fetchall()
        rf_core.append_entry('agent.action', {'n': 'while somebody reads'})
        assert operate.prepare(server.settings(), '') == 1
    assert 'another program uses' in capsys.readouterr().out and not (server.data / 'ledger.db').is_symlink()

    (server.data / name).write_bytes(b'')
    assert operate.prepare(server.settings(), '') == 1 and 'are two ledgers' in capsys.readouterr().out
    (server.data / name).unlink()
    with contextlib.closing(rf_core._connect()) as conn:
        assert rf_core.empty_log(conn)
    os.replace(server.data / 'ledger.db', server.data / name)  # as if it had been ended between these two steps
    for _ in range(2):
        assert operate.prepare(server.settings(), '') == 0
        assert server.types() == [*entries, 'agent.action'] and (server.data / 'ledger.db').resolve() == server.data / name
    assert server.round(DAY) == 0 and server.pins() == [1, 2]
    assert not [path.name for path in server.data.glob('ledger.db-*')]  # SQLite's own files are beside the real one


@needs_links
def test_the_server_beside_it_writes_nothing_but_the_ledger(server, monkeypatch):
    """deploy/ gives it the rest of the data directory read-only."""
    pytest.importorskip('httpx2')
    import test_api_server
    from fastapi.testclient import TestClient

    def rest() -> dict[str, tuple[int, int, int]]:
        found = [server.data, *server.data.rglob('*')]
        return {str(path): (path.lstat().st_mtime_ns, path.lstat().st_size, path.lstat().st_mode) for path in found
                if server.data / 'ledger' not in (path, *path.parents)}

    assert operate.prepare(server.settings(), '') == 0
    server.write()
    assert server.round() == 0
    before = rest()
    assert len(before) > 12
    test_api_server._point(monkeypatch, server.data)
    monkeypatch.setenv('RF_SIGNING', 'off')
    monkeypatch.setenv('RF_EXPORT_DIR', str(server.data / 'ledger' / 'exports'))
    monkeypatch.delenv('RF_KEY_PASSPHRASE_FILE')
    token = test_api_server.rf_auth.create_principal('writer', test_api_server.SCOPES, 'test', 'test')
    with TestClient(test_api_server.appmod.app, base_url='http://localhost') as http:
        api = test_api_server.Client(http, token)
        assert api('POST', '/v1/entries/batch', {'entries': [{'entry_type': 'evt', 'payload': {'n': n}} for n in range(9)]}).status_code == 201
        for path in ('/v1/entries/1/receipt', '/v1/evidence/export', '/v1/metrics', '/v1/ledger/verify', '/v1/anchors', '/health', '/readyz'):
            assert api('GET', path).status_code == 200, path
        assert api('POST', '/v1/anchors').status_code == 409
    assert rest() == before


@pytest.mark.parametrize('change, why', [
    ("UPDATE ledger_entries SET payload = '{\"n\":9}' WHERE id = 2", 'hash mismatch at 2'),
    ("CREATE TRIGGER quiet AFTER INSERT ON ledger_entries BEGIN DELETE FROM private_parts; END", "the trigger 'quiet'"),
    ('ALTER TABLE ledger_entries RENAME TO x; CREATE VIEW ledger_entries AS SELECT * FROM x', "the view 'ledger_entries'"),
    ('ALTER TABLE ledger_entries RENAME TO x; CREATE VIRTUAL TABLE ledger_entries USING fts5(id, ts, entry_type, payload, '
     'prev_hash, entry_hash)', "the table 'ledger_entries'")])
def test_a_record_that_does_not_verify_is_neither_signed_nor_published_nor_saved(server, change, why):
    server.write()
    assert server.round() == 0
    server.write()
    with contextlib.closing(sqlite3.connect(server.data / 'ledger.db')) as conn:
        conn.executescript(change)
    assert server.round(DAY) == 4 and server.anchors() == 1 and server.pins() == [1] and server.saved() == [1]
    if 'RENAME' not in change:  # otherwise the round ends earlier: its own entry cannot be added
        assert 'does not verify' in server.problems['record'] and why in server.problems['record'], server.said
    chain, _ = rf_core.verify_existing_ledger()
    assert not chain[0] and why in chain[1] and why in rf_core.verify_chain()[1]


def test_lines_that_a_power_failure_cut_short_are_mended(server):
    server.write()
    assert server.round() == 0
    for path in (server.data / 'anchors.jsonl', server.data / 'operator' / 'node-pins.jsonl'):
        with path.open('ab') as handle:
            handle.write(b'{"seq": 2, "anchor')
    (server.data / 'operator' / 'record.git' / 'index.lock').write_bytes(b'')  # git was killed too
    server.write()
    assert server.round(DAY) == 0 and server.pins() == [1, 2], server.said
    assert server.types().count('maintenance.anchor_log.repaired') == 1


def test_a_round_that_breaks_off_says_so_and_the_next_one_goes_on(server, monkeypatch):
    server.write()
    monkeypatch.setattr(operate.Round, 'sign_roots', lambda _: (_ for _ in ()).throw(sqlite3.OperationalError('database is locked')))
    assert server.round() == 4 and 'database is locked' in server.problems['operator']
    assert server.anchors() == 1 and not list((server.data / 'tmp').iterdir())
    monkeypatch.undo()
    assert not server.state.get('working_since')


# --- time-stamps and witnesses ---

@pytest.fixture
def authority():
    tsa, answers = tsa_stub.StubTSA(name='TSA'), {'ok': True}
    url, stop = tsa_stub.serve(lambda body, headers: tsa_stub.tsa_handler(tsa)(body, headers) if answers['ok']
                               else (503, 'text/plain', b'later'))
    yield url, tsa, answers
    stop()


def test_anchors_are_time_stamped_and_gaps_are_filled(server, authority, monkeypatch):
    url, tsa, answers = authority
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    roots = server.tmp / 'roots.pem'
    roots.write_bytes(tsa.roots_pem())
    server.write()
    assert server.round(RF_TSA_URLS=url, RF_TSA_ROOTS=str(roots)) == 0, server.said
    stamps = {f'timestamps/0000000{n}-127.0.0.1.tst' for n in (1, 2, 3)}
    assert server.published() & stamps == {'timestamps/00000001-127.0.0.1.tst'}
    answers['ok'] = False
    server.write()
    assert server.round(DAY) == 4 and server.pins() == [1, 2]  # public all the same, and marked
    assert 'anchor #2 has no time-stamp yet' in server.problems['timestamps']
    answers['ok'] = True
    assert server.round(DAY) == 0 and stamps <= server.published(), server.said


def test_witnesses_are_asked_at_most_once_an_hour(server, monkeypatch):
    import rf_checkpoint
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    server.write()
    assert server.round(RF_ANCHOR_EVERY='15m') == 0
    witness = WitnessService(server.tmp / 'witness', 'witness.example')
    rf_checkpoint.create_key()
    witness.trust(rf_checkpoint.log_vkey(rf_checkpoint.origin_of(rf_core._read_anchors())))
    witness.start()
    try:
        rf_checkpoint.add_witness(witness.vkey, witness.url)
        for _ in range(9):
            server.write()
            assert server.round(dt.timedelta(minutes=15)) == 0, server.said
        shown = {name for name in server.published() if name.startswith('checkpoints/')}
        assert shown == {f'checkpoints/{size:08d}.{kind}' for size in (2, 6, 10) for kind in ('checkpoint', 'leaves')}
    finally:
        witness.stop()
    server.write()
    assert server.round(HOUR) == 4 and '0 of 1 cosigned' in server.problems['witnesses']
    assert server.buyer_check()[0] == 0


# --- the settings and the service ---

@pytest.mark.parametrize('env, names', [
    ({'RF_PUBLISH_TO': ''}, 'RF_PUBLISH_TO'), ({'RF_BACKUP_TO': ' '}, 'RF_BACKUP_TO'),
    ({'RF_PUBLISH_TO': f'https://me:{"x" * 6}@git.example.org/r.git'}, 'RF_PUBLISH_TOKEN_FILE'),
    ({'RF_PUBLISH_TO': 'ext::sh -c x'}, 'RF_PUBLISH_TO'), ({'RF_PUBLISH_TO': '--upload-pack=x'}, 'RF_PUBLISH_TO'),
    ({'RF_PUBLISH_TO': 'http://git.example.org/r.git', 'RF_PUBLISH_TOKEN_FILE': 'PASS'}, 'https://'),
    ({'RF_PUBLISH_TOKEN_FILE': '/none'}, 'RF_PUBLISH_TOKEN_FILE'), ({'RF_KEY_PASSPHRASE_FILE': ''}, 'RF_KEY_PASSPHRASE_FILE'),
    ({'RF_PUBLISH_BRANCH': 'a..b'}, 'RF_PUBLISH_BRANCH'), ({'RF_ANCHOR_EVERY': '1m'}, 'RF_ANCHOR_EVERY'),
    ({'RF_ANCHOR_EVERY': 'daily'}, 'RF_ANCHOR_EVERY'), ({'RF_DRILL_EVERY': '0d'}, 'RF_DRILL_EVERY'),
    ({'RF_BACKUP_FIRST': 'maybe'}, 'RF_BACKUP_FIRST'), ({'RF_BACKUP_KEEP': 'all'}, 'RF_BACKUP_KEEP'),
    ({'RF_BACKUP_TO': '-x'}, 'RF_BACKUP_TO'), ({'RF_BACKUP_TO': ':s3,secret_access_key=secret:b/c'}, 'RCLONE_CONFIG'),
    ({'RF_PUBLISH_COPIES': 's3,secret_access_key=secret:b/c'}, 'RCLONE_CONFIG'),
    ({'RF_PUBLISH_TO': 'ssh://git@example.org/r', 'RF_PUBLISH_KEY_FILE': 'PASS'}, 'RF_PUBLISH_KNOWN_HOSTS'),
    ({'RF_TSA_URLS': 'file:///etc/passwd'}, 'RF_TSA_URLS'),
    ({'RF_TSA_ROOTS': '/none'}, 'RF_TSA_ROOTS'), ({'RF_LOG': 'xml'}, 'RF_LOG')])
def test_a_setting_that_cannot_be_used_is_named_before_anything_starts(server, env, names):
    env = {name: str(server.tmp / 'passphrase') if value == 'PASS' else value for name, value in env.items()}
    with pytest.raises(operate.SettingError, match=re.escape(names)) as found:
        server.settings(**env)
    assert 'secret' not in str(found.value)


def command(server: Server, *args: str, before: tuple[str, ...] = (), **env: str) -> subprocess.CompletedProcess:
    kept = {name: value for name, value in os.environ.items() if not name.startswith('RF_') or name == 'RF_SIGNATURE_SUITE'}
    done = subprocess.run([*before, sys.executable, '-m', 'core.operate', *args], cwd=ROOT, timeout=120, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**kept, **server.env, **env})
    return done


def test_the_program_says_what_was_done_and_what_is_wrong(server):
    assert command(server, 'status').returncode == 4
    done = command(server, 'once', RF_LOG='json', RF_SIGNING='off')  # by mistake, from the server beside it
    assert done.returncode == 0, done.stdout
    lines = [json.loads(line) for line in done.stdout.splitlines()]
    assert {line['step'] for line in lines} >= {'round', 'anchor', 'archive', 'publish'}
    assert server.types()[1] == 'audit.cli'
    done = command(server, 'anchor')
    assert done.returncode == 0 and 'anchor #2 is public' in done.stdout, done.stdout
    assert command(server, 'once').stdout == ''  # which it is not every time from then on
    done = command(server, 'status')
    assert done.returncode == 0 and 'anchor #2' in done.stdout and str(server.backups) in done.stdout, done.stdout
    assert command(server, 'drill').returncode == 0
    server.bare.rename(server.tmp / 'away')
    server.bare.write_text('out of reach')
    server.live_in(server.data)
    server.write()
    assert server.round(DAY) == 5
    done = command(server, 'status', '--json')
    assert done.returncode == 4 and json.loads(done.stdout)['problems']['publish']['text']
    done = command(server, 'once')
    assert done.returncode == 5 and 'not in order: publish. The next try is due at' in done.stdout, done.stdout
    for args in (('frobnicate',), ('restore',), ('once', 'more')):
        assert command(server, *args).returncode == 2
    done = command(server, 'once', RF_BACKUP_TO='')
    assert done.returncode == 2 and 'RF_BACKUP_TO is not set' in done.stdout and 'Traceback' not in done.stdout


# Starts a program, and after some seconds asks it and what it has started to stop, again and again
# until they have: systemd asks both, and some ask twice.
STOP = 'set -m; n=$1; shift; "$@" & sleep "$n"; while kill -TERM -- "-$!" 2>/dev/null; do sleep 0.002; done; wait "$!"'


@pytest.mark.skipif(os.name == 'nt' or shutil.which('bash') is None, reason='Windows asks no program to stop')
def test_the_service_works_until_it_is_asked_to_stop(server):
    done = command(server, 'run', before=('bash', '-c', STOP, 'stop', '12'))
    assert done.returncode == 0, done.stdout
    assert done.stdout.count('a round begins') == 1 and 'anchor #1 is public' in done.stdout, done.stdout
    assert not list((server.data / 'tmp').iterdir())
    # Asked to stop in the middle of a round, it tidies up and takes it up again the next time.
    server.live_in(server.tmp / 'new' / 'data')
    server.env['RF_PUBLISH_BRANCH'] = 'another'
    done = command(server, 'run', before=('bash', '-c', STOP, 'stop', '1.2'))
    assert done.returncode == 0, done.stdout
    if (server.data / 'tmp').exists():
        assert not [path for path in (server.data / 'tmp').iterdir()]
    assert command(server, 'once').returncode == 0
