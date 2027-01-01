"""What a node does while the power fails (tests/test_power_loss.py).

Each scene is a piece of work of the node's own programs. before() makes the state that it begins
with; run() does the work in a program that power_loss.py records, and says each thing that is
done once the node has said so; check() looks at one state that the disk can be in after a power
loss, with all that had been said by then, and starts the node there again: everything that was
said still holds, the record verifies, and the node goes on.

    python tests/power_loss_scenes.py SCENE ROOT    # the work, in the folder that before() filled
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import logging
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from core import rf_agent_gate, rf_auth, rf_backup, rf_core, rf_keyseal, rf_private, rf_writer  # noqa: E402

Say = Callable[..., None]
PASSPHRASE = 'a passphrase that only this test uses'
SECRET = 'nobody may read this after it was erased'
# The keys of these throwaway nodes are sealed as weakly as is allowed: they are opened thousands of times.
WEAK = {'name': 'argon2id', 'memory_cost': 19456, 'iterations': 2, 'lanes': 1}
rf_keyseal.ARGON2_DEFAULT = WEAK


def point(data: Path) -> Path:
    """Make `data` the data directory of rf_core in this process."""
    os.environ['RF_DATA_DIR'] = str(data)
    for module in ('core.rf_core', 'rf_core'):  # the operator and the tools have one of their own
        if (core := sys.modules.get(module)) is None:
            continue
        for name, value in (('DATA_DIR', data), ('DB_PATH', data / 'ledger.db'),
                            ('PRIVATE_KEY_PATH', data / 'signing_key.pem'), ('PUBLIC_KEY_PATH', data / 'signing_key.pub.pem'),
                            ('KEY_ID_PATH', data / 'signing_key.id'), ('ANCHOR_PATH', data / 'anchors.jsonl'),
                            ('LOCK_PATH', data / 'anchors.lock')):
            setattr(core, name, value)
        core._PREPARED.clear()
        core._SEALED_KEY_CACHE.clear()
    return data


def grow(count: int = 1, anchor: bool = True) -> dict:
    for number in range(count):
        rf_core.append_entry('evt', {'n': number})
    return rf_core.create_anchor() if anchor else {}


def entry_said(say: Say, entry: dict) -> None:
    say('entry', entry['id'], entry['entry_hash'])


def ledger_hashes(data: Path) -> dict[int, str]:
    if not (data / 'ledger.db').exists():
        return {}
    with contextlib.closing(sqlite3.connect(data / 'ledger.db')) as conn:
        if not conn.execute("SELECT count(*) FROM sqlite_master WHERE name = 'ledger_entries'").fetchone()[0]:
            return {}
        return dict(conn.execute('SELECT id, entry_hash FROM ledger_entries'))


def said_of(said: Iterable[str], what: str) -> list[list[str]]:
    return [line.split()[1:] for line in said if line.split()[0] == what]


def holds(data: Path, said: list[str]) -> None:
    """Everything that was said is in this data directory, and what is there verifies. A log that
    the power loss tore is repaired as the node's own programs do it when they start."""
    point(data)
    hashes = ledger_hashes(data)
    for number, digest in said_of(said, 'entry'):
        assert hashes.get(int(number)) == digest, f'entry {number} was confirmed, and is {hashes.get(int(number))}'
    rf_core.repair_anchor_log()
    anchors = [anchor['anchor_hash'] for anchor in rf_core._read_anchors()]
    for number, digest in said_of(said, 'anchor'):
        assert anchors[int(number) - 1:int(number)] == [digest], f'anchor {number} was confirmed, and is gone'
    if hashes or anchors:
        verified()


def verified() -> None:
    chain, anchors = rf_core.verify_existing_ledger()
    assert chain[0], chain
    assert anchors[0], anchors
    assert rf_core.verify_anchors()[0] or not len(rf_core._read_anchors()), rf_core.verify_anchors()


def goes_on(data: Path) -> None:
    """The node takes entries again, and signs."""
    point(data)
    before = len(rf_core._read_anchors())
    entry = rf_core.append_entry('evt', {'after': 'the power loss'})
    anchor = rf_core.create_anchor()
    assert anchor['seq'] == before + 1 and anchor['ledger_count'] == entry['id']
    verified()


class Scene:
    """`environment`: the settings that the work and the check have, beside those of every scene."""
    environment: dict[str, str] = {}

    def before(self, root: Path) -> None:
        """Make what is there before the work begins."""

    def run(self, root: Path, say: Say) -> None:
        raise NotImplementedError

    def check(self, root: Path, said: list[str]) -> None:
        holds(root / 'node', said)
        goes_on(root / 'node')


class FirstStart(Scene):
    """A new node: its folder, its keys, its first entries and anchors."""

    def run(self, root, say):
        point(root / 'node')
        entry_said(say, rf_core.append_entry('evt', {'n': 1}))
        for number in (2, 3):
            anchor = rf_core.create_anchor()
            say('anchor', anchor['seq'], anchor['anchor_hash'])
            entry_said(say, rf_core.append_entry('evt', {'n': number}))


class Clients(Scene):
    """What the API does with requests: many at once in one commit, private parts, requests that
    are sent again after the power loss, and grants for agents that may be used once."""

    def before(self, root):
        point(root / 'node')
        rf_auth.prepare()
        grow(2)
        signer = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        grants = [rf_agent_gate.issue(signer, self.policy, 'agent1', 'read', 'invoice/42', {'n': n}, ttl=300) for n in range(3)]
        (root / 'grants.json').write_text(json.dumps(grants), encoding='utf-8')

    policy = {'version': 1, 'rules': [{'agent': 'agent1', 'action': 'read', 'resource': 'invoice/42'}]}

    @staticmethod
    def request(number: int):
        """An entry with a private part, written once for its Idempotency-Key."""
        sealed = rf_private.seal({'name': f'person {number}'})
        append = rf_core.checked_entry('evt', rf_private.payload_with({'request': number}, sealed))

        def action(conn):
            entry = append(conn)
            rf_private.keep(conn, entry['id'], sealed, f'person-{number}')
            return {'id': entry['id']}

        def answer(conn, which):
            return dict(zip(('id', 'entry_hash'), conn.execute(
                'SELECT id, entry_hash FROM ledger_entries WHERE id = ?', (which['id'],)).fetchone(), strict=True))
        return lambda conn: rf_auth.idempotent(conn, 'client', f'key-{number}', lambda *_: hashlib.sha256(
            str(number).encode()).hexdigest(), action, answer)

    def run(self, root, say):
        point(root / 'node')
        writer = rf_writer.Writer()

        def client(numbers):
            for number in numbers:
                (entry, _replayed) = writer.run(self.request(number))
                say('entry', entry['id'], entry['entry_hash'])
                say('request', number, entry['id'])
        clients = [threading.Thread(target=client, args=(range(first, first + 3),)) for first in (0, 3, 6)]
        for thread in clients:
            thread.start()
        for thread in clients:
            thread.join()
        writer.close()
        for number, grant in enumerate(json.loads((root / 'grants.json').read_text(encoding='utf-8'))):
            self.use(grant, number)
            say('grant', number)

    def use(self, grant, number):
        return rf_agent_gate.authorize_and_record(
            grant, Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key(), self.policy, {'n': number},
            'agent1', 'read', 'invoice/42', now=grant['grant']['issued'])

    def check(self, root, said):
        holds(root / 'node', said)
        rf_auth.prepare()
        with contextlib.closing(rf_core._connect()) as conn:
            kept = dict(conn.execute('SELECT subject, entry_id FROM private_parts'))
            for entry_id in kept.values():
                rf_private.disclosure(conn, entry_id)  # intact, and of this entry
        for number, entry_id in said_of(said, 'request'):
            assert kept.get(f'person-{number}') == int(entry_id), f'request {number} was answered without its private part'
        answered = {int(number): int(entry_id) for number, entry_id in said_of(said, 'request')}
        writer = rf_writer.Writer()
        for number in range(9):  # everybody sends their request again
            entry, replayed = writer.run(self.request(number))
            assert number not in answered or (replayed and entry['id'] == answered[number])
        writer.close()
        with contextlib.closing(rf_core._connect()) as conn:
            found = [row[0] for row in conn.execute(
                "SELECT json_extract(payload, '$.request') FROM ledger_entries WHERE entry_type = 'evt'") if row[0] is not None]
            assert sorted(found) == list(range(9)), f'requests written once each: {sorted(found)}'
        used = {number for number, in said_of(said, 'grant')}
        for number, grant in enumerate(json.loads((root / 'grants.json').read_text(encoding='utf-8'))):
            try:
                self.use(grant, number)
                assert str(number) not in used, f'grant {number} was used twice'
            except rf_agent_gate.GateDenied:
                pass
        goes_on(root / 'node')


class Erase(Scene):
    """A private part is erased, and SQLite's log emptied after it."""

    def before(self, root):
        point(root / 'node')
        rf_private.append('evt', {'n': 0}, {'said': 'this one stays'}, 'other')
        grow()

    def run(self, root, say):
        point(root / 'node')
        writer = rf_writer.Writer()  # as the API: the ledger stays open, and so does SQLite's log
        sealed = rf_private.seal({'said': SECRET})
        append = rf_core.checked_entry('evt', rf_private.payload_with({'n': 1}, sealed))

        def write(conn):
            entry = append(conn)
            rf_private.keep(conn, entry['id'], sealed, 'person')
            return entry
        entry = writer.run(write)
        entry_said(say, entry)
        say('kept', entry['id'])
        writer.run(lambda conn: rf_private.erase(conn, 'test', subject='person'))
        say('erased', entry['id'])
        assert writer.empty_log().result()
        say('overwritten', entry['id'])
        entry_said(say, writer.run(rf_core.checked_entry('evt', {'n': 2})))
        writer.close()

    def check(self, root, said):
        data = root / 'node'
        if said_of(said, 'overwritten'):
            for path in data.rglob('*'):
                assert not path.is_file() or path.name.endswith('-shm') or SECRET.encode() not in path.read_bytes(), \
                    f'{path.name} still has what was erased and overwritten'
        holds(data, said)
        with contextlib.closing(rf_core._connect()) as conn:
            kept = {row[0] for row in conn.execute('SELECT entry_id FROM private_parts')}
            for entry_id in kept:
                rf_private.disclosure(conn, entry_id)
            assert 1 in kept, 'the part that nobody erased is gone'
            for number, in said_of(said, 'kept'):
                erased = conn.execute("SELECT count(*) FROM ledger_entries WHERE entry_type = 'private.erased'").fetchone()[0]
                assert (int(number) in kept) is (not erased), 'a private part and its private.erased entry disagree'
                assert not (said_of(said, 'erased') and int(number) in kept), 'an erased part is back'
        goes_on(data)


class Rotate(Scene):
    """The keys change to the kit that was committed, and a new kit is made."""

    def before(self, root):
        point(root / 'node')
        grow()
        rf_core.prepare_next_keys(root / 'kit1')
        grow()

    def run(self, root, say):
        point(root / 'node')
        done = rf_core.rotate_keys(root / 'kit1', root / 'kits' / 'kit2')
        say('anchor', done['seq'], done['anchor_hash'])
        say('rotated', done['key_id'])
        anchor = rf_core.create_anchor()
        say('anchor', anchor['seq'], anchor['anchor_hash'])

    def check(self, root, said):
        data = point(root / 'node')
        rf_core.repair_anchor_log()
        # Whoever finds the node like this runs the same command again: here is what it says.
        kit2 = root / 'kits' / 'kit2'
        if len(rf_core._read_anchors()) < 3 and kit2.exists() and any(kit2.iterdir()):
            kit2 = root / 'kits' / 'kit2-again'  # what is left in the other one belongs to no anchor
        done = rf_core.rotate_keys(root / 'kit1', kit2)
        if said_of(said, 'rotated'):
            assert done['status'] == 'already installed', done
        holds(data, said)
        assert rf_core.check_kit(kit2)['role'] == 'next', 'the kit that the record commits to is lost'
        goes_on(data)
        assert rf_core.rotate_keys(kit2, root / 'kits' / 'kit3')['status'] == 'rotated'
        verified()


class Prepare(Scene):
    """The first kit is made, and the next anchor commits to it."""

    def before(self, root):
        point(root / 'node')
        grow()

    def run(self, root, say):
        point(root / 'node')
        kit = rf_core.prepare_next_keys(root / 'kits' / 'kit1')
        say('prepared', kit['next_key_digest'])
        anchor = rf_core.create_anchor()
        say('anchor', anchor['seq'], anchor['anchor_hash'])

    def check(self, root, said):
        data = root / 'node'
        holds(data, said)
        goes_on(data)
        committed = rf_core.key_status()['next_key_digest']
        if said_of(said, 'prepared') and committed is None:
            raise AssertionError('the kit was prepared, and no anchor commits to it')
        if committed is not None:
            assert rf_core.check_kit(root / 'kits' / 'kit1')['role'] == 'next', 'the kit that the record commits to is lost'


class Repair(Scene):
    """An anchor was cut short before; now the node repairs its log, and signs again."""
    tail = b'{"anchor_hash":"0123'

    def before(self, root):
        point(root / 'node')
        grow()
        with (root / 'node' / 'anchors.jsonl').open('ab') as handle:
            handle.write(self.tail)

    def run(self, root, say):
        point(root / 'node')
        done = rf_core.repair_anchor_log()
        assert done['status'] == 'repaired', done
        say('repaired')
        anchor = rf_core.create_anchor()
        say('anchor', anchor['seq'], anchor['anchor_hash'])

    def check(self, root, said):
        data = root / 'node'
        holds(data, said)  # repairs what is still torn
        with contextlib.closing(rf_core._connect()) as conn:
            records = [json.loads(row[0]) for row in conn.execute(
                "SELECT payload FROM ledger_entries WHERE entry_type = 'maintenance.anchor_log.repaired'")]
        digest = hashlib.sha256(self.tail).hexdigest()
        assert digest in {record['fragment_sha256'] for record in records}, 'the log was cut and the ledger does not say so'
        for record in records:
            kept = data / record['quarantine']
            assert hashlib.sha256(kept.read_bytes()).hexdigest() == record['fragment_sha256'], 'the fragment is lost'
        goes_on(data)


class Backup(Scene):
    """A backup into a folder, where it takes the place of the one before."""
    environment = {'RF_KEY_PASSPHRASE': PASSPHRASE}

    def settings(self, root: Path) -> rf_backup.Settings:
        return rf_backup.Settings(data=root / 'node', keep=1, months=0, version='test', temp=tempfile.gettempdir())

    def before(self, root):
        point(root / 'node')
        grow(2)
        (root / 'card').mkdir()
        assert rf_backup.backup(self.settings(root), None, [str(root / 'card' / 'backups')], lambda *_: None).code == 0
        grow()

    def run(self, root, say):
        point(root / 'node')
        done = rf_backup.backup(self.settings(root), None, [str(root / 'card' / 'backups')], lambda *_: None)
        assert done.code == 0 and done.proven, done
        say('backup', done.anchor)

    def check(self, root, said):
        folder = root / 'card' / 'backups'
        found = rf_backup.listing(str(folder))
        assert found, 'no backup is left'
        with tempfile.TemporaryDirectory(dir=root) as work:
            (restored := Path(work) / 'restored').mkdir()
            rf_backup.unpack(folder / found[-1], PASSPHRASE.encode(), restored)
            anchors = rf_backup.check(restored, PASSPHRASE.encode(), None, Path(work)).anchors
        assert anchors == (2 if said_of(said, 'backup') else anchors), 'the backup that was confirmed is not there'
        holds(root / 'node', said)
        goes_on(root / 'node')


class Restore(Scene):
    """A lost node comes back from its backup: into no folder, into an empty volume, or into a volume
    from a folder on another disk."""
    environment = {'RF_KEY_PASSPHRASE': PASSPHRASE}
    state = {'node-pins.jsonl': 'a record of the node', 'attest/newest.json': 'another'}

    def __init__(self, volume: bool, far: bool = False):
        self.volume, self.far = volume, far

    def settings(self, root: Path) -> rf_backup.Settings:
        return rf_backup.Settings(data=root / 'node', home=root / 'home', version='test', temp=tempfile.gettempdir())

    def before(self, root):
        point(root / 'node')
        for name, text in self.state.items():
            (root / 'home' / name).parent.mkdir(parents=True, exist_ok=True)
            (root / 'home' / name).write_text(text, encoding='utf-8')
        grow(2)
        (root / 'card').mkdir()
        assert rf_backup.backup(self.settings(root), None, [str(root / 'card')], lambda *_: None).proven
        (root / 'whole.json').write_text(json.dumps(sorted(ledger_hashes(root / 'node').items())), encoding='utf-8')
        shutil.rmtree(root / 'node')
        shutil.rmtree(root / 'home')
        if self.volume:
            (root / 'node' / 'lost+found').mkdir(parents=True)

    def restore(self, root: Path, number: int = 0) -> None:
        assert rf_backup.restore(self.settings(root), str(root / 'card'), None, lambda *_: None,
                                 str(root / f'restoring{number}')) == 0

    def run(self, root, say):
        point(root / 'node')
        with (contextlib.nullcontext() if not self.volume else _file_systems(root / 'node', self.far)):
            self.restore(root)
        say('restored')

    def check(self, root, said):
        data = root / 'node'
        if rf_backup._is_new(data):
            assert not said_of(said, 'restored'), 'the node was restored, and is gone'
            self.restore(root, 1)  # the same command again
        elif not said_of(said, 'restored'):
            self.restore(root, 1)  # it leaves the node that is there alone, and brings what is missing beside it
        whole = {int(number): digest for number, digest in json.loads((root / 'whole.json').read_text(encoding='utf-8'))}
        point(data)
        found = ledger_hashes(data)
        assert {number: found.get(number) for number in whole if number <= 2} == \
            {number: digest for number, digest in whole.items() if number <= 2}, 'a part of the record is missing'
        assert len(rf_core._read_anchors()) == 1, 'the anchors are missing'
        for name, text in self.state.items():
            assert (root / 'home' / name).read_text(encoding='utf-8') == text, f'{name} was not restored'
        holds(data, said)
        goes_on(data)


@contextlib.contextmanager
def _file_systems(data: Path, far: bool):
    """A volume is a file system of its own: it cannot be removed, nor something renamed onto it, nor
    (`far`) into it from another one."""
    real_rename, real_rmdir = os.rename, Path.rmdir

    def rename(old, new, **kwargs):
        if Path(new) == data:
            raise OSError(errno.EBUSY, 'Device or resource busy')
        if far and Path(new).is_relative_to(data) != Path(old).is_relative_to(data):
            raise OSError(errno.EXDEV, 'Invalid cross-device link')
        return real_rename(old, new, **kwargs)

    def rmdir(self):
        if self == data:
            raise OSError(errno.EBUSY, 'Device or resource busy')
        return real_rmdir(self)
    os.rename, Path.rmdir = rename, rmdir
    try:
        yield
    finally:
        os.rename, Path.rmdir = real_rename, real_rmdir


class Operator(Scene):
    """The server edition (core/operate.py): a round that signs, saves, publishes and copies."""
    environment = {'RF_KEY_PASSPHRASE': PASSPHRASE, 'RF_TSA_URLS': '', 'RF_BACKUP_KEEP': '1', 'RF_BACKUP_MONTHS': '0'}

    def operate(self, root: Path, *command: str, **more: str) -> int:
        """A command of the operator, with the settings of a server whose record is published on another
        machine, whose backups go to another disk, and whose copies are in a folder."""
        point(root / 'node')
        os.environ.update({'RF_PUBLISH_TO': str(root / 'elsewhere' / 'record'), 'RF_BACKUP_TO': str(root / 'card'),
                           'RF_PUBLISH_COPIES': str(root / 'copies'), 'RF_RESTORE_FROM': '', **more})
        from core import operate
        __import__('rf_keyseal').ARGON2_DEFAULT = WEAK
        __import__('rf_core')
        point(root / 'node')
        said, asked_to_stop = io.StringIO(), signal.getsignal(signal.SIGTERM)
        try:
            with contextlib.redirect_stdout(said):
                code = operate.main(list(command))
        finally:
            logging.getLogger().handlers.clear()
            # As it was: the service tidies up when it is asked to stop, and a process of the tests'
            # pool that does so as well can miss that it is to end, which the pool waits for.
            signal.signal(signal.SIGTERM, asked_to_stop)
        if code:
            raise AssertionError(f'{" ".join(command)}: exit {code}, {said.getvalue()[-600:]}')
        return code

    def published(self, root: Path) -> list[str]:
        """The hashes of the anchors that are public."""
        got = subprocess.run(['git', f'--git-dir={root / "elsewhere" / "record"}', '-c', 'safe.directory=*', 'cat-file', 'blob',
                              'rf-node-pins:node-pins.jsonl'], capture_output=True, text=True, check=False)
        return [json.loads(line)['anchor_hash'] for line in got.stdout.splitlines()]

    def before(self, root):
        for name in ('elsewhere', 'card', 'copies'):
            (root / name).mkdir()
        self.operate(root, 'prepare')
        self.operate(root, 'anchor')

    def run(self, root, say):
        self.operate(root, 'prepare')
        entry_said(say, rf_core.append_entry('evt', {'n': 1}))
        self.operate(root, 'anchor')
        say('published', len(self.published(root)))

    def check(self, root, said):
        data = root / 'node'
        self.operate(root, 'prepare')
        holds(data, said)
        known = [anchor['anchor_hash'] for anchor in rf_core._read_anchors()]
        assert set(self.published(root)) <= set(known), 'an anchor is public that the node has lost'
        self.operate(root, 'anchor')  # it complains about nothing, or this fails
        holds(data, said)
        known = [anchor['anchor_hash'] for anchor in rf_core._read_anchors()]
        public = self.published(root)
        assert public[-1] == known[-1] and public == [anchor for anchor in known if anchor in public] and len(known) >= 2, \
            'the record is not published again'
        newest = rf_backup.NAME.fullmatch(rf_backup.listing(str(root / 'card'))[-1])
        assert int(newest[2]) == len(known), 'the newest backup does not hold the newest anchor'
        pins = (root / 'copies' / 'node-pins.jsonl').read_bytes()
        assert pins == (data / 'operator' / 'node-pins.jsonl').read_bytes() and pins.count(b'\n') == len(public)
        for path in (root / 'copies').rglob('*'):
            assert path.is_dir() or path.name.startswith('.') or path.stat().st_size, f'the copy of {path.name} is empty'
        subprocess.run(['git', f'--git-dir={data / "operator" / "record.git"}', '-c', 'safe.directory=*', 'fsck', '--full',
                        '--strict', '--no-dangling'], capture_output=True, check=True)


class OperatorRestores(Operator):
    """The data volume of a server is lost: its next start puts the node back, proven against what is public."""

    def before(self, root):
        super().before(root)
        shutil.rmtree(root / 'node')
        (root / 'node' / 'lost+found').mkdir(parents=True)

    def run(self, root, say):
        with _file_systems(root / 'node', far=False):
            self.operate(root, 'prepare', RF_RESTORE_FROM=str(root / 'card'))
        say('prepared')
        self.operate(root, 'anchor')
        say('published', len(self.published(root)))

    def check(self, root, said):
        with _file_systems(root / 'node', far=False):
            self.operate(root, 'prepare', RF_RESTORE_FROM=str(root / 'card'))
        super().check(root, said)


class Oversight(Scene):
    """A run of a test or an agent is recorded with everything that it printed (rf oversight run)."""

    @staticmethod
    def tool(root: Path):
        point(root / 'node')
        from tools import rf_oversight
        rf_oversight.HOME, rf_oversight.LOGS = root / 'oversight', root / 'oversight' / 'logs'
        return rf_oversight

    def before(self, root):
        point(root / 'node')
        grow()

    def run(self, root, say):
        tool = self.tool(root)
        tool.hide_from_command = lambda: None  # or strace sees what it does only as root; it changes no file
        for number in range(2):
            assert tool.run('bash', '022', 'no', f'run {number}', 'echo', 'what the run printed') == 0
            say('recorded', number)

    def check(self, root, said):
        tool = self.tool(root)
        holds(root / 'node', said)
        runs = {run['label']: run for run in tool.recorded().values()}
        for number, in said_of(said, 'recorded'):
            assert runs.get(f'run {number}', {}).get('end'), f'run {number} was recorded, and has no end'
        for run in runs.values():
            if run['end']:
                state, path = tool.log_state(run['end'])
                assert state == 'intact' and b'what the run printed' in path.read_bytes(), f'the log of {run["label"]} is {state}'
            elif left := tool.working_file(run):
                left.read_bytes()
            else:
                raise AssertionError(f'{run["label"]} began, and the file with what it printed is gone')
        goes_on(root / 'node')


SCENES: dict[str, Scene] = {
    'first-start': FirstStart(), 'clients': Clients(), 'erase': Erase(), 'prepare': Prepare(), 'rotate': Rotate(),
    'repair': Repair(), 'backup': Backup(), 'restore': Restore(volume=False), 'restore-volume': Restore(volume=True),
    'restore-far': Restore(volume=True, far=True), 'operator': Operator(), 'operator-restores': OperatorRestores(),
    'oversight': Oversight(),
}


def main() -> None:
    name, root = sys.argv[1], Path(sys.argv[2])
    lock = threading.Lock()
    for way in [name for name in vars(shutil) if name.startswith('_USE_CP_')]:
        setattr(shutil, way, False)  # copy by reading and writing, so that the recording has the data

    def say(*words) -> None:
        with lock:
            os.write(1, (' '.join(map(str, words)) + '\n').encode())
    say('begin')
    SCENES[name].run(root, say)


if __name__ == '__main__':
    main()
