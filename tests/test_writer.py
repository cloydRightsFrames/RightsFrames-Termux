"""core/rf_writer.py: what waits together is committed together, and nobody hears of it before."""
import contextlib
import os
import shutil
import sqlite3
import threading
from concurrent.futures import CancelledError, wait

import pytest

from core import rf_core, rf_writer


def _point(monkeypatch, base):
    base.mkdir(parents=True, exist_ok=True)
    for name, leaf in (('DB_PATH', 'ledger.db'), ('ANCHOR_PATH', 'anchors.jsonl'), ('LOCK_PATH', 'anchors.lock')):
        monkeypatch.setattr(rf_core, name, base / leaf)
    monkeypatch.setattr(rf_core, 'DATA_DIR', base)
    return base


@pytest.fixture()
def node(tmp_path, monkeypatch):
    return _point(monkeypatch, tmp_path / 'data')


@pytest.fixture()
def writer(node):
    writer = rf_writer.Writer()
    yield writer
    writer.close()


def _entry(n):
    return rf_core.checked_entry('evt', {'n': n})


def _payloads():
    with contextlib.closing(rf_core._connect()) as conn:
        return [row[0] for row in conn.execute('SELECT payload FROM ledger_entries ORDER BY id')]


@contextlib.contextmanager
def _held(writer):
    """Keeps the writer busy with a first transaction while the test hands it more."""
    begun, go_on = threading.Event(), threading.Event()

    def first(conn):
        begun.set()
        assert go_on.wait(30)

    future = writer.submit(first)
    assert begun.wait(30)
    try:
        yield
    finally:
        go_on.set()
        future.result(30)


class _Watched:
    """The writer's connection, with a hook before each statement."""

    def __init__(self, conn, before):
        self._conn, self._before = conn, before

    def execute(self, statement, *args):
        self._before(statement)
        return self._conn.execute(statement, *args)

    @property
    def in_transaction(self):
        return self._conn.in_transaction


def _watch(monkeypatch, before):
    real = rf_core.HeldConnection.get
    monkeypatch.setattr(rf_core.HeldConnection, 'get', lambda self: _Watched(real(self), before))


def test_what_waits_together_shares_one_commit(writer, monkeypatch):
    statements = []
    _watch(monkeypatch, statements.append)
    with _held(writer):
        futures = [writer.submit(_entry(n)) for n in range(50)]
    assert [future.result(30)['id'] for future in futures] == list(range(1, 51))
    assert statements.count('COMMIT') == 2  # the one that held it, and one for the fifty
    assert rf_core.verify_chain() == (True, 'verified 50 entries')


def test_no_more_than_the_bound_go_together(writer, monkeypatch):
    monkeypatch.setattr(writer, 'TOGETHER', 20)
    statements = []
    _watch(monkeypatch, statements.append)
    with _held(writer):
        futures = [writer.submit(_entry(n)) for n in range(50)]
    assert [future.result(30)['id'] for future in futures] == list(range(1, 51))
    assert statements.count('COMMIT') == 1 + 3


def test_nobody_gets_an_answer_before_the_commit(writer, monkeypatch):
    futures, early = [], []
    _watch(monkeypatch, lambda statement: early.extend(future for future in futures if future.done())
           if statement == 'COMMIT' and futures else None)
    with _held(writer):
        futures += [writer.submit(_entry(n)) for n in range(5)]
    wait(futures, 30)
    assert early == [] and len(_payloads()) == 5


def test_a_refused_request_is_undone_alone(writer):
    def refused(conn):
        _entry('gone')(conn)
        raise ValueError('refused after its first entry')

    with _held(writer):
        futures = [writer.submit(work) for work in (_entry(1), refused, _entry(2))]
    assert futures[0].result(30)['id'] == 1 and futures[2].result(30)['id'] == 2
    with pytest.raises(ValueError, match='refused after its first entry'):
        futures[1].result(30)
    assert _payloads() == ['{"n":1}', '{"n":2}']
    assert rf_core.verify_chain()[0]


def test_a_commit_that_fails_fails_all_of_them_and_the_next_one_works(writer, monkeypatch):
    with monkeypatch.context() as patch:
        commits = []

        def second_breaks(statement):
            if statement == 'COMMIT':
                commits.append(statement)
                if len(commits) == 2:
                    raise sqlite3.OperationalError('disk I/O error')

        _watch(patch, second_breaks)
        with _held(writer):
            futures = [writer.submit(_entry(n)) for n in range(3)]
        for future in futures:
            with pytest.raises(sqlite3.OperationalError, match='disk I/O error'):
                future.result(30)
    assert _payloads() == []
    assert writer.run(_entry('next'))['id'] == 1
    assert _payloads() == ['{"n":"next"}']


def test_a_full_disk_fails_everything_in_the_transaction_and_says_so(writer, monkeypatch):
    writer.run(_entry(0))
    real = rf_core.HeldConnection.get

    def small(self):
        conn = real(self)
        pages = conn.execute('PRAGMA page_count').fetchone()[0]
        conn.execute(f'PRAGMA max_page_count = {pages + 20}')  # SQLite then says SQLITE_FULL, as for a full disk
        return conn

    with monkeypatch.context() as patch:
        patch.setattr(rf_core.HeldConnection, 'get', small)
        with _held(writer):
            futures = [writer.submit(rf_core.checked_entry('evt', {'pad': 'x' * 40_000})) for _ in range(5)]
        failures = [future.exception(30) for future in futures]
    writer.close()  # the bound belongs to the connection
    written = [future.result()['id'] for future, failure in zip(futures, failures) if failure is None]
    assert any(failures) and {failure.sqlite_errorname for failure in failures if failure} == {'SQLITE_FULL'}
    # Whoever got an answer is in the ledger, and nobody else.
    assert len(_payloads()) == 1 + len(written)
    assert rf_core.verify_chain()[0]


def test_a_request_that_was_given_up_before_its_turn_is_not_written(writer):
    with _held(writer):
        kept, given_up = writer.submit(_entry('kept')), writer.submit(_entry('given up'))
        assert given_up.cancel()
    assert kept.result(30)['id'] == 1
    with pytest.raises(CancelledError):
        given_up.result(30)
    writer.run(_entry('later'))
    assert _payloads() == ['{"n":"kept"}', '{"n":"later"}']


def test_close_writes_what_waits_and_a_later_request_opens_the_ledger_again(writer):
    with _held(writer):
        futures = [writer.submit(_entry(n)) for n in range(3)]
        closing = threading.Thread(target=writer.close)
        closing.start()
    closing.join(30)
    assert not closing.is_alive() and all(future.done() for future in futures)
    # The last connection is closed: SQLite has moved its log into the database and removed it.
    assert not rf_core.DB_PATH.with_name('ledger.db-wal').exists()
    assert writer.run(_entry(3))['id'] == 4
    writer.close()
    writer.close()


def test_many_threads_write_a_sound_chain(writer):
    ids = []

    def client(name):
        for n in range(40):
            ids.append(writer.run(_entry(f'{name}-{n}'))['id'])

    threads = [threading.Thread(target=client, args=(name,)) for name in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert sorted(ids) == list(range(1, 321))
    assert rf_core.verify_chain() == (True, 'verified 320 entries')


@pytest.mark.skipif(os.name == 'nt', reason='Windows does not let anybody move a file that is open')
def test_a_database_that_was_put_in_the_place_of_another_is_used(writer, tmp_path, monkeypatch):
    """A restore while the server runs: the old file must not go on being written to."""
    writer.run(_entry('old'))
    writer.close()
    shutil.copytree(rf_core.DATA_DIR, tmp_path / 'restored')
    writer.run(_entry('lost with the old file'))
    (rf_core.DATA_DIR / 'ledger.db').rename(tmp_path / 'aside.db')
    for leaf in ('ledger.db-wal', 'ledger.db-shm'):
        (rf_core.DATA_DIR / leaf).unlink(missing_ok=True)
    shutil.copy(tmp_path / 'restored' / 'ledger.db', rf_core.DB_PATH)
    assert writer.run(_entry('new'))['id'] == 2
    assert _payloads() == ['{"n":"old"}', '{"n":"new"}']
    assert rf_core.verify_chain()[0]


def test_another_data_directory_is_another_ledger(writer, tmp_path, monkeypatch):
    writer.run(_entry('first'))
    _point(monkeypatch, tmp_path / 'other')
    assert writer.run(_entry('second'))['id'] == 1
    assert _payloads() == ['{"n":"second"}']
