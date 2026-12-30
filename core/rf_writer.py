"""One thread writes what all requests want to write, and commits what waits together.

A commit is over when the disk has the data (synchronous=FULL), and that wait, not the work,
decides how many entries a second a ledger takes. What arrives while one commit is under way
therefore shares the next one. Each request runs in a savepoint of its own, so one that is
refused is undone alone. Nobody gets an answer before the commit that holds their entries is on
the disk.

The same thread empties SQLite's log after something was erased (empty_log()), and tries again
by itself while somebody is still reading the pages in it.
"""
from __future__ import annotations

import queue
import sqlite3
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from typing import Any

try:  # imported as core.rf_writer (package) or as rf_writer (core/ on sys.path)
    from . import rf_core as _core
except ImportError:
    import rf_core as _core  # type: ignore[no-redef]

Work = Callable[[sqlite3.Connection], Any]
Jobs = queue.SimpleQueue  # of (work, future), and None at the end


def _empty_log(_conn: sqlite3.Connection) -> Any:
    """Stands for a call of Writer.empty_log() among the jobs."""


class Writer:
    TOGETHER = 500  # the most requests in one transaction
    LOG_WAIT_MS = 250  # how long others wait at most for the log to be emptied
    LOG_AGAIN_SECONDS = 5.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._running: tuple[threading.Thread, Jobs] | None = None

    def submit(self, work: Work) -> Future[Any]:
        """Have work(conn) called in a write transaction. The future gets its result once that is
        committed, or its exception, which undoes only what this work wrote. If the commit fails,
        everyone whose work was in it gets that error, and nothing of it was written."""
        future: Future[Any] = Future()
        with self._lock:
            if self._running is None:
                jobs: Jobs = Jobs()
                self._running = threading.Thread(target=self._run, args=(jobs,), name='rf-writer', daemon=True), jobs
                self._running[0].start()
            self._running[1].put((work, future))
        return future

    def run(self, work: Work) -> Any:
        """submit() and wait."""
        return self.submit(work).result()

    def empty_log(self) -> Future[bool]:
        """Have rf_core.empty_log() called once everything submitted before is committed. If it
        says False, the writer tries again until it succeeds or is closed."""
        return self.submit(_empty_log)

    def close(self) -> None:
        """Write what waits, and close the ledger. A later submit() opens it again."""
        with self._lock:
            running, self._running = self._running, None
        if running is not None:
            running[1].put(None)
            running[0].join()

    def _run(self, waiting: Jobs) -> None:
        held = _core.HeldConnection()
        going_on = True
        again: float | None = None  # when to try once more to empty the log
        while going_on:
            try:
                job, jobs = waiting.get(timeout=None if again is None else max(0.0, again - time.monotonic())), []
            except queue.Empty:
                again = self._empty(held, [])
                continue
            while job is not None:
                jobs.append(job)
                if len(jobs) == self.TOGETHER:
                    break
                try:
                    job = waiting.get_nowait()
                except queue.Empty:
                    break
            going_on = job is not None
            # A request that was given up before its turn is not written.
            jobs = [(work, future) for work, future in jobs if future.set_running_or_notify_cancel()]
            writes = [job for job in jobs if job[0] is not _empty_log]
            if writes:
                self._commit(held, writes)
            asked = [future for work, future in jobs if work is _empty_log]
            if asked or (again is not None and time.monotonic() >= again):
                again = self._empty(held, asked)
        held.close()

    def _empty(self, held: _core.HeldConnection, asked: list[Future[bool]]) -> float | None:
        """Empty the log and tell those who asked. Returns when to try again, if it is needed."""
        try:
            done = _core.empty_log(held.get(), self.LOG_WAIT_MS)
        except (OSError, sqlite3.Error):
            held.close()
            done = False
        for future in asked:
            future.set_result(done)
        return None if done else time.monotonic() + self.LOG_AGAIN_SECONDS

    @staticmethod
    def _commit(held: _core.HeldConnection, jobs: list[tuple[Work, Future[Any]]]) -> None:
        results: list[tuple[Any, BaseException | None]] = []
        failure: BaseException | None = None
        try:
            conn = held.get()
            conn.execute('BEGIN IMMEDIATE')
            for work, _ in jobs:
                conn.execute('SAVEPOINT one_request')
                try:
                    results.append((work(conn), None))
                except Exception as exc:
                    results.append((None, exc))
                    if not conn.in_transaction:
                        raise  # a full disk, say, ends the whole transaction: all have failed
                    conn.execute('ROLLBACK TO one_request')
                conn.execute('RELEASE one_request')
            conn.execute('COMMIT')
        except BaseException as exc:
            failure = exc
            held.close()  # which undoes whatever was not committed
        for number, (_, future) in enumerate(jobs):
            result, error = results[number] if number < len(results) else (None, None)
            if error is None:
                error = failure
            if error is None:
                future.set_result(result)
            else:
                future.set_exception(error)
