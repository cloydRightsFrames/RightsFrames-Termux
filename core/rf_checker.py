"""The full check of a node's ledger and anchors, run once for everyone who asks for it.

The check reads the whole ledger: some seconds of processor time for a million entries. So one
runs at a time and all callers share its result, and the check of a large ledger has a process of
its own, at low priority, where it does not slow down the requests that this one answers.

Run as a program, this file makes one check of the node in RF_DATA_DIR and prints it as JSON.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

try:  # imported as core.rf_checker (package) or as rf_checker (core/ on sys.path)
    from . import rf_core as _core
except ImportError:
    import rf_core as _core  # type: ignore[no-redef]

LOG = logging.getLogger('rightsframes.core')
# From this size on (about 15,000 entries) the check gets a process of its own.
LARGE_BYTES = 8 * 1024 ** 2
MAX_SECONDS = 3600


class Result(NamedTuple):
    report: dict[str, Any]  # as rf_core.health() gives it
    of: str                 # the data directory
    began: float            # time.monotonic()
    ended: float
    at: str                 # when it began, UTC

    @property
    def seconds(self) -> float:
        return self.ended - self.began


class Checker:
    """Runs `check` in a thread, one at a time, and remembers the last result."""

    def __init__(self, check: Callable[[], dict[str, Any]], clock: Callable[[], float] = time.monotonic) -> None:
        self._check, self._clock = check, clock
        self._changed = threading.Condition()
        self._running: str | None = None  # the data directory that is being checked
        self._last: Result | None = None

    def latest(self) -> Result | None:
        """The last result for the data directory in use, however old."""
        with self._changed:
            return self._last if self._last is not None and self._last.of == str(_core.DATA_DIR) else None

    def since(self, moment: float, wait: float) -> Result | None:
        """The result of a check that began at `moment` (by the clock) or later. Starts one
        if there is none; None if it is not over within `wait` seconds, and then it goes on."""
        return self._result(lambda result: result.began >= moment, wait)

    def current(self, reuse: float, wait: float) -> Result | None:
        """The last result, or None if there has been none yet. If it is older than `reuse`
        seconds, a new check starts, and this waits up to `wait` seconds for it, unless the
        last one took longer than that.

        However often this is asked, checks take a tenth of the time at most: the next one
        begins no sooner than nine times as long after the last as that one took. With
        `reuse` 0, only a check that begins now will do, if it is over in time.
        """
        now, last = self._clock(), self.latest()
        if last is not None:
            if reuse and now - last.ended < max(reuse, 9 * last.seconds):
                return last
            wait = wait if last.seconds < wait else 0.0
        return self._result(lambda result: result is not last if reuse else result.began >= now, wait) or last

    def _result(self, wanted: Callable[[Result], bool], wait: float) -> Result | None:
        deadline = time.monotonic() + wait
        with self._changed:
            while True:
                last = self._last
                if last is not None and last.of == str(_core.DATA_DIR) and wanted(last):
                    return last
                if self._running is None:
                    self._running = str(_core.DATA_DIR)
                    threading.Thread(target=self._run, name='rf-check', daemon=True).start()
                left = deadline - time.monotonic()
                if left <= 0 or not self._changed.wait(left):
                    return None

    def _run(self) -> None:
        of, began, at = str(_core.DATA_DIR), self._clock(), _core._utc_now()
        report: dict[str, Any] = _failed('the check itself failed')
        try:
            report = self._check()
        except Exception:
            LOG.exception('the check of the ledger failed')
        finally:
            with self._changed:
                self._last, self._running = Result(report, of, began, self._clock(), at), None
                self._changed.notify_all()


def _failed(reason: str) -> dict[str, Any]:
    part = {'ok': False, 'reason': reason}
    return {'service': 'rightsframes-core', 'status': 'degraded', 'ledger': part, 'anchors': dict(part)}


def _bytes_to_read() -> int:
    total = 0
    for path in (_core.DB_PATH, _core.ANCHOR_PATH):
        try:
            total += path.stat().st_size
        except OSError:
            pass
    return total


def check_node() -> dict[str, Any]:
    """rf_core.health(), in a process of its own if the ledger is large."""
    if _bytes_to_read() >= LARGE_BYTES:
        report = _check_apart()
        if report is not None:
            return report
    return _core.health()


def _check_apart() -> dict[str, Any] | None:
    # The other process holds the reading end of this pipe as its standard input and ends when
    # the writing end is closed: after the check, or when this process ends in the middle of it.
    reading, writing = os.pipe()
    try:
        done = subprocess.run([sys.executable, str(Path(__file__).resolve())], stdin=reading,
                              stdout=subprocess.PIPE, env={**os.environ, 'RF_DATA_DIR': str(_core.DATA_DIR)},
                              timeout=MAX_SECONDS, check=True)
        report = json.loads(done.stdout)
        return report if isinstance(report, dict) and 'status' in report else None
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        LOG.warning('the check in a process of its own did not work (%s); checking in this one', type(exc).__name__)
        return None
    finally:
        os.close(reading)
        os.close(writing)


def _end_with_the_parent() -> None:
    sys.stdin.buffer.read()
    os._exit(3)


def main() -> int:
    if hasattr(os, 'nice'):
        os.nice(10)
    threading.Thread(target=_end_with_the_parent, daemon=True).start()
    print(json.dumps(_core.health()), flush=True)
    return 0


if __name__ == '__main__':
    code = main()
    # Not sys.exit(): a thread that reads standard input would hold up the end of the process.
    sys.stdout.flush()
    os._exit(code)
