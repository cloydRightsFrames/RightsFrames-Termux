"""core/rf_filelock.py: programs and threads that need the same file take turns, on every system."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier, Event

import pytest

from core.rf_filelock import exclusive_file_lock

ROOT = Path(__file__).resolve().parents[1]


def test_whoever_creates_the_lock_at_the_same_moment_still_takes_turns(tmp_path):
    """A new lock every round, and all of them want it at once: on Windows the byte that one of
    them had already locked could not be written by the next one, which ended with an error."""
    workers, rounds = 6, 60
    start, inside, most = Barrier(workers), [], []

    def work(worker):
        for number in range(rounds):
            start.wait(timeout=60)
            with exclusive_file_lock(tmp_path / f'{number}.lock'):
                inside.append(worker)
                most.append(len(inside))
                time.sleep(0)
                inside.remove(worker)

    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(work, range(workers)))
    assert most == [1] * (workers * rounds)
    assert {path.stat().st_size for path in tmp_path.iterdir()} == {0}


def test_no_program_overwrites_what_another_has_just_written(tmp_path):
    count = tmp_path / 'count'
    count.write_text('0', encoding='ascii')
    program = ('import sys; from pathlib import Path\n'
               'from core.rf_filelock import exclusive_file_lock\n'
               'count = Path(sys.argv[1])\n'
               'for _ in range(100):\n'
               '    with exclusive_file_lock(count.with_name("count.lock")):\n'
               '        count.write_text(str(int(count.read_text()) + 1))\n')
    command = [sys.executable, '-c', program, str(count)]
    with ThreadPoolExecutor(4) as pool:
        for each in [pool.submit(subprocess.run, command, cwd=ROOT, timeout=120, check=True) for _ in range(4)]:
            each.result()
    assert count.read_text(encoding='ascii') == '400'


def test_an_error_inside_gives_the_lock_back(tmp_path):
    with pytest.raises(RuntimeError), exclusive_file_lock(tmp_path / 'lock'):
        raise RuntimeError
    with exclusive_file_lock(tmp_path / 'lock'):
        pass


@pytest.mark.skipif(os.name != 'nt', reason="only Windows' own waiting lock gives up, after 10 seconds")
def test_it_waits_for_as_long_as_the_other_one_needs(tmp_path):
    taken = Event()

    def hold():
        with exclusive_file_lock(tmp_path / 'lock'):
            taken.set()
            time.sleep(12)

    with ThreadPoolExecutor(1) as pool:
        holder = pool.submit(hold)
        assert taken.wait(timeout=10)
        with exclusive_file_lock(tmp_path / 'lock'):
            assert holder.exception(timeout=10) is None
