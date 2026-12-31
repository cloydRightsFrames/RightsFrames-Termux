"""Process and thread exclusion for writers that atomically replace a data file."""
from __future__ import annotations

import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


def _lock(descriptor: int) -> None:
    """Wait until this handle alone holds the lock, for as long as another one needs it."""
    if sys.platform != 'win32':
        import fcntl
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        return
    import msvcrt
    # Windows locks bytes, also past the end of a file, so nothing is written: a byte that another
    # program holds could not be written anyway. Its own waiting lock gives up after 10 seconds.
    while True:
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            return
        except PermissionError:  # another one holds it
            time.sleep(0.05)


def _unlock(descriptor: int) -> None:
    if sys.platform != 'win32':
        import fcntl
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        return
    import msvcrt
    os.lseek(descriptor, 0, os.SEEK_SET)
    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)


@contextmanager
def exclusive_file_lock(path: Path) -> Iterator[None]:
    # Every writer opens the same persistent sidecar. Replacing the data file
    # or terminating a writer must never replace the inode used for exclusion.
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        if os.name == 'posix':
            os.fchmod(descriptor, 0o600)
        _lock(descriptor)
        try:
            yield
        finally:
            _unlock(descriptor)
    finally:
        os.close(descriptor)
