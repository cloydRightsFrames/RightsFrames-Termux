"""What has to be on the disk before the node relies on it.

A power loss takes with it whatever the operating system had not written yet. What is in a file is
safe once fsync() of the file has returned, and its name (of a new file, a renamed or a deleted
one) once fsync() of its folder has. In between, a disk may keep one and lose the other, in any
order. tests/test_power_loss.py starts a node in every state that this can leave behind.

This module imports nothing from RightsFrames.
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import shutil
from pathlib import Path

# In a data directory: a restore into it broke off (rf_backup._move_in), and there is no node here.
UNFINISHED = '.restoring'
# Of a folder: it may not be opened by this user, or is on a file system that cannot do it (a card).
_CANNOT = frozenset({errno.EACCES, errno.EPERM, errno.EISDIR, errno.EBADF, errno.EINVAL, errno.ENOTSUP,
                     errno.EOPNOTSUPP, errno.ENOSYS})
_BINARY = getattr(os, 'O_BINARY', 0)


def sync_file(path: str | os.PathLike[str]) -> None:
    """What is in this file is on the disk when this returns."""
    descriptor = os.open(path, os.O_RDONLY if os.name == 'posix' else os.O_RDWR | _BINARY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sync_folder(path: str | os.PathLike[str]) -> None:
    """The names in this folder are on the disk when this returns, as far as the system lets a
    program ask for it (Windows does not)."""
    if os.name != 'posix':
        return
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        if exc.errno in _CANNOT:
            return
        raise
    try:
        os.fsync(descriptor)
    except OSError as exc:
        if exc.errno not in _CANNOT:
            raise
    finally:
        os.close(descriptor)


def sync_tree(root: Path) -> None:
    """A folder with everything in it."""
    for folder, _, files in os.walk(root, topdown=False):
        for name in files:
            path = os.path.join(folder, name)
            if not os.path.islink(path):
                sync_file(path)
        sync_folder(folder)


def sync_file_system(path: Path) -> None:
    """Everything that any program has written to the file system of `path`: for what programs of
    others write, such as git."""
    libc = ctypes.CDLL(None, use_errno=True) if os.name == 'posix' else None
    if libc is None or not hasattr(libc, 'syncfs'):
        if hasattr(os, 'sync'):
            os.sync()
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        if libc.syncfs(descriptor) != 0:
            number = ctypes.get_errno()
            raise OSError(number, os.strerror(number), str(path))
    finally:
        os.close(descriptor)


def make_folder(path: Path, mode: int = 0o777) -> None:
    """mkdir -p, and each folder that this makes is there after a power loss too."""
    try:
        path.mkdir(mode=mode)
    except FileNotFoundError:
        if path.parent == path:
            raise
        make_folder(path.parent)
        make_folder(path, mode)
    except FileExistsError:
        if not path.is_dir():
            raise
    else:
        sync_folder(path.parent)


def move_file(source: Path, place: Path) -> None:
    """Move a file whose content is on the disk to its place, on another file system too: at any
    moment it is whole there, or not there at all. It stays there once the folder is synced."""
    try:
        os.rename(source, place)
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
        part = place.with_name(f'.{place.name}.part')
        with contextlib.suppress(FileNotFoundError):
            part.unlink()
        shutil.copy2(source, part)
        sync_file(part)
        os.replace(part, place)
        source.unlink()


def write_file(path: Path, data: bytes) -> None:
    """A whole file, for this user alone, in the place of the one before: at any moment there is the
    one or the other."""
    part = path.with_name(path.name + '.part')
    part.unlink(missing_ok=True)
    try:
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600), 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(part, path)
    finally:
        part.unlink(missing_ok=True)
    sync_folder(path.parent)


# --- files of lines, of which each counts once it is there ---

def _beside(path: Path) -> Path:
    return path.with_name(path.name + '.append')


def append_lines(path: Path, lines: bytes) -> None:
    """Add whole lines to a file that one program at a time adds to. Until the file has them, they
    are kept beside it: finish_append() puts right whatever a power loss leaves of the file's end.
    A new file is for this user alone; one that is there keeps its rights."""
    size = path.stat().st_size if path.exists() else 0
    write_file(_beside(path), b'%d\n' % size + lines)
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _BINARY, 0o600), 'ab') as handle:
            handle.write(lines)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:  # a full disk: who asked hears that nothing was added, and so it is
        _put_end(path, size, b'')
        raise
    _forget(path)


def append_broke_off(path: Path) -> bool:
    """Whether finish_append() has something to do, or another program adds lines at this moment."""
    return _beside(path).exists()


def finish_append(path: Path) -> bool:
    """Finish what broke off, before anything is read from this file or added to it. Whether
    there was something."""
    if not append_broke_off(path):
        return False
    size, _, lines = _beside(path).read_bytes().partition(b'\n')
    _put_end(path, int(size), lines)
    return True


def _put_end(path: Path, size: int, lines: bytes) -> None:
    """Make these lines what follows the first `size` bytes, which were on the disk before."""
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT | _BINARY, 0o600), 'r+b') as handle:
        if handle.seek(0, os.SEEK_END) < size:
            raise ValueError(f'{path} is shorter than it was: this is not what a power loss does')
        handle.seek(size)
        if handle.read() != lines:
            handle.seek(size)
            handle.truncate()
            handle.write(lines)
            handle.flush()
        os.fsync(handle.fileno())
    _forget(path)


def _forget(path: Path) -> None:
    _beside(path).unlink()
    sync_folder(path.parent)
