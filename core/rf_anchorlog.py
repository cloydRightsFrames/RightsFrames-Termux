"""The anchor log (anchors.jsonl) as a sequence that holds no anchor in memory.

Every anchor is one JSON line ending in a newline. A line of signature suite v6 has about
48 KB, most of it the SLH-DSA signature, so a node that anchors every hour writes 420 MB a
year. AnchorLog keeps only where each line begins and ends, 16 bytes an anchor, and reads an
anchor from the file each time it is asked for one.

This module imports nothing from RightsFrames.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from array import array
from collections import OrderedDict
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, BinaryIO

# As the independent verifier (verifier/rf_verify.py): what it reads of a bundle's anchors.
MAX_BYTES = 16 * 1024 ** 3
MAX_ANCHORS = 1_000_000
# A v6 rotation from v6 keys (new and previous keys' signatures) is about 100 KB.
MAX_LINE_BYTES = 262144
CHUNK_BYTES = 1024 * 1024


class AnchorLogError(ValueError):
    """The anchor log is not what a node writes: too large, or with a line that is no anchor."""


class AnchorLog(Sequence[dict[str, Any]]):
    """The anchors in `path`, in order: empty if there is no such file.

    It shows the log as it was when it was opened: anchors appended later are not in it.
    `torn` says that the file ends in an incomplete line, which is not in it either. Blank
    lines are skipped. What an anchor holds is for its reader to check.
    """

    def __init__(self, path: str | os.PathLike[str], known: AnchorLog | None = None) -> None:
        self.path = Path(path)
        self.torn = False
        self._starts, self._ends = array('Q'), array('Q')
        self._read_to = 0  # the end of the last complete line
        self._file: tuple[int, int] | None = None   # which file it was
        self._state: tuple[int, int] | None = None  # and its size and time of change
        self._newest = b''  # the digest of the last line
        try:
            handle = self.path.open('rb')
        except FileNotFoundError:
            return
        with handle:
            status = os.fstat(handle.fileno())
            self._file, self._state = _file_and_state(status)
            if status.st_size > MAX_BYTES:
                raise AnchorLogError('anchor log exceeds maximum size')
            if known is not None and known._file == self._file and known._newest \
                    and known._newest_line(handle) == known._newest:
                # The same log, only longer: each anchor commits to the one before it.
                self._starts, self._ends, self._read_to = known._starts[:], known._ends[:], known._read_to
            self._index(handle)
            self._newest = self._newest_line(handle)

    def _newest_line(self, handle: BinaryIO) -> bytes:
        if not self._starts:
            return b''
        handle.seek(self._starts[-1])
        return hashlib.sha256(handle.read(self._ends[-1] + 1 - self._starts[-1])).digest()

    def _index(self, handle: BinaryIO) -> None:
        """Note every complete line from _read_to on."""
        handle.seek(self._read_to)
        begin = position = self._read_to  # of the line being read, and of the chunk
        blank = True                      # nothing but white space in this line so far
        while chunk := handle.read(CHUNK_BYTES):
            offset = 0
            while (end := chunk.find(b'\n', offset)) >= 0:
                if not blank or chunk[offset:end].strip():
                    self._add(begin, position + end)
                offset, begin, blank = end + 1, position + end + 1, True
            blank = blank and not chunk[offset:].strip()
            position += len(chunk)
            if not blank and position - begin > MAX_LINE_BYTES:
                raise AnchorLogError(f'anchor line too large at {len(self) + 1}')
        self._read_to, self.torn = begin, position > begin

    def _add(self, begin: int, end: int) -> None:
        if end - begin >= MAX_LINE_BYTES:  # the newline counts too
            raise AnchorLogError(f'anchor line too large at {len(self) + 1}')
        if len(self) >= MAX_ANCHORS:
            raise AnchorLogError('anchor chain exceeds maximum length')
        self._starts.append(begin)
        self._ends.append(end)

    def _anchor(self, handle: BinaryIO, index: int) -> dict[str, Any]:
        handle.seek(self._starts[index])
        raw = handle.read(self._ends[index] - self._starts[index])
        try:
            item = json.loads(raw.decode('utf-8'))
        except (ValueError, RecursionError) as exc:
            raise AnchorLogError(f'anchor is not JSON at {index + 1}') from exc
        if not isinstance(item, dict):
            raise AnchorLogError(f'anchor is not an object at {index + 1}')
        return item

    def __len__(self) -> int:
        return len(self._starts)

    def __getitem__(self, item: Any) -> Any:
        if isinstance(item, slice):
            wanted = range(*item.indices(len(self)))
        else:
            index = item + len(self) if item < 0 else item
            if not 0 <= index < len(self):
                raise IndexError('no such anchor')
            wanted = range(index, index + 1)
        anchors = list(self._anchors(wanted))
        return anchors if isinstance(item, slice) else anchors[0]

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return self._anchors(range(len(self)))

    def __reversed__(self) -> Iterator[dict[str, Any]]:
        return self._anchors(range(len(self) - 1, -1, -1))

    def span(self, begin: int, end: int) -> Iterator[dict[str, Any]]:
        """The anchors log[begin:end], one at a time."""
        return self._anchors(range(*slice(begin, end).indices(len(self))))

    def fitting(self, begin: int, end: int, limit: int) -> int:
        """The last end <= `end` with log[begin:end] in `limit` bytes; one anchor always fits."""
        end, size = min(end, len(self)), 0
        for index in range(begin, end):
            size += self._ends[index] - self._starts[index]
            if size > limit and index > begin:
                return index
        return end

    def _anchors(self, wanted: range) -> Iterator[dict[str, Any]]:
        if wanted:
            with self.path.open('rb') as handle:
                for index in wanted:
                    yield self._anchor(handle, index)


def _file_and_state(status: os.stat_result) -> tuple[tuple[int, int], tuple[int, int]]:
    return (status.st_dev, status.st_ino), (status.st_size, status.st_mtime_ns)


LOGS_KEPT = 4
_LOGS: OrderedDict[Path, AnchorLog] = OrderedDict()
_LOGS_LOCK = threading.Lock()


def shown(path: str | os.PathLike[str]) -> AnchorLog:
    """The log in `path` as it is now, to show it or to prove something with it: a process that
    asks again reads only what is new. Whoever verifies the log opens it anew and reads all."""
    path = Path(path).absolute()
    with _LOGS_LOCK:
        known = _LOGS.pop(path, None)
        try:
            if known is None or _file_and_state(path.stat()) != (known._file, known._state):
                known = AnchorLog(path, known)
        except FileNotFoundError:
            known = AnchorLog(path)
        _LOGS[path] = known  # last: the one used most recently
        while len(_LOGS) > LOGS_KEPT:
            _LOGS.popitem(last=False)
        return known


def torn_fragment(path: str | os.PathLike[str]) -> bytes:
    """What follows the last newline of a file of lines: b'' unless an append was interrupted."""
    with open(path, 'rb') as handle:
        position = handle.seek(0, os.SEEK_END)
        fragment = b''
        while position and b'\n' not in fragment:
            step = min(position, CHUNK_BYTES)
            position -= step
            handle.seek(position)
            fragment = handle.read(step) + fragment
    return fragment[fragment.rfind(b'\n') + 1:]
