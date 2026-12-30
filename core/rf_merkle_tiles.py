"""The Merkle tree over a ledger's entry hashes, kept in a process so that proofs come quickly.

An inclusion or consistency path in a tree of N entries holds about log2(N) hashes, but to
compute one from the ledger takes 2N. This keeps the roots of the complete subtrees of 256
entries and more: 64 bytes for 256 entries, so 250 KB for a million. A path then takes a few
look-ups and at most some hundred entry hashes.

It is a cache and nothing trusts it: whoever builds a proof from it compares what the proof
gives with the root an anchor signed, and `proven` builds the subtrees again from the ledger
before the ledger is blamed.
"""
from __future__ import annotations

import sqlite3
import threading
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

try:  # imported as core.rf_merkle_tiles (package) or as rf_merkle_tiles (core/ on sys.path)
    from . import rf_merkle as _merkle
except ImportError:
    import rf_merkle as _merkle  # type: ignore[no-redef]

# Subtrees of 2 ** TILE_LEVEL entries are the smallest ones kept.
TILE_LEVEL = 8
TILE = 1 << TILE_LEVEL
HASH_BYTES = 32
LEDGERS_KEPT = 4
T = TypeVar('T')


class LedgerTooShort(ValueError):
    """The ledger does not hold as many entries as the tree asked for."""


def _leaves_root(ledger: sqlite3.Connection, lo: int, hi: int) -> bytes:
    """The root over entries lo + 1 to hi, from their hashes in the ledger."""
    tree = _merkle.CompactRange()
    for row in ledger.execute('SELECT entry_hash FROM ledger_entries WHERE id > ? AND id <= ? '
                              'ORDER BY id ASC', (lo, hi)):
        tree.append(str(row[0]))
    if tree.size != hi - lo:
        raise LedgerTooShort(f'the ledger does not hold every entry from {lo + 1} to {hi}')
    return tree.root_bytes()


class LedgerTree:
    """The tree over the entries of one ledger. `ledger` is an open connection to it; whoever
    calls a method holds `lock`."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        # _levels[k] holds the roots of the subtrees of TILE * 2 ** k entries, one after another.
        self._levels: list[bytearray] = [bytearray()]

    def forget(self) -> None:
        self._levels = [bytearray()]

    def _extend(self, ledger: sqlite3.Connection, size: int) -> None:
        """Add every complete tile of the tree over entries 1 to `size` that is still missing."""
        for position in range(len(self._levels[0]) // HASH_BYTES, size >> TILE_LEVEL):
            digest = _leaves_root(ledger, position << TILE_LEVEL, (position + 1) << TILE_LEVEL)
            level = 0
            self._levels[0] += digest
            while position & 1:
                position, level = position >> 1, level + 1
                if level == len(self._levels):
                    self._levels.append(bytearray())
                digest = _merkle.node_hash(bytes(self._levels[level - 1][-2 * HASH_BYTES:-HASH_BYTES]), digest)
                self._levels[level] += digest

    def _subtree_root(self, ledger: sqlite3.Connection, lo: int, hi: int) -> bytes:
        """The root over entries lo + 1 to hi, a subtree of an RFC 9162 tree."""
        width = hi - lo
        if width < TILE:
            return _leaves_root(ledger, lo, hi)
        if width & (width - 1) == 0:
            start = (lo // width) * HASH_BYTES
            return bytes(self._levels[(width >> TILE_LEVEL).bit_length() - 1][start:start + HASH_BYTES])
        split = lo + (1 << ((width - 1).bit_length() - 1))
        return _merkle.node_hash(self._subtree_root(ledger, lo, split), self._subtree_root(ledger, split, hi))

    def inclusion_path(self, ledger: sqlite3.Connection, size: int, index: int) -> list[str]:
        """The RFC 9162 path of leaf `index` (0-based) in the tree over entries 1 to `size`."""
        self._extend(ledger, size)
        return _merkle.inclusion_path_over(lambda lo, hi: self._subtree_root(ledger, lo, hi), size, index)

    def consistency_path(self, ledger: sqlite3.Connection, size: int, first_size: int) -> list[str]:
        """The RFC 9162 path from the tree over entries 1 to `first_size` to the one up to `size`."""
        self._extend(ledger, size)
        return _merkle.consistency_path_over(lambda lo, hi: self._subtree_root(ledger, lo, hi), size, first_size)

    def root(self, ledger: sqlite3.Connection, size: int) -> str:
        """The root over entries 1 to `size`."""
        self._extend(ledger, size)
        return self._subtree_root(ledger, 0, size).hex()


_TREES: OrderedDict[Path, LedgerTree] = OrderedDict()
_TREES_LOCK = threading.Lock()


def _tree_of(db_path: Path) -> LedgerTree:
    with _TREES_LOCK:
        tree = _TREES.pop(db_path, None) or LedgerTree()
        _TREES[db_path] = tree  # last: the one used most recently
        while len(_TREES) > LEDGERS_KEPT:
            _TREES.popitem(last=False)
        return tree


def proven(db_path: Path, build: Callable[[LedgerTree], T | None]) -> T | None:
    """What build(tree) gives, or None if it gives None twice: with the subtrees kept, which can
    be out of date (the ledger was put back from a backup, or changed), and from the ledger."""
    tree = _tree_of(db_path)
    with tree.lock:
        result = build(tree)
        if result is None:
            tree.forget()
            result = build(tree)
        return result
