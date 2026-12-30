"""RFC 9162 (Certificate Transparency v2) Merkle tree over RightsFrames entry hashes.

The tree commits to the ordered list of ledger entry hashes 1..N. Each leaf is the
raw 32-byte SHA-256 entry hash (decoded from its hex form), hashed with the RFC 9162
domain separation that prevents second-preimage attacks between leaves and nodes:

    leaf  = SHA-256(0x00 || entry_hash_bytes)
    node  = SHA-256(0x01 || left || right)
    empty = SHA-256("")

The tree shape is the RFC 9162 one (split at the largest power of two below N); an odd
node is never duplicated, so two different leaf lists cannot share a root
(CVE-2012-2459 class ambiguity). An inclusion path for leaf m in a tree of size N
lets anyone holding only that entry, the path and a signed root prove membership in
O(log N) hashes without seeing any other entry. A consistency path between tree sizes
m <= N lets anyone holding only the two signed roots prove that the larger tree is the
smaller one with entries appended (nothing before m edited, removed or reordered),
again in O(log N) hashes and without seeing any entry.

This module imports nothing from RightsFrames. verifier/rf_verify.py carries its own
independent re-implementation of the verification half.
"""
from __future__ import annotations

import hashlib
import re
from typing import Callable, Iterable, Sequence

_HEX64 = re.compile(r'^[0-9a-f]{64}\Z')
EMPTY_ROOT = hashlib.sha256(b'').hexdigest()
MAX_PATH_LENGTH = 64


def _entry_bytes(entry_hash: str) -> bytes:
    if not isinstance(entry_hash, str) or not _HEX64.match(entry_hash):
        raise ValueError('entry hash must be 64 lowercase hex characters')
    return bytes.fromhex(entry_hash)


def leaf_hash(entry_hash: str) -> bytes:
    return hashlib.sha256(b'\x00' + _entry_bytes(entry_hash)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b'\x01' + left + right).digest()


class CompactRange:
    """Incremental tree builder: append leaves in order, read the root at any size.

    Holds one hash per set bit of the size (the perfect-subtree peaks), so a root can
    be taken after every append in O(log N) without rebuilding the tree.
    """

    __slots__ = ('_peaks', 'size')

    def __init__(self) -> None:
        self._peaks: list[tuple[int, bytes]] = []
        self.size = 0

    def append_leaf(self, leaf: bytes) -> None:
        height, digest = 0, leaf
        while self._peaks and self._peaks[-1][0] == height:
            _, left = self._peaks.pop()
            digest = node_hash(left, digest)
            height += 1
        self._peaks.append((height, digest))
        self.size += 1

    def append(self, entry_hash: str) -> None:
        self.append_leaf(leaf_hash(entry_hash))

    def root_bytes(self) -> bytes:
        if not self._peaks:
            return hashlib.sha256(b'').digest()
        digest = self._peaks[-1][1]
        for _, left in reversed(self._peaks[:-1]):
            digest = node_hash(left, digest)
        return digest

    def root(self) -> str:
        return self.root_bytes().hex()


def merkle_root(entry_hashes: Iterable[str]) -> str:
    tree = CompactRange()
    for entry_hash in entry_hashes:
        tree.append(entry_hash)
    return tree.root()


def _largest_power_of_two_below(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


# The root over leaves lo to hi - 1, for the ranges the paths below ask for.
SubtreeRoot = Callable[[int, int], bytes]


def _roots_over(entry_hashes: Sequence[str]) -> SubtreeRoot:
    """Every subtree's root, computed from the entry hashes."""
    leaves = [leaf_hash(item) for item in entry_hashes]

    def subtree_root(lo: int, hi: int) -> bytes:
        tree = CompactRange()
        for index in range(lo, hi):
            tree.append_leaf(leaves[index])
        return tree.root_bytes()

    return subtree_root


def inclusion_path(entry_hashes: Sequence[str], index: int) -> list[str]:
    """RFC 9162 section 2.1.3.1 PATH(m, D[n]) for leaf `index` (0-based), as hex strings."""
    size = len(entry_hashes)
    if not 0 <= index < size:
        raise IndexError('leaf index outside the tree')
    return inclusion_path_over(_roots_over(entry_hashes), size, index)


def inclusion_path_over(subtree_root: SubtreeRoot, size: int, index: int) -> list[str]:
    """inclusion_path() in a tree of `size` leaves whose subtree roots someone else has."""
    if not 0 <= index < size:
        raise IndexError('leaf index outside the tree')
    path: list[bytes] = []
    lo, hi = 0, size
    while hi - lo > 1:
        split = lo + _largest_power_of_two_below(hi - lo)
        if index < split:
            path.append(subtree_root(split, hi))
            hi = split
        else:
            path.append(subtree_root(lo, split))
            lo = split
    return [item.hex() for item in reversed(path)]


def root_from_inclusion_path(entry_hash: str, index: int, size: int,
                             path: Sequence[str]) -> str:
    """RFC 9162 section 2.1.3.2: recompute the root implied by an inclusion path.

    Raises ValueError for any structurally invalid proof (wrong length, bad index,
    malformed hashes), so a caller can never confuse "invalid" with "different root".
    """
    if not isinstance(index, int) or isinstance(index, bool) or not isinstance(size, int) \
            or isinstance(size, bool):
        raise ValueError('leaf index and tree size must be integers')
    if not 0 <= index < size:
        raise ValueError('leaf index outside the tree')
    if not isinstance(path, (list, tuple)) or len(path) > MAX_PATH_LENGTH:
        raise ValueError('inclusion path is malformed')
    fn, sn = index, size - 1
    digest = leaf_hash(entry_hash)
    for item in path:
        if not isinstance(item, str) or not _HEX64.match(item):
            raise ValueError('inclusion path element is malformed')
        sibling = bytes.fromhex(item)
        if sn == 0:
            raise ValueError('inclusion path is longer than the tree requires')
        if fn & 1 or fn == sn:
            digest = node_hash(sibling, digest)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            digest = node_hash(digest, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError('inclusion path is shorter than the tree requires')
    return digest.hex()


def verify_inclusion(entry_hash: str, index: int, size: int, path: Sequence[str],
                     root: str) -> bool:
    try:
        computed = root_from_inclusion_path(entry_hash, index, size, path)
    except ValueError:
        return False
    return isinstance(root, str) and computed == root


def consistency_path(entry_hashes: Sequence[str], first_size: int) -> list[str]:
    """RFC 9162 section 2.1.4.1 PROOF(m, D[n]): tree of `first_size` leaves -> the full tree.

    Empty when first_size is 0 (the empty tree is a prefix of every tree) or equals the
    full size (the roots must then be equal).
    """
    return consistency_path_over(_roots_over(entry_hashes), len(entry_hashes), first_size)


def consistency_path_over(subtree_root: SubtreeRoot, size: int, first_size: int) -> list[str]:
    """consistency_path() in a tree of `size` leaves whose subtree roots someone else has."""
    if not isinstance(first_size, int) or isinstance(first_size, bool) \
            or not 0 <= first_size <= size:
        raise ValueError('first tree size outside the tree')
    if first_size in (0, size):
        return []
    path: list[bytes] = []
    lo, hi, m, whole = 0, size, first_size, True
    # Iterative SUBPROOF: descend towards the boundary between old and new leaves,
    # collecting the sibling subtree at every level (emitted leaf-most first).
    while m != hi - lo:
        split = _largest_power_of_two_below(hi - lo)
        if m <= split:
            path.append(subtree_root(lo + split, hi))
            hi = lo + split
        else:
            path.append(subtree_root(lo, lo + split))
            lo, m, whole = lo + split, m - split, False
    if not whole:
        path.append(subtree_root(lo, hi))
    return [item.hex() for item in reversed(path)]


def roots_from_consistency_path(first_size: int, second_size: int, path: Sequence[str],
                                first_root: str) -> tuple[str, str]:
    """RFC 9162 section 2.1.4.2: the (first, second) roots implied by a consistency path.

    Raises ValueError for any structurally invalid proof. `first_root` is needed
    because the proof omits it when the first tree is a complete subtree of the second.
    """
    for value in (first_size, second_size):
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError('tree sizes must be integers')
    if not 0 < first_size < second_size:
        raise ValueError('consistency path needs 0 < first size < second size')
    if not isinstance(first_root, str) or not _HEX64.match(first_root):
        raise ValueError('first root is malformed')
    if not isinstance(path, (list, tuple)) or not path or len(path) > MAX_PATH_LENGTH:
        raise ValueError('consistency path is malformed')
    nodes: list[bytes] = []
    for item in path:
        if not isinstance(item, str) or not _HEX64.match(item):
            raise ValueError('consistency path element is malformed')
        nodes.append(bytes.fromhex(item))
    if first_size & (first_size - 1) == 0:
        nodes.insert(0, bytes.fromhex(first_root))
    fn, sn = first_size - 1, second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = nodes[0]
    for sibling in nodes[1:]:
        if sn == 0:
            raise ValueError('consistency path is longer than the trees require')
        if fn & 1 or fn == sn:
            fr = node_hash(sibling, fr)
            sr = node_hash(sibling, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError('consistency path is shorter than the trees require')
    return fr.hex(), sr.hex()


def verify_consistency(first_size: int, second_size: int, path: Sequence[str],
                       first_root: str, second_root: str) -> bool:
    """True only if the tree of `second_size` leaves extends the tree of `first_size` leaves."""
    if not isinstance(first_root, str) or not isinstance(second_root, str) \
            or not _HEX64.match(first_root) or not _HEX64.match(second_root):
        return False
    for value in (first_size, second_size):
        if not isinstance(value, int) or isinstance(value, bool):
            return False
    if not isinstance(path, (list, tuple)):
        return False
    if first_size == 0:
        return second_size >= 0 and not path and first_root == EMPTY_ROOT
    if first_size == second_size:
        return not path and first_root == second_root
    try:
        computed = roots_from_consistency_path(first_size, second_size, path, first_root)
    except ValueError:
        return False
    return computed == (first_root, second_root)
