"""Merkle tree of the append-only log (RFC 6962 / RFC 9162 hashing).

Every accepted item is a leaf, in the order it was accepted. A checkpoint
commits to the first ``tree_size`` leaves with one root hash. An inclusion
proof shows that an item sits at a given position under that root, so the
position of an item in the log, and therefore the order of events, can be
verified without trusting the operator.
"""
from __future__ import annotations

import hashlib
from typing import Callable, Sequence

from .ids import ref_digest


def leaf_hash(item_ref: str) -> bytes:
    return hashlib.sha256(b"\x00" + ref_digest(item_ref)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    return 1 << ((n - 1).bit_length() - 1)


def root_from_path(leaf: bytes, index: int, tree_size: int, path: Sequence[bytes]) -> bytes | None:
    """Recompute the root from an inclusion proof (RFC 9162 section 2.1.3.2). None if the proof is malformed."""
    if index < 0 or index >= tree_size:
        return None
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_consistency(first_size: int, second_size: int, first_root: bytes, second_root: bytes,
                       path: Sequence[bytes]) -> bool:
    """Is the log of ``second_size`` items an extension of the log of ``first_size`` items? (RFC 9162 section 2.1.4.2)

    True only if the first ``first_size`` leaves under ``second_root`` are exactly the leaves under
    ``first_root``: nothing earlier was changed, removed or reordered.
    """
    if not 0 < first_size <= second_size:
        return False
    if first_size == second_size:
        return not path and first_root == second_root
    path = list(path)
    if first_size & (first_size - 1) == 0:
        path = [first_root] + path
    if not path:
        return False
    fn, sn = first_size - 1, second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


class TreeReader:
    """Computes roots and inclusion proofs from stored hashes of complete subtrees.

    ``node(level, index)`` must return the hash of the complete subtree that
    covers leaves ``[index << level, (index + 1) << level)``.
    """

    def __init__(self, node: Callable[[int, int], bytes]) -> None:
        self._node = node

    def subtree(self, start: int, size: int) -> bytes:
        if size & (size - 1) == 0 and start % size == 0:
            return self._node(size.bit_length() - 1, start // size)
        k = _split(size)
        return node_hash(self.subtree(start, k), self.subtree(start + k, size - k))

    def root(self, tree_size: int) -> bytes:
        if tree_size <= 0:
            raise ValueError("empty tree has no root")
        return self.subtree(0, tree_size)

    def path(self, index: int, tree_size: int) -> list[bytes]:
        if not 0 <= index < tree_size:
            raise ValueError("leaf index outside the tree")

        def walk(m: int, start: int, n: int) -> list[bytes]:
            if n == 1:
                return []
            k = _split(n)
            if m < k:
                return walk(m, start, k) + [self.subtree(start + k, n - k)]
            return walk(m - k, start + k, n - k) + [self.subtree(start, k)]

        return walk(index, 0, tree_size)


def consistency_path(reader: TreeReader, first_size: int, second_size: int) -> list[bytes]:
    """Proof that the tree of ``second_size`` leaves extends the tree of ``first_size`` leaves (RFC 9162 section 2.1.4.1)."""
    if not 0 < first_size <= second_size:
        raise ValueError("need 0 < first_size <= second_size")

    def sub(m: int, start: int, n: int, whole: bool) -> list[bytes]:
        if m == n:
            return [] if whole else [reader.subtree(start, n)]
        k = _split(n)
        if m <= k:
            return sub(m, start, k, whole) + [reader.subtree(start + k, n - k)]
        return sub(m - k, start + k, n - k, False) + [reader.subtree(start, k)]

    return sub(first_size, 0, second_size, True)


def new_nodes(index: int, leaf: bytes, node: Callable[[int, int], bytes]) -> list[tuple[int, int, bytes]]:
    """Nodes to store when appending the leaf at ``index``: the leaf and every subtree it completes."""
    out = [(0, index, leaf)]
    level, h = 0, leaf
    while index & 1:
        h = node_hash(node(level, index - 1), h)
        index >>= 1
        level += 1
        out.append((level, index, h))
    return out
