"""Merkle proofs at log sizes past 2^31 and 2^32, so that every implementation computes them with
exact integers. The paths are synthetic (no tree of billions of items is built): any path of the right length gives
a root, and the reference says which.

  python conformance/generate_merkle_bounds.py          write conformance/vectors/merkle_bounds.json
  python conformance/generate_merkle_bounds.py --check  fail if the file would change
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from actmark.core.merkle import node_hash, root_from_path, verify_consistency

OUT = Path(__file__).parent / "vectors" / "merkle_bounds.json"
SIZES = [2**31 - 1, 2**31, 2**31 + 1, 2**32 - 1, 2**32, 2**32 + 5, 2**40 + 3, 2**53 - 1]


def h(*parts: object) -> bytes:
    return hashlib.sha256(json.dumps(parts).encode()).digest()


def inclusion(size: int, index: int) -> dict:
    leaf = h("leaf", size, index)
    for n in range(1, 64):
        path = [h("node", size, index, i) for i in range(n)]
        root = root_from_path(leaf, index, size, path)
        if root is not None:
            return {"tree_size": size, "index": index, "leaf_hash": leaf.hex(), "path": [p.hex() for p in path],
                    "root_hash": root.hex()}
    raise ValueError("no path length fits")


def consistency(first: int, second: int) -> dict:
    """The two roots a path gives (RFC 9162 2.1.4.2), so that the proof is valid by construction."""
    first_root = h("first", first, second)
    for n in range(1, 66):
        path = [h("c", first, second, i) for i in range(n)]
        nodes = ([first_root] + path) if first & (first - 1) == 0 else list(path)
        fn, sn = first - 1, second - 1
        while fn & 1:
            fn, sn = fn >> 1, sn >> 1
        fr = sr = nodes[0]
        ok = True
        for c in nodes[1:]:
            if sn == 0:
                ok = False
                break
            if fn & 1 or fn == sn:
                fr, sr = node_hash(c, fr), node_hash(c, sr)
                if not fn & 1:
                    while fn and not fn & 1:
                        fn, sn = fn >> 1, sn >> 1
            else:
                sr = node_hash(sr, c)
            fn, sn = fn >> 1, sn >> 1
        if not ok or sn != 0:
            continue
        a = first_root if first & (first - 1) == 0 else fr
        if verify_consistency(first, second, a, sr, path):
            return {"first": first, "second": second, "first_root": a.hex(), "second_root": sr.hex(),
                    "path": [p.hex() for p in path]}
    raise ValueError("no path length fits")


def build() -> dict:
    inc = [inclusion(s, i) for s in SIZES for i in sorted({0, s // 2 + 1, s - 1}) if i < s]
    con = [consistency(a, b) for a, b in [(2**31, 2**32), (2**31 + 1, 2**32 + 5), (2**32 - 1, 2**32),
                                          (2**32, 2**40 + 3), (3, 2**32 + 5), (2**40 + 3, 2**53 - 1)]]
    return {"description": "Merkle inclusion and consistency proofs at sizes past 2^31 and 2^32, from the reference. "
                           "Regenerate with conformance/generate_merkle_bounds.py.", "inclusion": inc, "consistency": con}


if __name__ == "__main__":
    text = json.dumps(build(), indent=1) + "\n"
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("merkle bound vectors unchanged" if same else "merkle bound vectors would change")
        sys.exit(0 if same else 1)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
