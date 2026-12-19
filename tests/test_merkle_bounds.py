"""The reference agrees with its own large-size Merkle vectors; the TypeScript test checks the same file."""
import json
import subprocess
import sys
from pathlib import Path

from actmark.core.merkle import root_from_path, verify_consistency

ROOT = Path(__file__).resolve().parents[1]
V = json.loads((ROOT / "conformance/vectors/merkle_bounds.json").read_text(encoding="utf-8"))


def test_the_reference_agrees_with_its_large_size_vectors():
    for c in V["inclusion"]:
        root = root_from_path(bytes.fromhex(c["leaf_hash"]), c["index"], c["tree_size"], [bytes.fromhex(p) for p in c["path"]])
        assert root.hex() == c["root_hash"]
    for c in V["consistency"]:
        assert verify_consistency(c["first"], c["second"], bytes.fromhex(c["first_root"]), bytes.fromhex(c["second_root"]),
                                  [bytes.fromhex(p) for p in c["path"]])


def test_the_vectors_are_reproducible():
    run = subprocess.run([sys.executable, str(ROOT / "conformance/generate_merkle_bounds.py"), "--check"],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout
