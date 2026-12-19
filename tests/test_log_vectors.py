"""The log conformance vectors: reproducible, and the reference verifier still reaches what they record."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from actmark.core import verify_bundle

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "conformance" / "vectors" / "log.json"


def test_the_log_vectors_are_reproducible():
    run = subprocess.run([sys.executable, str(ROOT / "conformance" / "generate_log_vectors.py"), "--check"],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_the_reference_verifier_matches_every_log_vector():
    for case in json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]:
        rep = verify_bundle(case["bundle"])
        want = case["expect"]
        assert rep["ok"] == want["ok"], case["name"]
        assert rep.get("order_verified") == want["order_verified"], case["name"]
        assert rep.get("log_consistency") == want["log_consistency"], case["name"]
        assert len(rep["problems"]) == want["problems"], case["name"]


def test_an_unsigned_checkpoint_does_not_prove_order():
    case = next(c for c in json.loads(VECTORS.read_text(encoding="utf-8"))["cases"] if "without the operator" in c["name"])
    rep = verify_bundle(case["bundle"])
    assert rep["ok"], "the content is still authentic and signed"
    assert rep["order_verified"] is False, "anyone can build a tree; only the operator's signature makes it the log"
    assert not any(entry["signed_by_issuer"] for entry in rep["log"])
