"""Check the conformance vectors against this implementation.

    python conformance/check_vectors.py            # exit 1 if anything in vectors/step1.json no longer holds
    python conformance/check_vectors.py --write    # rewrite the expected reports (never the inputs)

The inputs in the file (values, identifiers, keys, signatures, objects, bundles, Merkle data) are frozen: they were
produced once and must keep verifying forever. Only the ``expect`` of a bundle may gain fields, with ``--write``.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from actmark.core import canonicalize, make_item, parse_strict, ref_of, verify_bundle, verify_ref
from actmark.core.canonical import CanonicalizationError
from actmark.core.merkle import leaf_hash, root_from_path, verify_consistency
from actmark.core.signing import check_webauthn

OUT = Path(__file__).parent / "vectors" / "step1.json"


def expect_of(bundle: dict) -> dict:
    rep = verify_bundle(bundle)
    out = {k: rep.get(k) for k in ("ok", "integrity", "signed_by_issuer", "state", "issuer_name")}
    if "withheld" in rep:
        out["withheld"] = rep["withheld"]
    return out


def problems(doc: dict) -> list[str]:
    out = []
    for c in doc["canonical"]:
        if canonicalize(c["value"]).decode() != c["canonical"] or ref_of(c["value"]) != c["id"]:
            out.append(f"canonical: {c['name']}")
    for r in doc["rejected_values"]:
        try:
            canonicalize(parse_strict(r["json"]))
            out.append(f"not rejected: {r['name']}")
        except CanonicalizationError:
            pass
    for s in doc["signatures"]:
        if verify_ref(s["public_key"], s["target_ref"], s["signature"]) is not s["valid"]:
            out.append(f"signature: {s['name']}")
    for o in doc["objects"]:
        if make_item(o["kind"], o["data"]).id != o["id"]:
            out.append(f"object: {o['name']}")
    leaves = [leaf_hash(ref) for ref in doc["merkle"]["leaves"]]
    for p in doc["merkle"]["proofs"]:
        got = root_from_path(leaves[p["index"]], p["index"], p["tree_size"], [bytes.fromhex(h) for h in p["path"]])
        if got is None or got.hex() != doc["merkle"]["roots"][str(p["tree_size"])]:
            out.append(f"merkle proof {p['index']}/{p['tree_size']}")
    for p in doc["merkle_consistency"]["proofs"]:
        root = lambda n: bytes.fromhex(doc["merkle"]["roots"][str(n)])  # noqa: E731
        if verify_consistency(p["first"], p["second"], root(p["first"]), root(p["second"]),
                              [bytes.fromhex(h) for h in p["path"]]) is not p["valid"]:
            out.append(f"consistency {p['first']}->{p['second']}")
    for s in doc["device"]["es256_signatures"]:
        if verify_ref(s["public_key"], s["target_ref"], s["signature"], "ES256") is not s["valid"]:
            out.append(f"ES256: {s['name']}")
    for w in doc["device"]["webauthn"]:
        if check_webauthn(w["public_key"], "ES256", w["target_ref"], w["proof"])[0] is not w["valid"]:
            out.append(f"webauthn: {w['name']}")
    for b in doc["bundles"]:
        for entry in b["bundle"]["items"]:
            if ref_of(entry["data"]) != entry["id"] and "changed after signing" not in b["name"]:
                out.append(f"bundle item id: {b['name']}")
        if expect_of(b["bundle"]) != b["expect"]:
            out.append(f"bundle: {b['name']}")
    return out


if __name__ == "__main__":
    doc = json.loads(OUT.read_text(encoding="utf-8"))
    if "--write" in sys.argv:
        for b in doc["bundles"]:
            b["expect"] = expect_of(b["bundle"])
        OUT.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    found = problems(doc)
    print("\n".join(found) or "vectors hold")
    sys.exit(1 if found else 0)
