"""Generate the log conformance vectors: bundles whose ``log`` and ``consistency`` sections are valid or broken
in one specific way each.

    python conformance/generate_log_vectors.py           # (re)write vectors/log.json
    python conformance/generate_log_vectors.py --check   # exit 1 if the file would change

Everything is deterministic (fixed keys, fixed times, fixed nonces), so the file is reproducible byte for byte.
The expectations are what the reference verifier (``actmark.core.verify_bundle``) reports; another implementation
conforms when it reaches the same ``ok``, ``order_verified``, ``log_consistency`` and per-checkpoint facts.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

from actmark.core import (build_checkpoint, build_entity, build_fact, build_profile, build_record, build_signature,
                          public_key_of, ref_of, verify_bundle)
from actmark.core.merkle import TreeReader, consistency_path, leaf_hash, node_hash

OUT = Path(__file__).parent / "vectors" / "log.json"
T0, T1, T2, T3 = "2026-12-01T00:00:00Z", "2026-12-01T00:05:00Z", "2026-12-01T00:10:00Z", "2026-12-01T00:15:00Z"


def key(label: str) -> tuple[str, str]:
    private = base64.b64encode(hashlib.sha256(f"actmark test vector key: {label}".encode()).digest()).decode()
    return private, public_key_of(private)


def nonce(label: str) -> str:
    return base64.b64encode(hashlib.sha256(label.encode()).digest()[:18]).decode()


class Log:
    """A log built in memory exactly as a node builds it: items in order, leaves over their ids."""

    def __init__(self) -> None:
        self.items: list[dict] = []
        self.nodes: dict[tuple[int, int], bytes] = {}

    def add(self, kind: str, data: dict, received_at: str) -> str:
        ref = ref_of(data)
        index = len(self.items)
        self.items.append({"kind": kind, "id": ref, "data": data, "received_at": received_at})
        level, h, i = 0, leaf_hash(ref), index
        self.nodes[(0, index)] = h
        while i & 1:
            h = node_hash(self.nodes[(level, i - 1)], h)
            i >>= 1
            level += 1
            self.nodes[(level, i)] = h
        return ref

    @property
    def reader(self) -> TreeReader:
        return TreeReader(lambda level, idx: self.nodes[(level, idx)])

    def root(self, size: int) -> str:
        return "sha256:" + self.reader.root(size).hex()

    def index(self, ref: str) -> int:
        return next(i for i, it in enumerate(self.items) if it["id"] == ref)


def build_world() -> tuple[Log, dict]:
    op_priv, op_pub = key("log operator")
    a_priv, a_pub = key("merchant A")
    log = Log()
    op_entity = build_entity(op_pub, entity_type="service", created_at=T0)
    op = ref_of(op_entity)
    log.add("object", op_entity, T0)
    log.add("proof", build_signature(op_entity, op, op_priv, created_at=T0), T0)
    entity = build_entity(a_pub, created_at=T0)
    a = ref_of(entity)
    log.add("object", entity, T0)
    log.add("proof", build_signature(entity, a, a_priv, created_at=T0), T0)
    profile = build_profile(a, "Merchant A", created_at=T0, nonce=nonce("profile"))
    log.add("object", profile, T0)
    log.add("proof", build_signature(profile, a, a_priv, created_at=T0), T0)
    disclose_profile = build_record("disclosed", "profile", ref_of(profile), a, payload={"audience": "public"},
                                    recorded_at=T0, nonce=nonce("disclose profile"))
    log.add("record", disclose_profile, T0)
    log.add("proof", build_signature(disclose_profile, a, a_priv, created_at=T0), T0)
    fact = build_fact(a, "Parcel 7 was delivered", created_at=T1, nonce=nonce("fact"))
    subject = log.add("object", fact, T1)
    sig = log.add("proof", build_signature(fact, a, a_priv, created_at=T1), T1)

    def checkpoint(previous: str | None, at: str) -> tuple[str, int]:
        size = len(log.items)
        cp = build_checkpoint(op, size, log.root(size), previous_ref=previous, created_at=at)
        ref = log.add("object", cp, at)
        log.add("proof", build_signature(cp, op, op_priv, created_at=at), at)
        return ref, size

    cp1, size1 = checkpoint(None, T1)
    later = build_fact(a, "Parcel 8 was delivered", created_at=T2, nonce=nonce("later fact"))
    later_ref = log.add("object", later, T2)
    log.add("proof", build_signature(later, a, a_priv, created_at=T2), T2)
    cp2, size2 = checkpoint(cp1, T2)
    late = build_fact(a, "Parcel 9 was delivered", created_at=T3, nonce=nonce("late fact"))
    late_ref = log.add("object", late, T3)
    log.add("proof", build_signature(late, a, a_priv, created_at=T3), T3)
    return log, {"op": op, "op_priv": op_priv, "a": a, "subject": subject, "sig": sig, "cp1": (cp1, size1),
                 "cp2": (cp2, size2), "later": later_ref, "late": late_ref, "profile": ref_of(profile)}


def bundle_for(log: Log, subject: str, checkpoints: list[tuple[str, int]], *, upto: int | None = None) -> dict:
    """What a node hands out: the items it holds (up to ``upto``), inclusion proofs under each checkpoint, and the
    consistency proof between consecutive checkpoint sizes."""
    items = log.items[:upto] if upto else list(log.items)
    out_log = []
    for cp_ref, size in checkpoints:
        covered = [it for it in items if log.index(it["id"]) < size]
        out_log.append({"checkpoint_ref": cp_ref, "tree_size": size, "root_hash": log.root(size),
                        "inclusion": {it["id"]: {"index": log.index(it["id"]),
                                                 "path": [h.hex() for h in log.reader.path(log.index(it["id"]), size)]}
                                      for it in covered}})
    sizes = sorted({s for _, s in checkpoints})
    consistency = [{"first": x, "second": y, "path": [h.hex() for h in consistency_path(log.reader, x, y)]}
                   for x, y in zip(sizes, sizes[1:])]
    out = {"bundle_version": "1", "subject": subject, "items": copy.deepcopy(items), "timestamps": {}, "log": out_log}
    if consistency:
        out["consistency"] = consistency
    return out


def expect_of(bundle: dict) -> dict:
    rep = verify_bundle(bundle)
    return {"ok": rep["ok"], "order_verified": rep.get("order_verified"), "log_consistency": rep.get("log_consistency"),
            "log": [{k: e[k] for k in ("checkpoint_ref", "tree_size", "signed_by_issuer", "items_proven", "covers_subject")}
                    for e in rep.get("log", [])],
            "problems": len(rep["problems"])}


def flip(hex_digest: str) -> str:
    return ("0" if hex_digest[0] != "0" else "1") + hex_digest[1:]


def build() -> dict:
    log, w = build_world()
    subject, cp1, cp2 = w["subject"], w["cp1"], w["cp2"]
    both = [cp1, cp2]
    cases: list[tuple[str, str, dict]] = []

    def case(name: str, note: str, bundle: dict) -> None:
        cases.append((name, note, bundle))

    full = bundle_for(log, subject, both)
    case("two checkpoints, consistent", "everything proven: inclusion under both checkpoints and the log only grew", full)
    case("one checkpoint", "no consistency to check with a single checkpoint", bundle_for(log, subject, [cp2]))
    case("subject newer than the last checkpoint",
         "authentic and signed, but its place in the log is not proven yet",
         bundle_for(log, w["late"], [cp2]))
    b = copy.deepcopy(full)
    b["log"][1]["inclusion"][subject]["path"][0] = flip(b["log"][1]["inclusion"][subject]["path"][0])
    case("inclusion path altered", "one hash of the subject's inclusion path changed", b)
    b = copy.deepcopy(full)
    b["log"][1]["inclusion"][subject]["index"] += 1
    case("inclusion index altered", "the subject claims another position", b)
    b = copy.deepcopy(full)
    b["items"] = [it for it in b["items"] if it["id"] != cp2[0]]
    case("checkpoint missing from the bundle", "a log entry names a checkpoint the bundle does not carry", b)
    b = copy.deepcopy(full)
    b["consistency"][0]["path"][0] = flip(b["consistency"][0]["path"][0])
    case("consistency proof altered", "the later checkpoint can not be shown to extend the earlier one", b)
    b = copy.deepcopy(full)
    del b["consistency"]
    case("consistency proof not provided", "two sizes, no proof between them: reported, not an error", b)
    # a fork: a second checkpoint of the same size with another root, signed by the same operator
    forged = build_checkpoint(w["op"], cp2[1], "sha256:" + hashlib.sha256(b"another history").hexdigest(), created_at=T2)
    b = copy.deepcopy(full)
    b["items"] += [{"kind": "object", "id": ref_of(forged), "data": forged, "received_at": T2},
                   {"kind": "proof", "id": ref_of(sig := build_signature(forged, w["op"], w["op_priv"], created_at=T2)),
                    "data": sig, "received_at": T2}]
    b["log"].append({"checkpoint_ref": ref_of(forged), "tree_size": cp2[1], "root_hash": forged["content"]["root_hash"],
                     "inclusion": {}})
    case("two checkpoints of the same size with different roots", "the operator showed two histories: a fork", b)
    b = copy.deepcopy(full)
    i, j = next(k for k, it in enumerate(b["items"]) if it["id"] == subject), next(k for k, it in enumerate(b["items"]) if it["id"] == w["sig"])
    b["items"][i], b["items"][j] = b["items"][j], b["items"][i]
    case("items reordered against the log", "the bundle's order contradicts the order proven by the checkpoint", b)
    b = copy.deepcopy(full)
    b["log"][1]["inclusion"]["sha256:" + "ab" * 32] = b["log"][1]["inclusion"][subject]
    case("inclusion proof for an item not in the bundle", "a proof about something the reader can not see is not counted", b)
    b = copy.deepcopy(full)
    gone = {it["id"] for it in b["items"] if it["kind"] == "proof" and it["data"].get("target_ref") in (cp1[0], cp2[0])}
    b["items"] = [it for it in b["items"] if it["id"] not in gone]
    for entry in b["log"]:
        entry["inclusion"] = {k: v for k, v in entry["inclusion"].items() if k not in gone}
    case("checkpoints without the operator's signature",
         "the checkpoints are not signed; the report says so (signed_by_issuer false) and names no operator", b)
    b = copy.deepcopy(full)
    b["bundle_version"] = "2"
    case("unsupported bundle version", "a verifier refuses formats it does not know", b)

    return {"description": "ActMark log conformance vectors: inclusion, checkpoints, consistency and order. "
                           "Regenerate with conformance/generate_log_vectors.py.",
            "operator_ref": w["op"],
            "cases": [{"name": n, "note": note, "bundle": bnd, "expect": expect_of(bnd)} for n, note, bnd in cases]}


if __name__ == "__main__":
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("log vectors unchanged" if same else "log vectors would change")
        sys.exit(0 if same else 1)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(text)} bytes)")
