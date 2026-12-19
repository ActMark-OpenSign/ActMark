"""Generate the check vectors: bundles and the answer the reference verifier gives to each question.

    python conformance/generate_check_vectors.py           # (re)write vectors/checks.json
    python conformance/generate_check_vectors.py --check   # exit 1 if the file would change

``expect.checks`` holds the status of every question the reference answers for the bundle (passed, failed,
insufficient), and ``expect.verdict`` their sum. Another verifier conforms when, for each question, it gives the
same status, or says "unsupported" where the reference did not say "failed"; when it never says "passed" where the
reference did not; and when it never calls the subject public where the reference does not (``expect.public``).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from actmark.core import build_entity, build_fact, build_record, build_signature, ref_of, verify_bundle

from actmark.core import build_checkpoint

from generate_log_vectors import T0, T1, T2, T3, Log, build as build_log, bundle_for, key, nonce

OUT = Path(__file__).parent / "vectors" / "checks.json"


def item(kind: str, data: dict, at: str) -> dict:
    return {"kind": kind, "id": ref_of(data), "data": data, "received_at": at}


def party(label: str) -> tuple[str, str, list[dict]]:
    private, public = key(label)
    entity = build_entity(public, created_at=T0)
    ref = ref_of(entity)
    return ref, private, [item("object", entity, T0), item("proof", build_signature(entity, ref, private, created_at=T0), T0)]


def signed(kind: str, data: dict, signers: list[tuple[str, str]], at: str) -> list[dict]:
    return [item(kind, data, at)] + [item("proof", build_signature(data, ref, priv, created_at=at), at) for ref, priv in signers]


def own_cases() -> list[tuple[str, str, dict, dict]]:
    cases = []
    me, me_priv, me_items = party("signer whose key was revoked")
    revoke = build_record("key_revoked", "entity", me, me, payload={"key_id": "key-1"}, recorded_at=T1, nonce=nonce("revoke"))
    fact = build_fact(me, "signed after the revocation", created_at=T2, nonce=nonce("after revocation"))
    late = signed("object", fact, [(me, me_priv)], T2)
    full = me_items + signed("record", revoke, [(me, me_priv)], T1) + late
    cases.append(("a signature made with a revoked key", "the bundle shows the revocation: the signature does not count",
                  {"bundle_version": "1", "subject": ref_of(fact), "timestamps": {}, "items": full}, {}))
    cases.append(("the revocation left out", "the same signature, the revocation not shown: the signature verifies, the "
                  "key's authorization is insufficient",
                  {"bundle_version": "1", "subject": ref_of(fact), "timestamps": {}, "items": me_items + late}, {}))

    cases += key_history_cases()

    owner, owner_priv, owner_items = party("owner with a co-signer")
    co, co_priv, co_items = party("named co-signer")
    contract = build_fact(owner, "a contract", created_at=T1, nonce=nonce("contract"))
    named = build_record("signers_named", "claim", ref_of(contract), owner, payload={"signers": [co]}, recorded_at=T1,
                         nonce=nonce("named"))
    alone = build_record("disclosed", "claim", ref_of(contract), owner, payload={"audience": "public"}, recorded_at=T2,
                         nonce=nonce("owner alone"))
    items = (owner_items + co_items + signed("object", contract, [(owner, owner_priv), (co, co_priv)], T1)
             + signed("record", named, [(owner, owner_priv)], T1) + signed("record", alone, [(owner, owner_priv)], T2))
    cases.append(("opened up by the owner alone", "a named co-signer signed and did not agree: the subject stays private",
                  {"bundle_version": "1", "subject": ref_of(contract), "timestamps": {}, "items": items}, {}))
    return cases


def key_history_cases() -> list[tuple[str, str, dict, dict]]:
    """One log: a key registered, revoked, then a signature made with it anyway, all under a checkpoint the operator
    signed. An honest log refuses that signature; these cases are the operator that did not. Shown with the
    revocation, the key's authorization fails; with the revocation (and its proofs) left out, the signature and its
    place still check, and the authorization is insufficient, since a checkpoint proves where the items shown sit,
    not that nothing was left out."""
    op_priv, op_pub = key("log operator that skips the key rule")
    me_priv, me_pub = key("signer revoked inside a checkpointed log")
    log = Log()
    op_entity = build_entity(op_pub, entity_type="service", created_at=T0)
    op = log.add("object", op_entity, T0)
    log.add("proof", build_signature(op_entity, op, op_priv, created_at=T0), T0)
    me_entity = build_entity(me_pub, created_at=T0)
    me = log.add("object", me_entity, T0)
    log.add("proof", build_signature(me_entity, me, me_priv, created_at=T0), T0)
    revoke = build_record("key_revoked", "entity", me, me, payload={"key_id": "key-1"}, recorded_at=T1,
                          nonce=nonce("revoke in a checkpointed log"))
    revoke_ref = log.add("record", revoke, T1)
    revoke_sig = log.add("proof", build_signature(revoke, me, me_priv, created_at=T1), T1)
    fact = build_fact(me, "signed after the revocation, logged anyway", created_at=T2, nonce=nonce("logged anyway"))
    subject = log.add("object", fact, T2)
    log.add("proof", build_signature(fact, me, me_priv, created_at=T2), T2)
    size = len(log.items)
    cp = build_checkpoint(op, size, log.root(size), created_at=T3)
    cp_ref = log.add("object", cp, T3)
    log.add("proof", build_signature(cp, op, op_priv, created_at=T3), T3)
    full = bundle_for(log, subject, [(cp_ref, size)])
    gone = {revoke_ref, revoke_sig}
    left_out = bundle_for(log, subject, [(cp_ref, size)])
    left_out["items"] = [it for it in left_out["items"] if it["id"] not in gone]
    left_out["log"][0]["inclusion"] = {k: v for k, v in left_out["log"][0]["inclusion"].items() if k not in gone}
    return [
        ("checkpointed: the whole key history", "a signed checkpoint covers the revocation and the later signature: "
         "the key's authorization fails", full, {}),
        ("checkpointed: the revocation left out", "the same log and checkpoint, the revocation not shown: signature and "
         "place check, the key's authorization is insufficient", left_out, {}),
        ("checkpointed: the revocation left out, operator relied on for key histories", "the reader names this operator "
         "in key_history_operators: the authorization passes, resting on that operator (who here broke the rule)",
         left_out, {"key_history_operators": [op]}),
    ]


def expect_of(bundle: dict, trust: dict) -> dict:
    rep = verify_bundle(bundle, trust=trust or None)
    out = {"verdict": rep["verdict"], "checks": {k: v["status"] for k, v in rep["checks"].items()}}
    level = (rep.get("visibility") or {}).get("level") or (rep.get("state") or {}).get("disclosure")
    if level is not None:
        out["public"] = level == "public"
    return out


def build() -> dict:
    log = build_log()
    cases = [(c["name"], c["note"], c["bundle"], {}) for c in log["cases"]]
    first = log["cases"][0]
    cases.append(("an operator the reader does not trust", "the same bundle as the first case; the reader named another "
                  "log operator, so the order and the key's authorization are not taken from this one",
                  first["bundle"], {"log_operators": ["sha256:" + "ab" * 32]}))
    # the fork with only the two checkpoints of the same size, no other size beside them
    fork = next(c for c in log["cases"] if c["name"] == "two checkpoints of the same size with different roots")["bundle"]
    sizes = [e["tree_size"] for e in fork["log"]]
    cases.append(("a fork alone: two checkpoints of one size, nothing else", "the conflicting pair of the fork case "
                  "without the third checkpoint: the fork is still reported, and the bundle fails",
                  {**fork, "log": [e for e in fork["log"] if sizes.count(e["tree_size"]) > 1], "consistency": []}, {}))
    step1 = json.loads((Path(__file__).parent / "vectors" / "step1.json").read_text(encoding="utf-8"))
    cases += [(f"step1: {b['name']}", "a bundle of the step 1 vectors", b["bundle"], {}) for b in step1["bundles"]]
    cases += own_cases()
    return {"description": "ActMark check vectors: each question a verification answers, with the reference's answer. "
                           "Regenerate with conformance/generate_check_vectors.py.",
            "cases": [{"name": n, "note": note, "bundle": b, **({"trust": t} if t else {}), "expect": expect_of(b, t)}
                      for n, note, b, t in cases]}


if __name__ == "__main__":
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        same = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("check vectors unchanged" if same else "check vectors would change")
        sys.exit(0 if same else 1)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({len(text)} bytes)")
