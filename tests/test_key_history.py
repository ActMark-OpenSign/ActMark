"""A checkpoint does not make a key's history complete.

One log, one signed checkpoint: a key registered, then revoked, then used anyway, and the operator logged the
signature (an honest log refuses it). With the whole history the key's authorization fails. With the revocation and
its proofs left out, every remaining inclusion proof still holds: the signature and its place check, and the
authorization is insufficient, unless the reader says it relies on this operator for key histories."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "conformance"))

from generate_check_vectors import key_history_cases  # noqa: E402

from actmark.core import ref_of, verify_bundle  # noqa: E402

CASES = {name: (bundle, trust) for name, _, bundle, trust in key_history_cases()}


def run(name):
    bundle, trust = CASES[name]
    report = verify_bundle(bundle, trust=trust or None)
    return report, {k: v["status"] for k, v in report["checks"].items()}


def test_both_bundles_carry_a_signed_checkpoint_and_inclusion_proofs():
    for name in ("checkpointed: the whole key history", "checkpointed: the revocation left out"):
        report, checks = run(name)
        assert checks["order"] == "passed", name
        assert report["log"][0]["signed_by_issuer"] and report["log"][0]["covers_subject"], name
        assert report["order_verified"], name


def test_the_whole_history_fails_the_authorization():
    report, checks = run("checkpointed: the whole key history")
    assert checks["key_authorization"] == "failed"
    assert "revoked before this signature" in report["checks"]["key_authorization"]["why"]
    assert report["verdict"] == "failed"


def test_the_revocation_left_out_is_insufficient_not_passed():
    report, checks = run("checkpointed: the revocation left out")
    assert checks["integrity"] == checks["signature"] == checks["order"] == checks["bundle"] == "passed"
    assert checks["key_authorization"] == "insufficient"
    assert report["checks"]["key_authorization"]["by_bundle"] == "valid"
    assert report["verdict"] == "insufficient"
    assert "can not show that no revocation was left out" in " ".join(report["summary"])


def test_relying_on_the_operator_is_a_stated_premise():
    report, checks = run("checkpointed: the revocation left out, operator relied on for key histories")
    assert checks["key_authorization"] == "passed"
    assert report["checks"]["key_authorization"]["rests_on"] == CASES[
        "checkpointed: the revocation left out, operator relied on for key histories"][1]["key_history_operators"]


def test_a_signature_made_with_a_revoked_key_is_told_apart_from_a_forgery():
    """Say whether the signature matched a key that was no longer valid, or never matched."""
    import copy
    report, checks = run("checkpointed: the whole key history")
    sig = report["checks"]["signature"]
    assert sig["status"] == "failed" and sig["matches_key"] is True and sig["key_revoked"] is True
    assert sig["why"].startswith("the signature matches the issuer's key, but that key had been revoked")
    bundle, _ = CASES["checkpointed: the whole key history"]
    forged = copy.deepcopy(bundle)
    subject = forged["subject"]
    for it in forged["items"]:
        if it["kind"] == "proof" and it["data"].get("target_ref") == subject:
            value = it["data"]["proof_value"]
            it["data"]["proof_value"] = ("A" if value[0] != "A" else "B") + value[1:]
            it["id"] = ref_of(it["data"])
    sig = verify_bundle(forged)["checks"]["signature"]
    assert sig["status"] == "failed" and sig["matches_key"] is False


def test_every_insufficient_answer_says_what_is_missing_and_how_to_supply_it():
    report, checks = run("checkpointed: the revocation left out")
    for name, check in report["checks"].items():
        if check["status"] == "insufficient":
            assert check["missing"] and check["remedy"], name
    assert "key_history_operators" in report["checks"]["key_authorization"]["remedy"]
    assert "time_authorities" in report["checks"]["time"]["remedy"] or "next checkpoint" in report["checks"]["time"]["remedy"]
