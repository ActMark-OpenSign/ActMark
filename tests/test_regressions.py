"""Regression tests across the verifier, the SDK, the node and its policy."""
from pathlib import Path
import json
import os
from unittest.mock import patch

import pytest
from actmark.core import generate_keypair, verify_bundle
from actmark.core.policy import LogPolicy
from actmark.node import Store, LogNode, Erased, Rejected
from actmark.sdk import Client, Identity

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def example():
    store = Store(":memory:")
    try:
        node = LogNode(store, generate_keypair()[0])
        client = Client(node)
        yield node, client, client.register("Example")
    finally:
        store.close()


def test_conflict_is_independent_of_other_log_sizes():
    cases = json.loads((ROOT / "conformance/vectors/log.json").read_text(encoding="utf-8"))["cases"]
    sample = next(c for c in cases if c["name"] == "two checkpoints of the same size with different roots")
    full = sample["bundle"]
    assert verify_bundle(full)["log_consistency"] == "failed"
    sizes = [entry["tree_size"] for entry in full["log"]]
    paired = [entry for entry in full["log"] if sizes.count(entry["tree_size"]) > 1]
    assert len(paired) == 2, "fixture changed"
    report = verify_bundle(dict(full, log=paired, consistency=[]))
    assert report["log_consistency"] == "failed"
    assert report["verdict"] == "failed"
    assert report["ok"] is False


def test_summary_does_not_contradict_signature():
    cases = json.loads((ROOT / "conformance/vectors/checks.json").read_text(encoding="utf-8"))["cases"]
    sample = next(c for c in cases if c["name"] == "checkpointed: the whole key history")
    report = verify_bundle(sample["bundle"])
    assert report["verdict"] == "failed"
    assert "the signature is valid" not in " ".join(report["summary"]).lower()


def test_second_backup_is_usable_or_explicitly_refused(example):
    node, client, user = example
    first = client.add_backup_key(user)
    client.attest(first, "first backup")
    try:
        second = client.add_backup_key(user)
    except (ValueError, Rejected) as error:
        assert str(error).strip()
    else:
        client.attest(second, "second backup")
    client.attest(first, "first backup still works")


def test_erase_after_rotation(example):
    node, client, user = example
    original = user.profile_ref
    current = client.rotate_key(user, "second")
    assert client.erase_profile(current) is not None
    with pytest.raises(Erased):
        node.get(original)


def test_resign_after_invitation_in_one_second(example):
    node, client, user = example
    reviewer = client.register("Reviewer")
    claim = client.attest(user, "Review")["id"]
    with patch("actmark.sdk.client.now_utc", return_value="2026-12-17T11:05:00Z"):
        client.cosign(reviewer, claim)
        client.name_signers(user, claim, [reviewer.entity_ref])
        client.cosign(reviewer, claim)
    result = node.verify(claim)["checks"]["co_signers"]
    assert reviewer.entity_ref in result["signers"]
    assert reviewer.entity_ref not in result["invited"]


def test_sealed_version_chain(example):
    node, client, user = example
    first = client.seal(user, "one", "claim")
    second = client.seal(user, "two", "claim", supersedes=first)
    for ref in (first, second):
        assert node.versions(ref)["count"] == 2


def test_boolean_policy_is_not_truthy_text():
    try:
        policy = LogPolicy.from_mapping({"allow_version_branches": "false"})
    except (TypeError, ValueError):
        return
    assert policy.allow_version_branches is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission check")
def test_identity_save_preserves_privacy(tmp_path):
    user = Identity("DEMO", "Example", "key-1", "DUMMY_NOT_A_KEY")
    path = tmp_path / "empty.json"
    path.touch(mode=0o600)
    path.chmod(0o644)
    try:
        user.save(path)
    except (FileExistsError, PermissionError):
        assert not path.read_bytes()
        return
    assert path.stat().st_mode & 0o077 == 0


def test_baseline_claim_version_chain(example):
    node, client, user = example
    old = client.attest(user, "one")["id"]
    new = client.revise(user, old, "two")["id"]
    assert node.versions(old)["count"] == node.versions(new)["count"] == 2


def test_baseline_checkpoint_changes_order_status(example):
    node, client, user = example
    ref = client.attest(user, "test")["id"]
    assert node.verify(ref)["checks"]["order"]["status"] == "insufficient"
    node.make_checkpoint()
    assert node.verify(ref)["checks"]["order"]["status"] == "passed"
