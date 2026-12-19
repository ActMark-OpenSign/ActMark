"""Key changes that are interrupted part-way, identity files, published histories and versions of withheld
content. Offline: generated identities, temporary databases."""
import inspect
import json
from unittest.mock import patch

import pytest
from actmark.core import generate_keypair
from actmark.node import LogNode, Store
from actmark.sdk import Client, Identity, KeyChangeInterrupted, check_published


@pytest.fixture
def local():
    store = Store(":memory:")
    try:
        node = LogNode(store, generate_keypair()[0])
        client = Client(node)
        yield node, client, client.register("Example")
    finally:
        store.close()


def after_commit(client):
    submit = client._submit

    def submit_then_lose_reply(items):
        submit(items)
        raise TimeoutError("local simulation: committed but reply lost")

    return patch.object(client, "_submit", side_effect=submit_then_lose_reply)


def test_rotate_with_lost_response(local, tmp_path):
    """Allow early refusal or a recoverable file. Adapt if a different resume API is chosen."""
    _, client, owner = local
    path = tmp_path / "next.json"
    opts = {"save_to": str(path)} if "save_to" in inspect.signature(client.rotate_key).parameters else {}
    with after_commit(client):
        try:
            recovered = client.rotate_key(owner, "next", **opts)
        except (TimeoutError, ValueError):
            recovered = None
    if recovered is not None:
        client.attest(recovered, "new key works")
        return
    state = client.keys(owner.entity_ref)
    if state[owner.key_id]["active"]:
        client.attest(owner, "old key still works")
        return
    assert path.exists(), "old key revoked, but no usable replacement returned or persisted"
    client.attest(Identity.load(str(path)), "recovered key works")


def test_control_saved_recovery_resumes(local, tmp_path):
    _, client, owner = local
    backup = client.add_backup_key(owner)
    path = str(tmp_path / "resume.json")
    # A confirmed operation may return directly. A resumable interruption is also valid.
    with after_commit(client):
        try:
            returned = client.replace_lost_key(backup, owner.key_id, "next", save_to=path)
        except KeyChangeInterrupted as exc:
            returned = exc.identity
    assert returned == Identity.load(path)
    restarted = Client(local[0])
    resumed = restarted.replace_lost_key(backup, owner.key_id, "next", save_to=path)
    assert resumed == returned
    assert not restarted.keys(owner.entity_ref)[owner.key_id]["active"]
    restarted.attest(resumed, "recovered")


def test_recovery_does_not_overwrite_another_identity(local, tmp_path):
    _, client, owner = local
    backup = client.add_backup_key(owner)
    other = client.register("Other")
    path = str(tmp_path / "another.json")
    other.save(path)
    try:
        client.replace_lost_key(backup, owner.key_id, "next", save_to=path)
    except (ValueError, FileExistsError):
        pass
    assert Identity.load(path).entity_ref == other.entity_ref, "unrelated identity file replaced"
    assert client.keys(owner.entity_ref)[owner.key_id]["active"]


def test_inconsistent_operator_metadata(local):
    node, client, owner = local
    ref = client.attest(owner, "demo")["id"]
    node.make_checkpoint()
    bundle = node.bundle(ref)
    line = node.latest_checkpoint()
    assert check_published(bundle, json.dumps(line))["status"] == "matched"
    separate = Store(":memory:")
    try:
        other = LogNode(separate, generate_keypair()[0])
        inconsistent = dict(line, issuer_ref=other.operator_ref)
        result = check_published(bundle, json.dumps(inconsistent))
        assert result["status"] in ("not_covered", "input_error")
    finally:
        separate.close()


def test_control_new_sealed_history(local):
    node, client, owner = local
    old = client.seal(owner, "one", "claim")
    new = client.seal(owner, "two", "claim", supersedes=old)
    assert [node.versions(r)["count"] for r in (old, new)] == [2, 2]

class LastReadUnavailable:
    """Both submissions receive replies. Only the subsequent confirmation read is unavailable."""
    def __init__(self, node):
        self.node = node
        self.writes = 0

    def submit(self, items):
        response = self.node.submit(items)
        self.writes += 1
        return response

    def bundle(self, ref):
        if self.writes >= 2:
            raise ConnectionError("local test: final read unavailable")
        return self.node.bundle(ref)


@pytest.mark.parametrize("persist", [False, True])
def test_recover_after_final_confirmation_read_fails(tmp_path, persist):
    store = Store(":memory:")
    try:
        node = LogNode(store, generate_keypair()[0])
        client = Client(node)
        owner = client.register("Demo")
        path = tmp_path / "new.json" if persist else None
        unstable = Client(LastReadUnavailable(node))
        candidate = None
        try:
            candidate = unstable.rotate_key(owner, "next", save_to=str(path) if path else None)
        except KeyChangeInterrupted as error:
            candidate = error.identity
        except (ConnectionError, ValueError) as error:
            print("caught", type(error).__name__, "saved:", bool(path and path.exists()))
        keys = client.keys(owner.entity_ref)
        print("old active:", keys[owner.key_id]["active"], "new active:", keys.get("next", {}).get("active"),
              "identity returned:", candidate is not None)
        if keys[owner.key_id]["active"]:
            client.attest(owner, "previous key still works")
            return
        if path and path.exists():
            candidate = Identity.load(str(path))
        assert candidate is not None, "no active key returned or saved after final read failed"
        client.attest(candidate, "new key signs")
    finally:
        store.close()


def test_rotation_must_not_retire_its_only_destination(tmp_path):
    """Ordinary user error: the selected destination is the existing identity. No real credentials."""
    store = Store(":memory:")
    try:
        node = LogNode(store, generate_keypair()[0])
        client = Client(node)
        owner = client.register("Local example only")
        path = str(tmp_path / "demo.json")
        owner.save(path)
        rejected = False
        try:
            client.rotate_key(owner, owner.key_id, save_to=path)
        except (ValueError, FileExistsError):
            rejected = True
        active = client.keys(owner.entity_ref)[owner.key_id]["active"]
        assert active, "the only key must remain active when the source and destination coincide"
        client.attest(Identity.load(path), "original is still usable")
        assert rejected, "reject an unchanged identifier before submitting a key change"
    finally:
        store.close()
