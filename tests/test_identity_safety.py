"""Keys and identity files: what a user relies on must be what the log holds."""
import os

import pytest

from actmark.core import generate_keypair
from actmark.core.policy import LogPolicy
from actmark.node import LogNode, Rejected, Store
from actmark.sdk import Client, Identity


@pytest.fixture
def world():
    store = Store(":memory:")
    try:
        node = LogNode(store, generate_keypair()[0])
        client = Client(node)
        yield node, client, client.register("Example")
    finally:
        store.close()


def test_backup_keys_get_free_ids_and_a_taken_id_is_refused(world):
    node, client, user = world
    first, second = client.add_backup_key(user), client.add_backup_key(user)
    assert (first.key_id, second.key_id) == ("backup-1", "backup-2")
    for who in (first, second, user):
        client.attest(who, f"signed with {who.key_id}")
    with pytest.raises(ValueError, match="already has a key 'backup-1'"):
        client.add_backup_key(user, "backup-1")
    keys = client.keys(user.entity_ref)
    assert keys["backup-1"]["active"] and keys["backup-2"]["active"]


def test_a_backup_is_saved_before_it_is_registered_and_survives_a_new_process(world, tmp_path):
    node, client, user = world
    path = tmp_path / "backup.json"
    backup = client.add_backup_key(user, save_to=str(path))
    assert path.stat().st_mode & 0o077 == 0
    again = Identity.load(str(path))
    assert again == backup
    client.attest(again, "signed by the reloaded backup")


def test_replacing_a_lost_key_is_one_step_and_can_be_run_again(world, tmp_path):
    node, client, user = world
    backup = client.add_backup_key(user)
    path = tmp_path / "new.json"
    new = client.replace_lost_key(backup, "key-1", "key-2", save_to=str(path))
    keys = client.keys(user.entity_ref)
    assert keys["key-2"]["active"] and not keys["key-1"]["active"]
    assert client.replace_lost_key(backup, "key-1", "key-2", save_to=str(path)) == new, "a second run returns the saved key"
    client.attest(new, "signed with the new key")
    with pytest.raises(Rejected):
        client.attest(user, "the lost key no longer signs")


def test_rotation_keeps_the_profile_so_it_can_be_erased(world):
    node, client, user = world
    profile = user.profile_ref
    new = client.rotate_key(user, "key-2")
    assert new.profile_ref == profile
    assert client.erase_profile(new) is not None and new.profile_ref is None


@pytest.mark.parametrize("raw, field", [({"allow_version_branches": "false"}, "allow_version_branches"),
                                        ({"allow_version_branches": 0}, "allow_version_branches"),
                                        ({"erasable_types": "profile"}, "erasable_types"),
                                        ({"erasable_types": ["Profile!"]}, "erasable_types")])
def test_a_policy_value_of_the_wrong_type_is_refused_by_name(raw, field):
    with pytest.raises(ValueError, match=field):
        LogPolicy.from_mapping(raw)


def test_with_branches_off_a_second_follower_is_refused(world):
    node, client, user = world
    old = client.attest(user, "one")["id"]
    client.revise(user, old, "two")
    with pytest.raises(Rejected, match="already has a next version"):
        client.revise(user, old, "a branch")


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_an_identity_file_is_never_overwritten_by_accident_and_never_left_readable(tmp_path):
    user = Identity("DEMO", "Example", "key-1", "DUMMY_NOT_A_KEY")
    path = tmp_path / "id.json"
    path.write_text("old")
    path.chmod(0o644)
    with pytest.raises(FileExistsError):
        user.save(str(path))
    assert path.read_text() == "old"
    user.save(str(path), overwrite=True)
    assert path.stat().st_mode & 0o077 == 0 and Identity.load(str(path)) == user
    assert [p.name for p in tmp_path.iterdir()] == ["id.json"], "no temporary file left behind"


class LosesAnswers:
    """A transport to a node whose answers to the chosen submissions are lost after the node took them."""

    def __init__(self, node, lose):
        self.node, self.lose, self.seen = node, set(lose), 0

    def submit(self, items):
        self.seen += 1
        result = self.node.submit(items)
        if self.seen in self.lose:
            raise ConnectionError("the answer was lost")
        return result

    def __getattr__(self, name):
        return getattr(self.node, name)


@pytest.mark.parametrize("lose", [1, 2])
def test_a_key_change_whose_answer_is_lost_still_leaves_a_key_in_hand(world, lose):
    """Whichever answer is lost, the caller ends with a key that signs."""
    node, client, user = world
    lossy = Client(LosesAnswers(node, {lose}))
    new = lossy.rotate_key(user, "key-2")        # the lost answer is noticed and the log asked what took effect
    keys = client.keys(user.entity_ref)
    assert keys["key-2"]["active"] and not keys["key-1"]["active"]
    client.attest(new, "signed with the new key after a lost answer")


def test_a_key_change_cut_off_entirely_hands_over_the_new_key_and_resumes_from_the_file(world, tmp_path):
    """The answer is lost and the log can not be asked either (a restart): the new key is in the exception and in
    the file; a new process with the same file finishes the change with that key."""
    node, client, user = world
    path = tmp_path / "next.json"

    class Down(LosesAnswers):
        def bundle(self, ref):
            if self.seen >= 1:
                raise ConnectionError("the log can not be reached")
            return self.node.bundle(ref)

    from actmark.sdk import KeyChangeInterrupted
    with pytest.raises(KeyChangeInterrupted) as stop:
        Client(Down(node, {1})).rotate_key(user, "key-2", save_to=str(path))
    assert stop.value.identity == Identity.load(str(path))
    restarted = Client(node)                     # a new process, the same file
    new = restarted.rotate_key(user, "key-2", save_to=str(path))
    assert new == Identity.load(str(path))
    restarted.attest(new, "signed after the restart")
    assert not restarted.keys(user.entity_ref)["key-1"]["active"]


def test_a_key_change_never_overwrites_a_file_of_another_identity(world, tmp_path):
    """The file in the way is left as it is, and so are the keys."""
    node, client, user = world
    other = client.register("Other")
    path = tmp_path / "other.json"
    other.save(str(path))
    before = path.read_bytes()
    backup = client.add_backup_key(user)
    with pytest.raises(FileExistsError):
        client.replace_lost_key(backup, "key-1", "key-2", save_to=str(path))
    assert path.read_bytes() == before
    keys = client.keys(user.entity_ref)
    assert "key-2" not in keys and keys["key-1"]["active"]


def test_a_key_change_whose_last_check_fails_hands_over_the_new_key(world):
    """Both submissions answered, then the log can not be read: the caller still gets the key."""
    node, client, user = world
    from actmark.sdk import KeyChangeInterrupted

    class LastReadFails(LosesAnswers):
        def bundle(self, ref):
            if self.seen >= 2:
                raise ConnectionError("the log can not be reached")
            return self.node.bundle(ref)

    with pytest.raises(KeyChangeInterrupted) as stop:
        Client(LastReadFails(node, set())).rotate_key(user, "key-2")
    new = stop.value.identity
    keys = client.keys(user.entity_ref)
    assert keys["key-2"]["active"] and not keys["key-1"]["active"]
    client.attest(new, "signed with the key handed over")


def test_a_key_change_to_the_same_id_is_refused_before_anything_is_sent(world, tmp_path):
    """Reusing the current id (even with the current identity file) never revokes the only key."""
    node, client, user = world
    path = tmp_path / "me.json"
    user.save(str(path))
    count = node.store.count()
    with pytest.raises(ValueError, match="another id"):
        client.rotate_key(user, user.key_id, save_to=str(path))
    assert node.store.count() == count and client.keys(user.entity_ref)["key-1"]["active"]
    client.attest(user, "the only key still signs")
