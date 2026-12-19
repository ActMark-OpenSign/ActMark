"""Replacing a lost key is not part of the protocol. The kernel alone accepts no such record; the optional
reference (actmark.recovery) accepts one only from guardians the entity itself named beforehand."""
import importlib

import pytest

from actmark.core import build_fact, build_record, build_signature, generate_keypair, make_item, ref_of, verify_bundle
from actmark.core.replay import Replay

T = "2027-03-{:02d}T00:00:00Z".format


@pytest.fixture
def reference():
    """The reference enabled for one test, and taken out again: other tests see the kernel as it is."""
    schema = importlib.import_module("actmark.core.schema")
    replay = importlib.import_module("actmark.core.replay")
    recovery = importlib.import_module("actmark.recovery")
    rules, waiting = dict(replay.RECORD_RULES), set(replay.REAPPLY_WHEN_SIGNED)
    recovery.enable()
    yield recovery
    schema._PACKAGES.remove("actmark.recovery")
    schema.load_schema.cache_clear()
    schema._validator.cache_clear()
    replay.RECORD_RULES.clear()
    replay.RECORD_RULES.update(rules)
    replay.REAPPLY_WHEN_SIGNED.clear()
    replay.REAPPLY_WHEN_SIGNED.update(waiting)


def world(party):
    r, items = Replay(), []

    def add(signer, data, at=T(1), also=()):
        kind = "record" if "record_type" in data else "object"
        for k, d in ((kind, data), ("proof", signer.sign(data)), *(("proof", other.sign(data)) for other in also)):
            r.feed(make_item(k, d), at)
            items.append({"kind": k, "id": ref_of(d), "data": d, "received_at": at})
        return ref_of(data)

    def join(name):
        p = party(name)
        add(p, p.entity)
        return p
    return r, items, add, join


def named(entity, guardians, threshold):
    return build_record("recovery_set", "entity", entity.ref, entity.ref, nonce=True,
                        payload={"guardians": [g.ref for g in guardians], "threshold": threshold})


def replaced(actor, entity, public_key, key_id="k-new"):
    return build_record("key_replaced", "entity", entity.ref, actor.ref, nonce=True, payload={
        "verification_method": {"key_id": key_id, "algorithm": "Ed25519", "public_key": public_key},
        "revoke_key_ids": ["key-1"]})


def signed_with(items, entity, private_key, key_id):
    fact = build_fact(entity.ref, "signed with the new key")
    proof = build_signature(fact, entity.ref, private_key, key_id=key_id)
    extra = [{"kind": k, "id": ref_of(d), "data": d, "received_at": T(9)} for k, d in (("object", fact), ("proof", proof))]
    return verify_bundle({"bundle_version": "1", "subject": ref_of(fact), "timestamps": {}, "items": items + extra})


def test_the_kernel_alone_knows_no_way_to_replace_a_key(party):
    from actmark.core.schema import ValidationError
    owner, friend = party("Owner"), party("Friend")
    for record_type in ("recovery_set", "key_replaced"):
        with pytest.raises(ValidationError):
            make_item("record", build_record(record_type, "entity", owner.ref, friend.ref, payload={}))


def test_strangers_can_not_name_themselves_guardians(party, reference):
    """Two entities vouching for a third can not replace its key."""
    r, items, add, join = world(party)
    victim, one, two = join("Victim"), join("One"), join("Two")
    add(one, build_record("recovery_set", "entity", victim.ref, one.ref, nonce=True,
                          payload={"guardians": [two.ref], "threshold": 1}), T(2))
    private_key, public_key = generate_keypair()
    takeover = replaced(two, victim, public_key)
    add(two, takeover, T(3), also=[one])
    assert not r.record_status[ref_of(takeover)].effective
    assert "named no guardians" in r.record_status[ref_of(takeover)].reason
    assert r.keys[victim.ref]["key-1"]["active"] and "k-new" not in r.keys[victim.ref]
    assert not signed_with(items, victim, private_key, "k-new")["signed_by_issuer"]


def test_it_takes_as_many_guardians_as_the_entity_asked_for(party, reference):
    r, items, add, join = world(party)
    owner, a, b, c, stranger = (join(n) for n in ("Owner", "A", "B", "C", "Stranger"))
    add(owner, named(owner, [a, b, c], 2), T(2))
    private_key, public_key = generate_keypair()
    record = replaced(a, owner, public_key)
    add(a, record, T(3), also=[stranger])
    status = r.record_status[ref_of(record)]
    assert not status.effective and status.reason == "waiting for 1 more of the entity's guardians"
    proof = c.sign(record)
    r.feed(make_item("proof", proof), T(4))
    items.append({"kind": "proof", "id": ref_of(proof), "data": proof, "received_at": T(4)})
    assert status.effective and not r.keys[owner.ref]["key-1"]["active"] and r.keys[owner.ref]["k-new"]["active"]
    report = signed_with(items, owner, private_key, "k-new")
    assert report["ok"] and report["signed_by_issuer"] and "uninterpreted" not in report
    by_a_stranger = replaced(stranger, owner, generate_keypair()[1], key_id="k-other")
    add(stranger, by_a_stranger, T(5), also=[a, b, c])
    assert "only a guardian" in r.record_status[ref_of(by_a_stranger)].reason


def test_six_guardians_or_none_are_the_entitys_choice(party, reference):
    r, items, add, join = world(party)
    owner = join("Owner")
    six = [join(f"G{i}") for i in range(6)]
    add(owner, named(owner, six, 6), T(2))
    record = replaced(six[0], owner, generate_keypair()[1])
    add(six[0], record, T(3), also=six[1:5])
    assert r.record_status[ref_of(record)].reason == "waiting for 1 more of the entity's guardians"
    add(owner, named(owner, [], 0), T(4))                       # the owner turns recovery off again
    late = replaced(six[0], owner, generate_keypair()[1], key_id="k-late")
    add(six[0], late, T(5), also=six[1:])
    assert "named no guardians" in r.record_status[ref_of(late)].reason and r.keys[owner.ref]["key-1"]["active"]
    for wrong in (named(owner, [owner], 1), named(owner, six[:2], 3), named(owner, six[:2], 0)):
        add(owner, wrong, T(6))
        assert not r.record_status[ref_of(wrong)].effective


def test_the_entity_calls_off_a_waiting_request_by_naming_its_guardians_again(party, reference):
    """A request does not wait for ever: a signature that arrives after the entity's new recovery_set does not count."""
    r, items, add, join = world(party)
    owner, a, b = join("Owner"), join("A"), join("B")
    add(owner, named(owner, [a, b], 2), T(2))
    record = replaced(a, owner, generate_keypair()[1])
    add(a, record, T(3))
    add(owner, named(owner, [a, b], 2), T(4))                   # the same guardians, named again
    r.feed(make_item("proof", b.sign(record)), T(5))
    status = r.record_status[ref_of(record)]
    assert not status.effective and "no longer counts" in status.reason and r.keys[owner.ref]["key-1"]["active"]
    again = replaced(a, owner, generate_keypair()[1], key_id="k-2")
    add(a, again, T(6), also=[b])
    assert r.record_status[ref_of(again)].effective and not r.keys[owner.ref]["key-1"]["active"]


def test_a_verifier_without_the_reference_does_not_accept_the_new_key(party, reference):
    r, items, add, join = world(party)
    owner, a = join("Owner"), join("A")
    add(owner, named(owner, [a], 1), T(2))
    private_key, public_key = generate_keypair()
    add(a, replaced(a, owner, public_key), T(3))
    assert signed_with(items, owner, private_key, "k-new")["signed_by_issuer"]
    replay = importlib.import_module("actmark.core.replay")
    for rtype in reference.RECORD_TYPES:                        # the same bundle, read by the kernel alone
        replay.RECORD_RULES.pop(rtype)
    importlib.import_module("actmark.core.schema")._PACKAGES.remove("actmark.recovery")
    importlib.import_module("actmark.core.schema").load_schema.cache_clear()
    importlib.import_module("actmark.core.schema")._validator.cache_clear()
    try:
        report = signed_with(items, owner, private_key, "k-new")
        assert not report["signed_by_issuer"] and not report["ok"]
    finally:
        importlib.import_module("actmark.core.schema")._PACKAGES.append("actmark.recovery")
