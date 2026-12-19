"""Withheld content: a signed sealed registration commits to a claim or a profile whose content
never enters the log. Records and signatures target it by its id; revealed later, it counts at the registration's
place in the stream, and only if it matches the registration."""
from actmark.core import build_fact, build_profile, build_record, build_sealed, make_item, ref_of
from actmark.core.replay import Replay
from actmark.core.verify import verify_bundle

T = "2027-01-{:02d}T{:02d}:00:00Z".format


def entries(*pairs):
    return [{"kind": k, "data": d} for k, d in pairs]


def withheld(party, obj):
    """What the log gets for withheld content: the registration and its signature, and the issuer's signature on
    the content's id. The content itself stays with whoever holds it."""
    reg = build_sealed(party.ref, ref_of(obj), obj["object_type"], nonce=True)
    return party.signed("object", reg) + [{"kind": "proof", "data": party.sign(obj)}], ref_of(reg)


def bundle(subject, items, revealed=()):
    return {"bundle_version": "1", "subject": subject, "items": items,
            "revealed": [{"kind": "object", "id": ref_of(o), "data": o} for o in revealed]}


def test_revealed_content_verifies_and_withheld_content_does_not_pretend_to(party):
    alice = party("alice")
    note = build_fact(alice.ref, "the batch hashes to 9f2c", nonce=True)
    log, reg = withheld(alice, note)
    items = alice.registration() + log
    report = verify_bundle(bundle(ref_of(note), items, [note]))
    assert report["ok"], report["problems"]
    assert report["withheld"] == {"sealed_ref": reg, "revealed": True, "registration_signed": True}
    assert report["signed_by_issuer"] and report["object_type"] == "claim"
    hidden = verify_bundle(bundle(ref_of(note), items))
    assert not hidden["ok"] and "withheld" in hidden["problems"][0] and hidden["withheld"]["revealed"] is False


def test_revealed_content_must_match_its_registration(party):
    alice, mallory = party("alice"), party("mallory")
    note = build_fact(alice.ref, "original", nonce=True)
    log, _ = withheld(alice, note)
    other = build_fact(alice.ref, "something else", nonce=True)
    assert not verify_bundle(bundle(ref_of(note), alice.registration() + log, [other]))["ok"], "different content: different id"
    # a registration that names another issuer or type does not commit the content
    forged = build_sealed(mallory.ref, ref_of(note), "claim", nonce=True)
    items = alice.registration() + mallory.registration() + mallory.signed("object", forged) + [{"kind": "proof", "data": alice.sign(note)}]
    report = verify_bundle(bundle(ref_of(note), items, [note]))
    assert not report["ok"] and any("does not match its sealed registration" in p for p in report["problems"])
    wrong_type = build_sealed(alice.ref, ref_of(note), "profile", nonce=True)
    items = alice.registration() + alice.signed("object", wrong_type) + [{"kind": "proof", "data": alice.sign(note)}]
    assert not verify_bundle(bundle(ref_of(note), items, [note]))["ok"]


def test_an_unsigned_registration_commits_nothing(party):
    alice = party("alice")
    note = build_fact(alice.ref, "x", nonce=True)
    reg = build_sealed(alice.ref, ref_of(note), "claim", nonce=True)
    items = alice.registration() + entries(("object", reg), ("proof", alice.sign(note)))
    report = verify_bundle(bundle(ref_of(note), items, [note]))
    assert not report["ok"] and "no valid signature of its issuer" in " ".join(report["problems"])


def test_a_withheld_profile_names_its_entity_only_for_those_who_hold_it(party):
    alice = party("alice")
    profile = build_profile(alice.ref, "Alice Zhang", nonce=True)
    log, _ = withheld(alice, profile)
    items = alice.registration() + log
    r = Replay()
    for e in items:
        r.feed(make_item(e["kind"], e["data"]))
    assert r.name_of(alice.ref) is None
    r.offer(make_item("object", profile))
    assert r.name_of(alice.ref) == "Alice Zhang"


def test_content_made_public_later_still_stands_where_it_was_registered(party):
    alice = party("alice")
    note = build_fact(alice.ref, "first said in private", nonce=True)
    log, reg = withheld(alice, note)
    public = build_record("disclosed", "claim", ref_of(note), alice.ref, payload={"audience": "public"}, nonce=True)
    items = alice.registration() + log + alice.signed("record", public) + entries(("object", note))
    report = verify_bundle(bundle(ref_of(note), items))
    assert report["ok"] and report["state"]["disclosure"] == "public", report["problems"]
    r = Replay()
    for e in items:
        r.feed(make_item(e["kind"], e["data"]))
    assert r.position(ref_of(note)) == r.position(reg) + 1


def test_records_on_withheld_content_follow_the_same_rules(party):
    alice, bob = party("alice"), party("bob")
    note = build_fact(alice.ref, "delivered", nonce=True)
    log, _ = withheld(alice, note)
    r = Replay()
    for e in alice.registration() + bob.registration() + log:
        r.feed(make_item(e["kind"], e["data"]), T(1, 0))
    assert r.is_withheld(ref_of(note)) and r.issuer_of(ref_of(note)) == alice.ref
    for actor, effective in ((bob, False), (alice, True)):
        rec = build_record("disclosed", "claim", ref_of(note), actor.ref, payload={"audience": [bob.ref]}, nonce=True)
        for e in actor.signed("record", rec):
            r.feed(make_item(e["kind"], e["data"]), T(2, 0))
        assert r.record_status[ref_of(rec)].effective is effective, (actor.name, r.record_status[ref_of(rec)].reason)
