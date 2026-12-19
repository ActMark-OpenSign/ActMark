"""A signature given before being named is not agreement to the role.

Bob signs a document; the owner names him as a co-signer afterwards. Bob's earlier signature stays valid and
provable, but it does not make him a signer (he joins by signing again), and it is not his agreement to open the
document up. Since his signature is on it, the owner still can not open it up without him."""
from actmark.core import build_fact, build_record, make_item, ref_of, verify_bundle
from actmark.core.replay import Replay

T = "2027-03-{:02d}T00:00:00Z".format


def world(party):
    owner, bob = party("Owner"), party("Bob")
    r, items = Replay(), []

    def add(kind, data, at):
        r.feed(make_item(kind, data), at)
        items.append({"kind": kind, "id": ref_of(data), "data": data, "received_at": at})
    for p in (owner, bob):
        add("object", p.entity, T(1))
        add("proof", p.sign(p.entity), T(1))
    doc = build_fact(owner.ref, "a document Bob signed before he was named")
    add("object", doc, T(2))
    add("proof", owner.sign(doc), T(2))
    add("proof", bob.sign(doc), T(2))                       # before he is named
    named = build_record("signers_named", "claim", ref_of(doc), owner.ref, payload={"signers": [bob.ref]}, nonce=True)
    add("record", named, T(3))
    add("proof", owner.sign(named), T(3))
    return owner, bob, doc, r, items, add


def bundle(items, subject):
    return {"bundle_version": "1", "subject": subject, "items": items, "timestamps": {}}


def test_an_earlier_signature_does_not_take_the_role(party):
    owner, bob, doc, r, items, add = world(party)
    assert bob.ref not in r.signers(ref_of(doc))
    assert r.signed_before_named(ref_of(doc)) == {bob.ref}
    co = verify_bundle(bundle(items, ref_of(doc)))["checks"]["co_signers"]
    assert co["signed_before_named"] == [bob.ref] and bob.ref not in co["signers"]
    # his earlier signature itself still verifies
    assert any(s["signer_ref"] == bob.ref and s["valid"] for s in r.signatures[ref_of(doc)])


def test_an_earlier_signature_is_not_agreement_to_open_it_up(party):
    owner, bob, doc, r, items, add = world(party)
    alone = build_record("disclosed", "claim", ref_of(doc), owner.ref, payload={"audience": "public"}, nonce=True)
    add("record", alone, T(4))
    add("proof", owner.sign(alone), T(4))
    assert r.level(ref_of(doc)) == "private"
    report = verify_bundle(bundle(items, ref_of(doc)))
    assert report["state"]["disclosure"] != "public"


def test_signing_again_after_being_named_joins(party):
    owner, bob, doc, r, items, add = world(party)
    add("proof", bob.sign(doc, created_at=T(5)), T(5))
    assert bob.ref in r.signers(ref_of(doc)) and not r.signed_before_named(ref_of(doc))
