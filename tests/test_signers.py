"""Who signs an object with its owner: the owner names, the signer signs; both are needed."""
from actmark.core import build_fact, build_record, make_item, ref_of
from actmark.core.replay import Replay

AT = "2027-05-01T00:00:00Z"


def world(party):
    r = Replay()

    def add(signer, data, sign=True):
        kind = "record" if "record_type" in data else "object"
        r.feed(make_item(kind, data), AT)
        if sign:
            r.feed(make_item("proof", signer.sign(data)), AT)
        return ref_of(data)

    def join(name):
        p = party(name)
        add(p, p.entity)
        return p
    return r, add, join


def co_sign(r, signer, obj):
    """A signature by someone other than the owner on the object (what an SDK's cosign submits)."""
    r.feed(make_item("proof", signer.sign(obj)), AT)


def named(owner, ref, *who):
    return build_record("signers_named", "claim", ref, owner.ref, nonce=True, payload={"signers": [w.ref for w in who]})


def public(actor, ref):
    return build_record("disclosed", "claim", ref, actor.ref, nonce=True, payload={"audience": "public"})


def test_signing_someone_elses_object_uninvited_gives_no_say_and_no_place_among_its_signers(party):
    r, add, join = world(party)
    owner, stranger = join("Owner"), join("Stranger")
    fact = build_fact(owner.ref, "an agreement")
    ref = add(owner, fact)
    co_sign(r, stranger, fact)
    assert r.signers(ref) == {owner.ref}
    assert r.unnamed_signers(ref) == {stranger.ref}, "the signature stays, provable, but it is not a co-signer's"
    opened = public(owner, ref)
    add(owner, opened)
    assert r.record_status[ref_of(opened)].effective, "the owner alone decides: nobody it named has signed"


def test_a_named_signer_who_signed_must_agree_and_can_not_be_removed(party):
    r, add, join = world(party)
    owner, partner, later = join("Owner"), join("Partner"), join("Later")
    fact = build_fact(owner.ref, "a joint agreement")
    ref = add(owner, fact)
    add(owner, named(owner, ref, partner, later))
    assert r.invited(ref) == {partner.ref, later.ref} and r.signers(ref) == {owner.ref}
    co_sign(r, partner, fact)
    assert r.signers(ref) == {owner.ref, partner.ref} and r.invited(ref) == {later.ref}
    opened = public(owner, ref)
    add(owner, opened)
    status = r.record_status[ref_of(opened)]
    assert not status.effective and status.reason == "waiting for 1 more signer(s) to agree", \
        "a named signer who signed has a say; one only invited does not"
    add(partner, public(partner, ref))
    assert ref in r.public


def test_only_an_owner_names_signers(party):
    r, add, join = world(party)
    owner, outsider = join("Owner"), join("Outsider")
    fact = build_fact(owner.ref, "mine")
    ref = add(owner, fact)
    bad = named(outsider, ref, outsider)
    add(outsider, bad)
    assert r.record_status[ref_of(bad)].reason == "only an owner of an object names its signers"
    co_sign(r, outsider, fact)
    assert r.signers(ref) == {owner.ref}


def test_once_anyone_has_joined_adding_a_signer_takes_every_current_signer(party):
    """The owner leads at the start; after that the signers decide together who joins."""
    r, add, join = world(party)
    owner, partner, third, fourth = join("Owner"), join("Partner"), join("Third"), join("Fourth")
    fact = build_fact(owner.ref, "a joint agreement")
    ref = add(owner, fact)
    first = named(owner, ref, partner)
    add(owner, first)
    assert r.record_status[ref_of(first)].effective, "before anyone joined, the owner's naming is the lead"
    co_sign(r, partner, fact)
    # now the owner alone can not add anyone
    by_owner = named(owner, ref, third)
    add(owner, by_owner)
    status = r.record_status[ref_of(by_owner)]
    assert not status.effective and "waiting for 1 more" in status.reason and r.invited(ref) == set()
    r.feed(make_item("proof", partner.sign(by_owner)), AT)          # the partner agrees to the addition
    assert r.record_status[ref_of(by_owner)].effective and r.invited(ref) == {third.ref}
    co_sign(r, third, fact)
    assert r.signers(ref) == {owner.ref, partner.ref, third.ref}
    # any signer may propose; every current signer must sign it, the owner included
    by_partner = named(partner, ref, fourth)
    add(partner, by_partner)
    r.feed(make_item("proof", third.sign(by_partner)), AT)
    assert not r.record_status[ref_of(by_partner)].effective, "the owner has not agreed yet"
    r.feed(make_item("proof", owner.sign(by_partner)), AT)
    assert r.record_status[ref_of(by_partner)].effective
    # someone who is not a signer can not propose at all
    outsider = join("Outsider")
    bad = named(outsider, ref, outsider)
    add(outsider, bad)
    assert r.record_status[ref_of(bad)].reason == "only a signer of the object may propose another signer"
