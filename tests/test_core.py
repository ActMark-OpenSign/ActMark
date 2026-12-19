import copy

import pytest

from actmark.core import (ValidationError, build_fact, build_object, build_record, build_signature, generate_keypair,
                          make_item, ref_of, sign_ref, verify_bundle, verify_ref)
from actmark.core.signing import UnsupportedAlgorithm


def bundle_of(subject, *pairs):
    return {"bundle_version": "1", "subject": subject, "timestamps": {},
            "items": [{"kind": k, "id": ref_of(d), "data": d} for k, d in pairs]}


def signed_fact(party, text="the sky is blue"):
    p = party("Issuer")
    fact = build_fact(p.ref, text)
    base = [("object", p.entity), ("proof", p.sign(p.entity)), ("object", fact), ("proof", p.sign(fact))]
    return p, fact, base


def test_signature_roundtrip_and_domain_separation():
    private, public = generate_keypair()
    ref = "sha256:" + "ab" * 32
    sig = sign_ref(private, ref)
    assert verify_ref(public, ref, sig)
    assert not verify_ref(public, "sha256:" + "cd" * 32, sig)
    assert not verify_ref(generate_keypair()[1], ref, sig)
    assert not verify_ref(public, ref, "not base64!")
    # A signature over the bare reference, without the ActMark domain prefix, must not verify.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from actmark.core.signing import b64d, b64e
    raw = Ed25519PrivateKey.from_private_bytes(b64d(private)).sign(ref.encode())
    assert not verify_ref(public, ref, b64e(raw))
    with pytest.raises(UnsupportedAlgorithm):
        verify_ref(public, ref, sig, "secp256k1")


def test_valid_bundle_passes(party):
    _, fact, base = signed_fact(party)
    report = verify_bundle(bundle_of(ref_of(fact), *base))
    assert report["ok"] and report["state"] == {"proof": "signed", "disclosure": "private"}
    assert report["order_verified"] is False  # no checkpoint in this bundle: order is taken on trust


def test_any_change_to_content_breaks_verification(party):
    _, fact, base = signed_fact(party)
    subject = ref_of(fact)
    for path in (("content", "statement", "text"), ("created_at",), ("content", "assertion", "value")):
        tampered = copy.deepcopy(fact)
        node = tampered
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = "2020-01-01T00:00:00Z" if path[-1] == "created_at" else "changed"
        report = verify_bundle(bundle_of(subject, base[0], base[1], ("object", tampered), base[3]))
        assert not report["ok"] and not report["integrity"]


def test_item_claiming_a_wrong_id_is_reported(party):
    _, fact, base = signed_fact(party)
    b = bundle_of(ref_of(fact), *base)
    b["items"][2]["data"]["content"]["statement"]["text"] = "changed"
    report = verify_bundle(b)
    assert not report["ok"] and any("claims id" in p for p in report["problems"])


def test_signature_of_a_non_issuer_does_not_count(party):
    _, fact, base = signed_fact(party)
    other = party("Other")
    report = verify_bundle(bundle_of(ref_of(fact), base[0], base[1], ("object", other.entity), ("proof", other.sign(other.entity)),
                                     base[2], ("proof", other.sign(fact))))
    assert not report["ok"] and not report["signed_by_issuer"] and report["integrity"]


def test_issuer_without_self_signature_is_flagged(party):
    _, fact, base = signed_fact(party)
    report = verify_bundle(bundle_of(ref_of(fact), base[0], base[2], base[3]))
    assert not report["ok"] and report["signed_by_issuer"]


def test_key_rotation_and_revocation_follow_stream_order(party):
    p = party("Issuer")
    new_private, new_public = generate_keypair()
    add = build_record("key_added", "entity", p.ref, p.ref,
                       payload={"verification_method": {"key_id": "key-2", "algorithm": "Ed25519", "public_key": new_public}})
    revoke = build_record("key_revoked", "entity", p.ref, p.ref, payload={"key_id": "key-1"})
    sign_new = lambda target: build_signature(target, p.ref, new_private, key_id="key-2")
    reg = [("object", p.entity), ("proof", p.sign(p.entity))]
    rotation = [("record", add), ("proof", p.sign(add)), ("record", revoke), ("proof", sign_new(revoke))]
    fact = build_fact(p.ref, "after rotation")
    f = ref_of(fact)
    # signed with the old key before revocation: stays valid
    assert verify_bundle(bundle_of(f, *reg, ("object", fact), ("proof", p.sign(fact)), *rotation))["ok"]
    # signed with the old key after revocation: rejected
    late = verify_bundle(bundle_of(f, *reg, *rotation, ("object", fact), ("proof", p.sign(fact))))
    assert not late["ok"] and "revoked" in late["signatures"][0]["reason"]
    # signed with the new key after rotation: valid
    assert verify_bundle(bundle_of(f, *reg, *rotation, ("object", fact), ("proof", sign_new(fact))))["ok"]
    # the new key before it was added: rejected
    assert not verify_bundle(bundle_of(f, *reg, ("object", fact), ("proof", sign_new(fact)), *rotation))["ok"]


def test_a_stranger_cannot_add_a_key_to_someone_elses_entity(party):
    p, mallory = party("Victim"), party("Mallory")
    add = build_record("key_added", "entity", p.ref, mallory.ref,
                       payload={"verification_method": {"key_id": "evil", "algorithm": "Ed25519", "public_key": mallory.public_key}})
    fact = build_fact(p.ref, "forged")
    forged_sig = build_signature(fact, p.ref, mallory.private_key, key_id="evil")
    report = verify_bundle(bundle_of(ref_of(fact), ("object", p.entity), ("proof", p.sign(p.entity)),
                                     ("object", mallory.entity), ("proof", mallory.sign(mallory.entity)),
                                     ("record", add), ("proof", mallory.sign(add)), ("object", fact), ("proof", forged_sig)))
    assert not report["ok"] and not report["signed_by_issuer"]


def test_type_registry(party):
    p = party("Issuer")
    make_item("object", build_object("forecast:bn_model", {"anything": ["goes", 1]}))  # extension: accepted, not interpreted
    make_item("record", build_record("commerce:delivered", "claim", "sha256:" + "0" * 64, p.ref))
    for kind, data in [("object", build_object("contract", {})),            # unknown core type
                       ("record", build_record("signed", "claim", p.ref, p.ref)),   # derived, never submitted
                       ("record", build_record("countersigned", "claim", p.ref, p.ref))]:   # no schema loaded defines it
        with pytest.raises(ValidationError):
            make_item(kind, data)


@pytest.mark.parametrize("mutate", [
    lambda o: o.update(extra=1),
    lambda o: o.update(created_at="2026-12-01 00:00:00"),
    lambda o: o.update(created_at="2026-12-01T00:00:00+08:00"),
    lambda o: o["content"].update(claim_type="opinion"),
    lambda o: o["content"]["statement"].update(text=""),
    lambda o: o["content"].update(issuer_ref="sha256:ABC"),
    lambda o: o["content"].update(confidence=0.9),
    lambda o: o.update(protocol_version="2.0"),
])
def test_malformed_claims_are_rejected(party, mutate):
    fact = build_fact(party("x").ref, "ok")
    mutate(fact)
    with pytest.raises(ValidationError):
        make_item("object", fact)


def test_extension_record_is_kept_but_changes_nothing(party):
    p, fact, base = signed_fact(party)
    ext = build_record("commerce:delivered", "claim", ref_of(fact), p.ref, payload={"order": "o-1"})
    report = verify_bundle(bundle_of(ref_of(fact), *base, ("record", ext), ("proof", p.sign(ext))))
    assert report["ok"] and report["state"] == {"proof": "signed", "disclosure": "private"}
    assert report["records"][0]["authorized"] and not report["records"][0]["effective"]


def test_disclosure_only_by_the_owner_and_it_accumulates(party):
    p, fact, base = signed_fact(party)
    reader, stranger = party("Reader"), party("Stranger")
    f = ref_of(fact)
    extra = [("object", reader.entity), ("proof", reader.sign(reader.entity)),
             ("object", stranger.entity), ("proof", stranger.sign(stranger.entity))]
    from actmark.core.replay import replay as run
    def state_after(*records):
        items = [make_item(k, d) for k, d in [*base, *extra, *records]]
        r = run(items)
        return r.state(f)["disclosure"], r
    bad = build_record("disclosed", "claim", f, stranger.ref, payload={"audience": "public"})
    assert state_after(("record", bad), ("proof", stranger.sign(bad)))[0] == "private"
    to_reader = build_record("disclosed", "claim", f, p.ref, payload={"audience": [reader.ref]})
    disclosure, r = state_after(("record", to_reader), ("proof", p.sign(to_reader)))
    assert disclosure == "partial"
    assert r.can_view(f, {reader.ref}) and r.can_view(f, {p.ref}) and not r.can_view(f, {stranger.ref}) and not r.can_view(f, set())
    public = build_record("disclosed", "claim", f, p.ref, payload={"audience": "public"})
    disclosure, r = state_after(("record", to_reader), ("proof", p.sign(to_reader)), ("record", public), ("proof", p.sign(public)))
    assert disclosure == "public" and r.can_view(f, set())
    # entities are always public and can not be hidden or erased
    for rtype, payload in (("disclosed", {"audience": "public"}), ("erased", {})):
        rec = build_record(rtype, "entity", p.ref, p.ref, payload=payload)
        _, r = state_after(("record", rec), ("proof", p.sign(rec)))
        assert not r.record_status[ref_of(rec)].effective and r.can_view(p.ref, set())


def test_nonce_changes_the_identifier_and_nothing_else(party):
    p = party("Issuer")
    plain = build_fact(p.ref, "guessable", created_at="2026-12-01T00:00:00Z")
    salted = build_fact(p.ref, "guessable", created_at="2026-12-01T00:00:00Z", nonce=True)
    again = build_fact(p.ref, "guessable", created_at="2026-12-01T00:00:00Z", nonce=True)
    assert len({ref_of(plain), ref_of(salted), ref_of(again)}) == 3
    assert make_item("object", salted).data["content"] == plain["content"]
    salted["nonce"] = "short"
    with pytest.raises(ValidationError):
        make_item("object", salted)


def test_record_signed_by_someone_else_has_no_effect(party):
    p, fact, base = signed_fact(party)
    stranger = party("Stranger")
    forged = build_record("disclosed", "claim", ref_of(fact), p.ref, payload={"audience": "public"})  # claims to be the issuer
    report = verify_bundle(bundle_of(ref_of(fact), *base, ("object", stranger.entity), ("proof", stranger.sign(stranger.entity)),
                                     ("record", forged), ("proof", stranger.sign(forged))))
    assert report["state"]["disclosure"] == "private" and not report["records"][0]["signed"]


def test_a_type_no_loaded_schema_defines_is_kept_and_not_interpreted(party):
    """Another package's record in someone else's log: a verifier keeps and hashes it, says so, and gives it no effect.
    A log refuses it outright."""
    p, fact, base = signed_fact(party)
    alien = build_record("countersigned", "claim", ref_of(fact), p.ref)
    with pytest.raises(ValidationError, match="unknown type"):
        make_item("record", alien)
    report = verify_bundle(bundle_of(ref_of(fact), *base, ("record", alien), ("proof", p.sign(alien))))
    assert report["ok"] and report["uninterpreted"] == ["countersigned"]
    assert report["records"][0]["signed"] and not report["records"][0]["effective"]
    # not judged rather than refused: "authorized: false" would read as a refusal this verifier can not make
    assert report["records"][0]["authorized"] is None
    assert "not interpreted by this verifier" in report["records"][0]["reason"]
    assert "uninterpreted" not in verify_bundle(bundle_of(ref_of(fact), *base))

