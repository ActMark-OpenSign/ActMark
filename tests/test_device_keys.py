"""Signatures made on the signer's own device: ES256 and WebAuthn assertions."""
import base64
import json

from actmark.core import (build_checkpoint, build_fact, build_record, build_webauthn_proof, generate_es256_keypair,
                          make_item, ref_of, sign_ref, verify_bundle, verify_ref, webauthn_assertion,
                          webauthn_challenge)
from actmark.core.signing import check_webauthn

from actmark.core.replay import Replay

T = "2027-03-{:02d}T00:00:00Z".format


def world(party):
    r, items = Replay(), []

    def add(signer, data, at):
        kind = "record" if "record_type" in data else "object"
        for k, d in ((kind, data), ("proof", signer.sign(data))):
            r.feed(make_item(k, d), at)
            items.append({"kind": k, "id": ref_of(d), "data": d, "received_at": at})
        return ref_of(data)

    def join(name):
        p = party(name)
        add(p, p.entity, T(1))
        return p
    return r, items, add, join


def device_key_added(c, public_key, key_id="passkey-1"):
    return build_record("key_added", "entity", c.ref, c.ref, nonce=True,
                        payload={"verification_method": {"key_id": key_id, "algorithm": "ES256", "public_key": public_key}})


def webauthn(entity_ref, private, target, target_type, key_id="passkey-1", **kw):
    return build_webauthn_proof(ref_of(target), target_type, entity_ref, key_id, webauthn_assertion(private, ref_of(target), **kw))


def feed(r, items, data, kind, at):
    r.feed(make_item(kind, data), at)
    items.append({"kind": kind, "id": ref_of(data), "data": data, "received_at": at})


def test_es256_signs_and_verifies_like_any_other_algorithm():
    private, public = generate_es256_keypair()
    target = "sha256:" + "ab" * 32
    signature = sign_ref(private, target, "ES256")
    assert verify_ref(public, target, signature, "ES256")
    assert not verify_ref(public, "sha256:" + "cd" * 32, signature, "ES256")
    other_private, other_public = generate_es256_keypair()
    assert not verify_ref(other_public, target, signature, "ES256")
    assert not verify_ref("not a key", target, signature, "ES256")


def test_a_webauthn_assertion_is_bound_to_the_target_the_type_and_user_presence():
    private, public = generate_es256_keypair()
    target, other = "sha256:" + "11" * 32, "sha256:" + "22" * 32
    good = webauthn_assertion(private, target)
    ok, reason, facts = check_webauthn(public, "ES256", target, good)
    assert ok and facts["user_verified"] and facts["origin"] == "https://example.com"
    assert check_webauthn(public, "ES256", other, good)[1] == "the webauthn challenge is not this target"

    client = json.loads(base64.b64decode(good["client_data_json"]))
    for change, reason in [({"type": "webauthn.create"}, "client data is not a webauthn assertion"),
                           ({"challenge": webauthn_challenge(other)}, "the webauthn challenge is not this target")]:
        forged = {**good, "client_data_json": base64.b64encode(json.dumps({**client, **change}).encode()).decode()}
        assert check_webauthn(public, "ES256", target, forged)[1] == reason
    absent = webauthn_assertion(private, target)
    data = bytearray(base64.b64decode(absent["authenticator_data"]))
    data[32] = 0x04                                          # user verified bit, but nobody present
    absent["authenticator_data"] = base64.b64encode(bytes(data)).decode()
    assert check_webauthn(public, "ES256", target, absent)[1] == "the authenticator did not report the user as present"
    tampered = {**good, "authenticator_data": base64.b64encode(bytes(37)).decode()}
    assert check_webauthn(public, "ES256", target, tampered)[0] is False
    assert check_webauthn(public, "Ed25519", target, good)[1].startswith("unsupported algorithm")


def test_a_device_signature_counts_only_with_a_key_that_belongs_to_the_signer_at_that_point(party):
    r, items, add, join = world(party)
    c = join("C")
    private, public = generate_es256_keypair()
    claim = build_fact(c.ref, "I agree to version 3")
    feed(r, items, claim, "object", T(2))
    feed(r, items, webauthn(c.ref, private, claim, "claim"), "proof", T(2))
    assert r.signatures[ref_of(claim)][0]["reason"] == "key does not belong to the signer"

    added = device_key_added(c, public)
    add(c, added, T(3))                                       # the entity's existing key installs the device key
    later = build_fact(c.ref, "I agree to version 4")
    feed(r, items, later, "object", T(4))
    feed(r, items, webauthn(c.ref, private, later, "claim"), "proof", T(4))
    entry = r.signatures[ref_of(later)][0]
    assert entry["valid"] and entry["method"] == "webauthn" and entry["user_verified"] is True
    assert r.issuer_signatures(ref_of(later)), "a device signature is a signature of the issuer"


def _bundle(items, subject, operator, add):
    checkpoint = build_checkpoint(operator.ref, len(items), "sha256:" + "0" * 64)
    add(operator, checkpoint, T(9))
    return {"bundle_version": "1", "subject": subject, "timestamps": {}, "items": list(items),
            "log": [{"checkpoint_ref": ref_of(checkpoint), "inclusion": {}}]}


# ---- RFC 3161 time-stamps --------------------------------------------------------

def test_an_rfc3161_token_is_checked_offline_and_names_its_authority():
    import json as _json
    import pathlib

    import pytest
    pytest.importorskip("asn1crypto")
    from actmark.core.ids import ref_digest
    from actmark.timestamp.check import check_attestation
    from actmark.timestamp.rfc3161 import inspect

    fixture = _json.loads((pathlib.Path(__file__).parent / "fixtures" / "rfc3161-digicert.json").read_text())
    target = "sha256:" + fixture["digest"]
    result = check_attestation("rfc3161", target, fixture["token"])
    assert result["status"] == "anchored" and result["detail"]["time"] == "2026-12-10T03:51:20Z"
    assert "DigiCert" in result["detail"]["tsa"] and len(result["detail"]["tsa_certificate_sha256"]) == 64
    token = base64.b64decode(fixture["token"])
    with pytest.raises(ValueError, match="different digest"):
        inspect(ref_digest("sha256:" + "00" * 32), token)
    tampered = bytearray(token)
    tampered[-10] ^= 1
    with pytest.raises(ValueError):
        inspect(ref_digest(target), bytes(tampered))
