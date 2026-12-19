"""Each question a verification answers, answered on its own.

Every question has its own answer (passed, failed, insufficient, unsupported), and the verdict is "passed" only
when all the decisive ones are. Intact content signed by the issuer's key does not by itself mean that the key was
still valid, that the time is proven or that nothing was left out."""
import copy
import json
import threading

import pytest

from actmark.core import build_fact, build_record, build_signature, generate_keypair, make_item, ref_of, verify_bundle
from actmark.core.replay import Replay
from actmark.core.verify import _time_check, apply_published
from actmark.node import LogNode, Store
from actmark.node.http import serve
from actmark.sdk import Client
from actmark.timestamp.base import LocalDevProvider

T = "2027-02-{:02d}T00:00:00Z".format
TOKEN = "amn_test-token"


def bundle_of(items, subject):
    return {"bundle_version": "1", "subject": subject, "timestamps": {}, "items": items}


def test_a_bundle_that_leaves_out_a_revocation_can_not_prove_the_key_was_valid(party):
    """Key registered (100), revoked (200), then a signature with it (300). A bundle that shows 100 and 300 only
    verifies the signature, and must not say the key was authorized."""
    me = party("Signer")
    items = [{"kind": "object", "id": ref_of(me.entity), "data": me.entity, "received_at": T(1)},
             {"kind": "proof", "id": None, "data": me.sign(me.entity), "received_at": T(1)}]
    items[1]["id"] = ref_of(items[1]["data"])
    revoke = build_record("key_revoked", "entity", me.ref, me.ref, payload={"key_id": "key-1"}, nonce=True)
    fact = build_fact(me.ref, "signed after the key was revoked")
    late = [{"kind": "object", "id": ref_of(fact), "data": fact, "received_at": T(3)},
            {"kind": "proof", "id": ref_of(me.sign(fact)), "data": me.sign(fact), "received_at": T(3)}]
    honest = items + [{"kind": "record", "id": ref_of(revoke), "data": revoke, "received_at": T(2)},
                      {"kind": "proof", "id": ref_of(me.sign(revoke)), "data": me.sign(revoke), "received_at": T(2)}] + late
    assert verify_bundle(bundle_of(honest, ref_of(fact)))["checks"]["signature"]["status"] == "failed"

    report = verify_bundle(bundle_of(items + late, ref_of(fact)))          # the revocation left out
    checks = report["checks"]
    assert report["ok"], "the old, narrow meaning: intact and signed"
    assert checks["signature"]["status"] == "passed"
    assert checks["key_authorization"]["status"] == "insufficient" and "revocation" in checks["key_authorization"]["why"]
    assert report["verdict"] == "insufficient"
    assert "The bundle shows the signing key valid when it signed, but can not show that no revocation was left out." in report["summary"]


@pytest.fixture()
def log(tmp_path):
    key, _ = generate_keypair()
    node = LogNode(Store(str(tmp_path / "node.db")), key, name="Test log", providers=[LocalDevProvider()])
    server = serve(node, TOKEN, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield node, Client.http(f"http://127.0.0.1:{server.server_port}", api_key=TOKEN)
    server.shutdown()
    server.server_close()


def test_a_log_refuses_a_signature_made_with_a_revoked_key(log):
    """What makes "key_authorization: passed" hold under a checkpoint: an honest log never takes the 300th item."""
    from actmark.sdk import ActMarkError
    node, c = log
    old = c.register("Signer")
    c.attest(old, "before")
    c.rotate_key(old, "key-2")
    with pytest.raises(ActMarkError):
        c.attest(old, "with the revoked key")


def test_a_checkpointed_bundle_passes_order_and_key_but_not_time_without_a_trusted_source(log):
    node, c = log
    me = c.register("Merchant A")
    ref = c.attest(me, "SKU X is priced at 19.90 USD", audience="public")["id"]
    node.run_cycle()
    report = c.verify(ref)
    checks = report["checks"]
    assert [checks[k]["status"] for k in ("integrity", "signature", "order")] == ["passed"] * 3
    assert checks["order"]["rests_on"] == [node.operator_ref]
    # a checkpoint proves where the items shown sit, not that the key's history is complete
    assert checks["key_authorization"]["status"] == "insufficient"
    relied = verify_bundle(c.bundle(ref), trust={"key_history_operators": [node.operator_ref]})
    assert relied["checks"]["key_authorization"]["status"] == "passed"
    assert relied["checks"]["key_authorization"]["rests_on"] == [node.operator_ref]
    # a development time-stamp is the operator's own word: never a confirmed time
    assert checks["time"]["status"] == "insufficient"
    assert checks["independent_comparison"]["status"] == "insufficient"
    assert checks["latest_version"]["status"] == "insufficient"
    assert report["verdict"] == "insufficient"
    # a reader who names other operators does not take this one's order
    other = verify_bundle(c.bundle(ref), trust={"log_operators": ["sha256:" + "ab" * 32]})
    assert other["checks"]["order"]["status"] == "insufficient" and other["checks"]["key_authorization"]["status"] == "insufficient"
    # compared with the operator's published history: the operator's own word, so not an independent comparison
    matched = apply_published(copy.deepcopy(report), {"ok": True, "matched": [{"tree_size": 1}], "problems": []})
    assert matched["checks"]["published_history"]["status"] == "passed"
    assert matched["checks"]["independent_comparison"]["status"] == "insufficient"
    assert "It matches the record the log operator published." in matched["summary"]
    # an uncovered checkpoint, a conflict and an unreadable file are told apart, and none of
    # them is called an independent comparison
    from actmark.sdk import check_published
    bundle = c.bundle(ref)
    cp = next(e["data"]["content"] for e in bundle["items"] if e["id"] == bundle["log"][0]["checkpoint_ref"])
    line = {"checkpoint_ref": bundle["log"][0]["checkpoint_ref"], "tree_size": cp["tree_size"], "root_hash": cp["root_hash"]}
    other = dict(line, checkpoint_ref="sha256:" + "cd" * 32, root_hash="ef" * 32)
    assert check_published(bundle, [json.dumps(line)])["status"] == "matched"
    assert check_published(bundle, "")["status"] == "not_covered"
    assert check_published(bundle, [json.dumps(line), json.dumps(other)])["status"] == "conflict"
    assert check_published(bundle, ["{not json"])["status"] == "input_error"
    # a line for this checkpoint under another operator: not this operator's history
    elsewhere = dict(line, issuer_ref="sha256:" + "ab" * 32)
    assert check_published(bundle, [json.dumps(elsewhere)])["status"] == "input_error"
    assert check_published(bundle, [json.dumps(dict(line, issuer_ref=cp["issuer_ref"]))])["status"] == "matched"
    # two files whose last and first lines would have run into one: read one by one
    assert check_published(bundle, [json.dumps(line), json.dumps(line)])["status"] == "matched"
    for comparison, status in ((check_published(bundle, ""), "insufficient"),
                               (check_published(bundle, ["{not json"]), "insufficient"),
                               (check_published(bundle, [json.dumps(other), json.dumps(line)]), "failed")):
        folded = apply_published(copy.deepcopy(report), comparison)
        assert folded["checks"]["published_history"]["status"] == status
        assert folded["checks"]["independent_comparison"]["status"] == "insufficient"
        assert not any("two versions" in x for x in folded["summary"])


def stamp(provider, detail, *, via=None, checked=True, status="anchored"):
    return {"proof_id": "sha256:" + "11" * 32, "provider": provider, "status": status, "detail": detail,
            "checked_locally": checked, **({"via_checkpoint": via} if via else {})}


CP = "sha256:" + "cc" * 32


def time_of(stamps, *, covers_signature=True, trust=None):
    report = {"timestamps": stamps, "log": [{"checkpoint_ref": CP, "covers_content": True, "covers_signature": covers_signature}]}
    return _time_check(report, trust or {})


def test_a_time_is_confirmed_only_from_a_source_the_reader_trusts():
    tsa = {"tsa": "Example TSA", "tsa_certificate_sha256": "ab" * 32, "time": "2027-02-01T00:00:00Z"}
    assert time_of([stamp("rfc3161", tsa, via=CP)])["status"] == "insufficient"                       # not trusted
    trusted = time_of([stamp("rfc3161", tsa, via=CP)], trust={"time_authorities": ["ab" * 32]})
    assert trusted["status"] == "passed" and trusted["signature"]["status"] == "passed"
    assert time_of([stamp("rfc3161", tsa, via=CP, checked=False)], trust={"time_authorities": ["ab" * 32]})["status"] == "insufficient"
    # covers only the content, not the signature: the content existed, the signing time is not confirmed
    content_only = time_of([stamp("rfc3161", tsa)], trust={"time_authorities": ["ab" * 32]})
    assert content_only["content"]["status"] == "passed" and content_only["status"] == "insufficient"
    # Bitcoin: confirmed only against a block header the reader supplies
    ots = {"bitcoin_block_height": 900000, "bitcoin_merkle_roots": {"900000": "de" * 32}}
    assert time_of([stamp("opentimestamps", ots, via=CP)])["status"] == "insufficient"
    assert time_of([stamp("opentimestamps", ots, via=CP)], trust={"bitcoin_block_headers": {"900000": "ef" * 32}})["status"] == "insufficient"
    assert time_of([stamp("opentimestamps", ots, via=CP)], trust={"bitcoin_block_headers": {900000: "DE" * 32}})["status"] == "passed"
    assert time_of([stamp("opentimestamps", {}, via=CP, status="pending")])["status"] == "insufficient"
    assert time_of([stamp("local-dev", {"time": "x"}, via=CP)], trust={"time_authorities": ["ab" * 32]})["status"] == "insufficient"


def test_a_time_is_worded_for_what_it_covers():
    """"No later than", never the exact moment, and the signature or only the content."""
    from actmark.core.verify import summarize
    tsa = {"tsa": "Example TSA", "tsa_certificate_sha256": "ab" * 32, "time": "2027-02-01T00:00:00Z"}
    trust = {"time_authorities": ["ab" * 32]}
    signed = time_of([stamp("rfc3161", tsa, via=CP)], trust=trust)
    assert signed["why"].startswith("this signature existed no later than 2027-02-01T00:00:00Z")
    assert signed["signature"]["at"] == "2027-02-01T00:00:00Z" and "Example TSA" in signed["signature"]["source"]
    # a pinned certificate is named as such, with what was not checked
    assert "chain, revocation status and policy were not checked" in signed["signature"]["source"]
    lines = summarize({"time": signed})
    assert any("signature existed no later than 2027-02-01T00:00:00Z" in x and "not the moment of signing" in x
               for x in lines)
    content_only = time_of([stamp("rfc3161", tsa)], trust=trust)
    lines = summarize({"time": content_only})
    assert "A time proof from a source you trust covers the content, not the signature." in lines
    assert not any("signature existed" in x for x in lines)


def test_a_bitcoin_proof_shows_inclusion_and_gives_the_header_time_for_reference_only():
    """Inclusion in block H; the header's time only for reference; never the bundle's word; every
    matching block is looked at, the lowest first."""
    from actmark.core.verify import _what_is_missing, summarize
    ots = {"bitcoin_block_height": 900001, "bitcoin_merkle_roots": {"900001": "ef" * 32, "900000": "de" * 32},
           "bitcoin_block_time": "1999-01-01T00:00:00Z"}
    root_only = time_of([stamp("opentimestamps", ots, via=CP)], trust={"bitcoin_block_headers": {"900000": "de" * 32}})
    sig = root_only["signature"]
    assert root_only["status"] == "passed" and sig["at"] is None and sig["block_height"] == 900000
    assert sig["block_time"] is None, "never the bundle's word for the time"
    assert "no exact time follows" in root_only["why"]
    both = time_of([stamp("opentimestamps", ots, via=CP)],
                   trust={"bitcoin_block_headers": {900001: "EF" * 32,
                                                    900000: {"merkle_root": "DE" * 32, "time": 1797500000}}})
    sig = both["signature"]
    assert sig["block_height"] == 900000 and sig["block_time"] == "2026-12-17T09:33:20Z" and sig["at"] is None
    assert "for reference only: it does not establish when it was signed" in both["why"]
    assert sig["proofs"][0]["also_in_blocks"] == [900001]
    lines = summarize({"time": both})
    assert "The signature is included in Bitcoin block 900000, by a header you trust; no exact time follows from that." in lines
    # a proof not checked here: what is missing is a local check, not a trusted source
    unchecked = time_of([stamp("opentimestamps", ots, via=CP, checked=False)])
    report = {"integrity": True}
    assert _what_is_missing("time", unchecked, report)["missing"] == "a time proof checked by this verifier"
    untrusted = time_of([stamp("opentimestamps", ots, via=CP)])
    assert _what_is_missing("time", untrusted, report)["missing"] == "a time source you trust"
    pending = time_of([stamp("opentimestamps", {}, via=CP, status="pending")])
    assert _what_is_missing("time", pending, report)["missing"] == "a completed time proof"


def test_the_report_tells_what_was_given_from_what_was_used():
    """A source the reader named but no check used is not listed as relied on."""
    from actmark.core import build_entity, generate_keypair as gen
    priv, pub = gen()
    entity = build_entity(pub)
    bundle = bundle_of([{"kind": "object", "id": ref_of(entity), "data": entity, "received_at": T(1)},
                        {"kind": "proof", "id": ref_of(sig := build_signature(entity, ref_of(entity), priv)),
                         "data": sig, "received_at": T(1)}], ref_of(entity))
    empty = {"log_operators": [], "key_history_operators": [], "time_authorities": [], "bitcoin_block_headers": []}
    report = verify_bundle(bundle)
    assert report["relied_on"] == report["trust_given"] == empty
    report = verify_bundle(bundle, trust={"time_authorities": ["ab" * 32], "bitcoin_block_headers": {1: "00" * 32}})
    assert report["trust_given"]["time_authorities"] == ["ab" * 32] and report["trust_given"]["bitcoin_block_headers"] == ["1"]
    assert report["relied_on"] == empty, "named, but no proof used them"
    tsa = {"tsa": "Example TSA", "tsa_certificate_sha256": "ab" * 32, "time": "2027-02-01T00:00:00Z"}
    used = time_of([stamp("rfc3161", tsa, via=CP)], trust={"time_authorities": ["ab" * 32]})
    assert used["signature"]["used"] and used["signature"]["proofs"][0]["source"] == {"time_authorities": "ab" * 32}


def test_co_signers_are_reported_when_the_object_has_them(party):
    owner, named, stranger = party("Owner"), party("Named"), party("Stranger")
    r, items = Replay(), []

    def add(signer, data, at, *others):
        kind = "record" if "record_type" in data else "object"
        for k, d in ((kind, data), ("proof", signer.sign(data)), *(("proof", o.sign(data)) for o in others)):
            r.feed(make_item(k, d), at)
            items.append({"kind": k, "id": ref_of(d), "data": d, "received_at": at})
    for p in (owner, named, stranger):
        add(p, p.entity, T(1))
    fact = build_fact(owner.ref, "a contract")
    add(owner, fact, T(2), named, stranger)
    add(owner, build_record("signers_named", "claim", ref_of(fact), owner.ref, payload={"signers": [named.ref]}, nonce=True), T(3))
    co = verify_bundle(bundle_of(items, ref_of(fact)))["checks"]["co_signers"]
    # signed before being named: not a signer yet, and not an unnamed signer either
    assert co["status"] == "passed" and named.ref not in co["signers"] and co["unnamed_signers"] == [stranger.ref]
    assert co["signed_before_named"] == [named.ref] and co["invited"] == [named.ref]
    again = named.sign(fact, created_at=T(4))
    r.feed(make_item("proof", again), T(4))
    items.append({"kind": "proof", "id": ref_of(again), "data": again, "received_at": T(4)})
    co = verify_bundle(bundle_of(items, ref_of(fact)))["checks"]["co_signers"]
    assert named.ref in co["signers"] and co["signed_before_named"] == [] and co["invited"] == []


def test_the_check_vectors_are_what_the_reference_says():
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, str(root / "conformance" / "generate_check_vectors.py"), "--check"],
                            capture_output=True, text=True, cwd=root)
    assert result.returncode == 0, result.stdout + result.stderr
