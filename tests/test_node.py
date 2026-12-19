"""The reference log node, end to end over HTTP with the public SDK, and the properties a log must keep."""
from __future__ import annotations

import threading

import pytest

from actmark.core import build_fact, build_signature, generate_keypair, ref_of, verify_bundle
from actmark.core.ids import ref_digest
from actmark.core.merkle import leaf_hash, root_from_path, verify_consistency
from actmark.node import PUBLIC, LogNode, NotFound, Rejected, Store
from actmark.node.http import serve
from actmark.sdk import ActMarkError, Client
from actmark.timestamp.base import LocalDevProvider

TOKEN = "amn_test-token"


@pytest.fixture()
def world(tmp_path):
    key, _ = generate_keypair()
    node = LogNode(Store(str(tmp_path / "node.db")), key, name="Test log", providers=[LocalDevProvider()])
    server = serve(node, TOKEN, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    yield {"node": node, "url": url, "key": key, "path": tmp_path / "node.db",
           "writer": Client.http(url, api_key=TOKEN), "public": Client.http(url)}
    server.shutdown()
    server.server_close()


def test_attest_checkpoint_anchor_and_verify_offline(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    ref = c.attest(me, "SKU X is priced at 19.90 USD", audience="public")["id"]
    node.run_cycle()
    report = c.verify(ref)
    assert report["ok"], report["problems"]
    assert report["signed_by_issuer"] and report["anchored"] and report["order_verified"]
    assert report["issuer_name"] == "Merchant A"
    assert [entry["issuer_ref"] for entry in report["log"]] == [node.operator_ref]
    # anyone can fetch and verify a public claim; the node's opinion is not consulted
    bundle = world["public"].bundle(ref)
    assert verify_bundle(bundle)["ok"]


def test_private_is_indistinguishable_from_unknown(world):
    c = world["writer"]
    me = c.register("Merchant A")
    private = c.attest(me, "only for me")["id"]
    unknown = "sha256:" + "ab" * 32
    for ref in (private, unknown):
        with pytest.raises(ActMarkError) as exc:
            world["public"].get(ref)
        assert exc.value.args[0] == "not found"
    assert c.get(private)["id"] == private   # the operator reads it


def test_writes_need_the_token(world):
    with pytest.raises(ActMarkError) as exc:
        world["public"].register("Somebody")
    assert "token" in exc.value.args[0]
    with pytest.raises(ActMarkError):
        Client.http(world["url"], api_key="amn_wrong").register("Somebody")


def test_refuses_what_a_log_must_refuse(world):
    node = world["node"]
    private_key, public_key = generate_keypair()
    from actmark.core import build_entity
    entity = build_entity(public_key)
    me = ref_of(entity)
    with pytest.raises(Rejected, match="own keys"):
        node.submit([{"kind": "object", "data": entity}])
    node.submit([{"kind": "object", "data": entity}, {"kind": "proof", "data": build_signature(entity, me, private_key)}])
    fact = build_fact(me, "unsigned", True, nonce=True)
    with pytest.raises(Rejected, match="signature of its issuer"):
        node.submit([{"kind": "object", "data": fact}])
    other_key, _ = generate_keypair()
    with pytest.raises(Rejected):
        node.submit([{"kind": "object", "data": fact}, {"kind": "proof", "data": build_signature(fact, me, other_key)}])
    from actmark.core import build_checkpoint
    with pytest.raises(Rejected, match="log operator"):
        node.submit([{"kind": "object", "data": build_checkpoint(me, 1, "sha256:" + "00" * 32)}])


def test_inclusion_and_consistency_proofs(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    first_ref = c.attest(me, "one", audience="public")["id"]
    node.run_cycle()
    earlier = c.checkpoint()
    for i in range(5):
        c.attest(me, f"more {i}", audience="public")
    node.run_cycle()
    assert c.log_extends(earlier)["extends"] is True
    proof = world["public"].inclusion_proof(first_ref)
    root = root_from_path(leaf_hash(first_ref), proof["index"], proof["tree_size"], [bytes.fromhex(h) for h in proof["path"]])
    assert root == ref_digest(proof["root_hash"])
    later = c.checkpoint()
    cons = node.consistency_proof(earlier["tree_size"], later["tree_size"])
    assert verify_consistency(earlier["tree_size"], later["tree_size"], ref_digest(earlier["root_hash"]),
                              ref_digest(later["root_hash"]), [bytes.fromhex(h) for h in cons["path"]])
    # a checkpoint with a different root at the same size would be a fork: the client sees it
    forged = {**earlier, "root_hash": "sha256:" + "11" * 32}
    assert c.log_extends(forged)["extends"] is False


def test_nothing_new_means_no_new_checkpoint(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    c.attest(me, "one", audience="public")
    assert node.run_cycle()["checkpoint"] is not None
    assert node.run_cycle()["checkpoint"] is None


def test_what_is_signed_is_not_withdrawn_or_erased(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    ref = c.attest(me, "a mistake", audience="public")["id"]
    from actmark.core import build_record
    for record_type in ("withdrawn", "erased"):     # no record type withdraws anything; only a profile can be erased
        record = build_record(record_type, "claim", ref, me.entity_ref, payload={}, nonce=True)
        with pytest.raises(Rejected, match="unknown type|does not erase"):
            node.submit([{"kind": "record", "data": record},
                         {"kind": "proof", "data": build_signature(record, me.entity_ref, me.private_key, key_id=me.key_id)}])
    assert c.get(ref)["id"] == ref
    # a profile (a name) may still be erased, for privacy law; what the entity signed stays valid
    c.erase_profile(me, "please forget my name")
    node.run_cycle()
    report = c.verify(ref)
    assert report["ok"] and report["issuer_name"] is None


def test_versions_are_only_appended(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    v1 = c.attest(me, "SKU X costs 19.90", audience="public")["id"]
    v2 = c.revise(me, v1, "SKU X costs 18.90", audience="public")["id"]
    assert [v["ref"] for v in c.versions(v1)] == [v1, v2]
    assert [v["latest"] for v in c.versions(v2)] == [False, True]
    with pytest.raises(ActMarkError, match="already has a next version"):
        c.revise(me, v1, "a fork")                      # only after the latest
    stranger = c.register("Somebody else")
    with pytest.raises(ActMarkError, match="only the issuer"):
        c.revise(stranger, v2, "not mine to change")
    v3 = c.revise(me, v2, "SKU X costs 17.90")["id"]  # private
    node.run_cycle()
    assert c.verify(v1)["ok"] and c.verify(v2)["ok"], "earlier versions stay verifiable"
    seen = world["public"].versions(v1)
    assert [v["ref"] for v in seen] == [v1, v2, None], "a version the reader may not open is counted, not named"
    assert seen[2]["latest"] and seen[2]["level"] is None
    assert [v["ref"] for v in c.versions(v3)] == [v1, v2, v3]


def test_the_log_survives_a_restart_and_refuses_another_key(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    c.attest(me, "one", audience="public")
    node.run_cycle()
    size = node.store.count()
    again = LogNode(Store(str(world["path"])), world["key"])
    assert again.operator_ref == node.operator_ref and again.store.count() == size
    other, _ = generate_keypair()
    with pytest.raises(RuntimeError, match="does not match"):
        LogNode(Store(str(world["path"])), other)


def test_public_reader_gets_public_context_only(world):
    c, node = world["writer"], world["node"]
    me = c.register("Merchant A")
    private = c.attest(me, "private")["id"]
    public = c.attest(me, "public", audience="public")["id"]
    node.run_cycle()
    bundle = node.bundle(public, PUBLIC)
    assert private not in {i["id"] for i in bundle["items"]}
    with pytest.raises(NotFound):
        node.bundle(private, PUBLIC)


def test_the_cli_initialises_a_node(tmp_path, capsys):
    from actmark.node.cli import main
    assert main(["init", "--dir", str(tmp_path / "d"), "--name", "CLI log"]) == 0
    assert (tmp_path / "d" / "node.json").stat().st_mode & 0o077 == 0, "the key file is private"
    assert main(["status", "--dir", str(tmp_path / "d")]) == 0
    out = capsys.readouterr().out
    assert '"log_size": 6' in out
    with pytest.raises(SystemExit):
        main(["init", "--dir", str(tmp_path / "d")])
