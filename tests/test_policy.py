"""What a log accepts is its operator's policy; the defaults keep what is signed. Evidence verifies everywhere."""
from __future__ import annotations

import json

import pytest

from actmark.core import build_record, build_signature, generate_keypair, verify_bundle
from actmark.core.policy import LogPolicy
from actmark.node import LogNode, Rejected, Store
from actmark.node.cli import init, open_node
from actmark.sdk import Client
from actmark.timestamp.base import LocalDevProvider



def submit(node, signer, record):
    node.submit([{"kind": "record", "data": record},
                 {"kind": "proof", "data": build_signature(record, signer.entity_ref, signer.private_key, key_id=signer.key_id)}])


@pytest.fixture()
def client_for(tmp_path):
    import threading
    from actmark.node.http import serve
    made = []

    def make(**policy):
        key, _ = generate_keypair()
        node = LogNode(Store(str(tmp_path / f"node{len(made)}.db")), key, providers=[LocalDevProvider()],
                       policy=LogPolicy.from_mapping(policy))
        server = serve(node, "t", "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        made.append(server)
        return node, Client.http(f"http://127.0.0.1:{server.server_port}", api_key="t")
    yield make
    for server in made:
        server.shutdown()
        server.server_close()


def test_the_defaults_are_actmarks_choices():
    p = LogPolicy()
    assert p.erasable_types == ("profile",) and not p.allow_version_branches
    assert (p.max_label_chars, p.max_checkable, p.max_audience, p.max_note_chars) == (200, 16, 64, 2000)
    with pytest.raises(ValueError, match="unknown policy setting"):
        LogPolicy.from_mapping({"max_lable_chars": 500})
    with pytest.raises(ValueError, match="positive whole number"):
        LogPolicy.from_mapping({"max_label_chars": 0})


def test_an_operator_may_let_owners_erase_signed_content(client_for):
    strict, c1 = client_for()
    me = c1.register("Merchant")
    ref = c1.attest(me, "a claim")["id"]
    with pytest.raises(Exception, match="does not erase claim"):
        submit(strict, me, build_record("erased", "claim", ref, me.entity_ref, payload={}, nonce=True))
    lenient, c2 = client_for(erasable_types=["profile", "claim"])
    me2 = c2.register("Merchant")
    ref2 = c2.attest(me2, "a claim under another law")["id"]
    submit(lenient, me2, build_record("erased", "claim", ref2, me2.entity_ref, payload={}, nonce=True))
    assert lenient.info()["policy"]["erasable_types"] == ["profile", "claim"]


def test_an_operator_may_allow_version_branches_and_the_list_keeps_the_main_line(client_for):
    one_line, c1 = client_for()
    me = c1.register("Author")
    v1 = c1.attest(me, "draft", audience="public")["id"]
    c1.revise(me, v1, "draft 2", audience="public")
    with pytest.raises(Exception, match="already has a next version"):
        c1.revise(me, v1, "a branch")
    branching, c2 = client_for(allow_version_branches=True)
    me2 = c2.register("Author")
    w1 = c2.attest(me2, "draft", audience="public")["id"]
    w2 = c2.revise(me2, w1, "draft 2", audience="public")["id"]
    branch = c2.revise(me2, w1, "another draft 2", audience="public")["id"]
    assert [v["ref"] for v in c2.versions(w1)] == [w1, w2], "the main line follows the first follower"
    assert verify_bundle(c2.bundle(branch))["ok"], "the branch is kept and verifies"


def test_size_limits_are_the_logs_and_evidence_from_a_wider_log_verifies_everywhere(client_for):
    narrow, c1 = client_for()
    me = c1.register("Publisher")
    ref = c1.attest(me, "a claim")["id"]
    with pytest.raises(Exception, match="label longer than 200"):
        c1.disclose(me, ref, "public", label="x" * 300)
    wide, c2 = client_for(max_label_chars=500)
    me2 = c2.register("Publisher")
    ref2 = c2.attest(me2, "a claim")["id"]
    c2.disclose(me2, ref2, "public", label="x" * 300)
    assert verify_bundle(c2.bundle(ref2))["ok"], "verifiers do not apply a log's policy"


def test_the_policy_comes_from_node_json(tmp_path):
    init(tmp_path, "Policy log")
    path = tmp_path / "node.json"
    config = json.loads(path.read_text())
    config["policy"] = {"allow_version_branches": True, "max_label_chars": 300}
    path.write_text(json.dumps(config))
    node = open_node(tmp_path)
    assert node.policy.allow_version_branches and node.info()["policy"]["max_label_chars"] == 300
    config["policy"] = {"allow_forks": True}
    path.write_text(json.dumps(config))
    with pytest.raises(SystemExit, match="unknown policy setting"):
        open_node(tmp_path)
