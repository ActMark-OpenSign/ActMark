"""Running a node: backups that hold everything, a read-only archive that stays as it is,
and anchors of a provider no longer configured that do not hold up the others."""
import json
import sqlite3

import pytest

from actmark.core import generate_keypair
from actmark.node import LogNode, Store
from actmark.node.cli import main
from actmark.sdk import Client


def test_a_backup_of_a_running_node_holds_what_is_still_in_its_write_ahead_log(tmp_path, capsys):
    data = tmp_path / "log"
    assert main(["init", "--dir", str(data)]) == 0
    capsys.readouterr()
    from actmark.node.cli import open_node
    node = open_node(data)                           # stays open: its write-ahead log is not checkpointed into node.db
    client = Client(node)
    me = client.register("Example")
    client.attest(me, "kept")
    node.make_checkpoint()
    naive = tmp_path / "copied.db"
    naive.write_bytes((data / "node.db").read_bytes())    # what "copy node.db" gives while it runs
    out = tmp_path / "backup.db"
    assert main(["backup", "--dir", str(data), "--out", str(out)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["items"] == node.store.count() and report["oldest_entry_verifies"]
    with sqlite3.connect(out) as db:
        assert db.execute("SELECT count(*) FROM items").fetchone()[0] == node.store.count()
    with sqlite3.connect(naive) as db:
        try:
            copied = db.execute("SELECT count(*) FROM items").fetchone()[0]
        except sqlite3.OperationalError:             # not even the tables had reached node.db
            copied = 0
    assert copied < node.store.count(), "the plain copy misses what is still in the write-ahead log (the reason for backup)"
    with pytest.raises(SystemExit):
        main(["backup", "--dir", str(data), "--out", str(out)])     # never overwrites a backup
    node.store.close()


def test_a_read_only_node_changes_nothing(tmp_path, capsys):
    data = tmp_path / "log"
    main(["init", "--dir", str(data)])
    from actmark.node.cli import open_node
    node = open_node(data)
    Client(node).register("Example")
    count = node.store.count()
    node.store.close()
    archive = open_node(data, read_only=True)
    assert archive.store.count() == count
    with pytest.raises(sqlite3.OperationalError):
        archive.make_checkpoint()
    archive.store.close()


def test_an_archive_from_an_earlier_version_is_refused_until_a_writable_copy_brings_it_up_to_date(tmp_path):
    """A read-only node can not make the one-time change to version links, so it refuses to serve a log that still
    needs it, and says how to bring it up to date."""
    import shutil
    from actmark.node.cli import open_node
    data = tmp_path / "log"
    main(["init", "--dir", str(data)])
    node = open_node(data)
    Client(node).register("Example")
    node.store._db.execute("DELETE FROM meta WHERE key = 'sealed_versions_by_registration'")   # as an older version left it
    node.store.close()
    with pytest.raises(SystemExit, match="writable copy"):
        open_node(data, read_only=True)
    copy = tmp_path / "copy"
    shutil.copytree(data, copy)
    open_node(copy).store.close()                    # opened writable once: brought up to date
    archive = open_node(copy, read_only=True)
    assert archive.store.up_to_date() and archive.store.count() >= 1
    archive.store.close()


def test_a_log_made_before_versions_were_listed_by_registration_is_relinked_on_open(tmp_path):
    """An existing database: links made by content digest are moved to the registrations, once."""
    path = str(tmp_path / "node.db")
    key = generate_keypair()[0]
    store = Store(path)
    node = LogNode(store, key)
    client = Client(node)
    me = client.register("Example")
    first = client.seal(me, "one", "claim")
    second = client.seal(me, "two", "claim", supersedes=first)
    digest = {ref: json.loads(store.get(ref).item.canonical)["content"]["digest"] for ref in (first, second)}
    # the old way: one link between the two content digests, and no mark that the move was done
    with store._tx() as cur:
        cur.execute("UPDATE version_links SET prev = ?, next = ? WHERE prev = ? AND next = ?",
                    (digest[first], digest[second], first, second))
        cur.execute("DELETE FROM meta WHERE key = 'sealed_versions_by_registration'")
    assert node.versions(first)["count"] == 1, "the old state"
    store.close()
    store = Store(path)
    node = LogNode(store, key)                      # opening the log moves the links
    for ref in (first, second):
        assert node.versions(ref)["count"] == 2
        assert node.verify(ref)["signed_by_issuer"]
    assert store.relink_sealed_versions() == 0, "only once"
    store.close()



def test_stamps_of_a_provider_no_longer_configured_do_not_starve_the_rest():
    from actmark.timestamp.base import LocalDevProvider
    store = Store(":memory:")
    old = LogNode(store, key := generate_keypair()[0], providers=[type("Gone", (LocalDevProvider,), {"name": "gone"})()])
    client = Client(old)
    me = client.register("Example")
    for n in range(3):
        client.attest(me, f"before {n}")
        old.make_checkpoint()                        # queued for "gone"
    node = LogNode(store, key, providers=[LocalDevProvider()])
    client = Client(node)
    client.attest(me, "after")
    node.make_checkpoint()
    counts = node.process_timestamps(limit=2)        # a batch smaller than the stale ones
    assert counts["anchored"] + counts["submitted"] >= 1
    assert counts["waiting_for_provider"] == {"gone": 3}
    store.close()


def test_a_client_on_a_node_in_this_process_reads_like_one_over_http(tmp_path):
    """A client on a node in the same process reads through the node's own methods, with the operator's view, and
    gets what a client over HTTP with the node token gets."""
    import threading
    from http.server import ThreadingHTTPServer
    from actmark.node.http import make_handler
    node = LogNode(Store(str(tmp_path / "log.db")), generate_keypair()[0], providers=[])
    local = Client(node)
    me = local.register("Example")
    written = local.attest(me, "hello")
    ref = next(v for v in written.values() if isinstance(v, str) and v.startswith("sha256:"))
    node.run_cycle()
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(node, "t0ken"))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        remote = Client.http(f"http://127.0.0.1:{server.server_address[1]}", api_key="t0ken")
        assert local.bundle(ref) == remote.bundle(ref)
        assert local.verify(ref)["verdict"] == remote.verify(ref)["verdict"]
        assert local.versions(ref) == remote.versions(ref) and local.history(ref) == remote.history(ref)
        assert local.state(ref) == remote.state(ref) and local.inclusion_proof(ref) == remote.inclusion_proof(ref)
        saved = local.checkpoint()
        assert saved == remote.checkpoint()
        here, there = local.log_extends(saved), remote.log_extends(saved)
        assert here["extends"] == there["extends"] and here["extends"] is not False, (here, there)
    finally:
        server.shutdown()
