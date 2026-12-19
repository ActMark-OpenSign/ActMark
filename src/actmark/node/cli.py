"""Command line of the reference log node.

  actmark-node init  --dir DATA [--name NAME]     create the operator key, the node token and an empty log
  actmark-node serve --dir DATA [--host H] [--port P] [--interval S] [--ots] [--rfc3161 URL] [--local-dev-timestamps]
  actmark-node cycle --dir DATA [...providers]    checkpoint now and drive the time anchors once
  actmark-node status --dir DATA                  log size, latest checkpoint, anchors
  actmark-node backup --dir DATA --out FILE       a consistent copy of node.db while the node runs, then checked

The data directory holds ``node.db`` (the log) and ``node.json`` (the operator's private key and the node token).
Back up both, apart: ``node.db`` with ``backup`` (copying the file of a running node can miss what is still in its
write-ahead log), ``node.json`` encrypted and kept secret. Losing the key does not invalidate anything already signed,
but the node can not sign new checkpoints with it. Keep the data directory outside any source repository.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any

from ..core import generate_keypair
from ..core.policy import LogPolicy
from .service import LogNode
from .store import Store


def _config_path(data: Path) -> Path:
    return data / "node.json"


def init(data: Path, name: str) -> dict[str, Any]:
    data.mkdir(parents=True, exist_ok=True)
    path = _config_path(data)
    if path.exists():
        raise SystemExit(f"{path} exists already: refusing to replace an operator key")
    private_key, _ = generate_keypair()
    config = {"actmark_node": 1, "name": name, "operator_private_key": private_key, "token": "amn_" + secrets.token_urlsafe(32)}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)
    node = open_node(data)
    return {"operator_ref": node.operator_ref, "config": str(path), "token": config["token"]}


def load_config(data: Path) -> dict[str, Any]:
    path = _config_path(data)
    if not path.exists():
        raise SystemExit(f"no {path}: run 'actmark-node init --dir {data}' first")
    config = json.loads(path.read_text(encoding="utf-8"))
    if config.get("actmark_node") != 1:
        raise SystemExit(f"{path} is not an actmark-node configuration")
    return config


def providers_from(args: argparse.Namespace) -> list[Any]:
    out: list[Any] = []
    if getattr(args, "ots", False):
        from ..timestamp.ots import OpenTimestampsProvider
        out.append(OpenTimestampsProvider())
    if getattr(args, "rfc3161", None):
        from ..timestamp.rfc3161 import Rfc3161Provider
        out.append(Rfc3161Provider(args.rfc3161))
    if getattr(args, "local_dev_timestamps", False):
        from ..timestamp.base import LocalDevProvider
        out.append(LocalDevProvider())
    return out


def open_node(data: Path, providers: list[Any] | None = None, *, read_only: bool = False) -> LogNode:
    config = load_config(data)
    try:
        policy = LogPolicy.from_mapping(config.get("policy"))     # optional section of node.json
    except ValueError as exc:
        raise SystemExit(f"{_config_path(data)}: {exc}") from None
    if read_only and not (data / "node.db").exists():
        raise SystemExit(f"no {data / 'node.db'}: a read-only node serves an existing log")
    store = Store(str(data / "node.db"), read_only=read_only)
    try:
        return LogNode(store, config["operator_private_key"], name=config.get("name") or "ActMark reference log node",
                       providers=providers or [], policy=policy)
    except ValueError as exc:                        # an archive that needs a writable copy first
        store.close()
        raise SystemExit(f"{data / 'node.db'}: {exc}") from None


def backup(data: Path, out: Path) -> dict[str, Any]:
    """Copy the log consistently while it may be running, then open the copy and check it against the original:
    item count, operator, latest checkpoint, and that the oldest entry still verifies from the copy."""
    if out.exists():
        raise SystemExit(f"{out} exists already: refusing to overwrite a backup")
    node = open_node(data)
    node.store.backup(str(out))
    copy = Store(str(out), read_only=True)
    try:
        original = {"items": node.store.count(), "checkpoint": (node.store.latest_checkpoint() or (None,))[0]}
        copied = {"items": copy.count(), "checkpoint": (copy.latest_checkpoint() or (None,))[0]}
        restored = LogNode(copy, load_config(data)["operator_private_key"], name=node.info().get("name", ""))
        sample = restored.verify(node.operator_ref)
    finally:
        copy.close()
    ok = original == copied and restored.operator_ref == node.operator_ref and sample.get("signed_by_issuer")
    if not ok:
        raise SystemExit(f"the copy in {out} does not match the log: {original} vs {copied}")
    return {"out": str(out), **copied, "operator_ref": restored.operator_ref, "oldest_entry_verifies": True,
            "note": "node.json is not in this copy: back it up separately, encrypted"}


def _print(value: Any) -> None:
    json.dump(value, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="actmark-node", description="Reference ActMark log node (single operator, SQLite)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "serve", "cycle", "status", "backup"):
        p = sub.add_parser(name)
        p.add_argument("--dir", default=os.environ.get("ACTMARK_NODE_DIR", "actmark-node-data"), type=Path)
        if name == "init":
            p.add_argument("--name", default="ActMark reference log node", help="public name of the log operator")
        if name in ("serve", "cycle"):
            p.add_argument("--ots", action="store_true", help="anchor checkpoints in Bitcoin through OpenTimestamps")
            p.add_argument("--rfc3161", metavar="URL", help="also time-stamp checkpoints with this RFC 3161 TSA")
            p.add_argument("--local-dev-timestamps", action="store_true",
                           help="self-issued time stamps for development; they prove nothing to anyone else")
        if name == "backup":
            p.add_argument("--out", type=Path, required=True, help="the file to write the copy to (must not exist)")
        if name == "serve":
            p.add_argument("--host", default="127.0.0.1")
            p.add_argument("--port", type=int, default=8700)
            p.add_argument("--interval", type=float, default=60.0, help="seconds between checkpoint cycles (0: never)")
            p.add_argument("--read-only", action="store_true",
                           help="an archive: the database opened read-only, every write refused, no checkpoint cycle")
    args = parser.parse_args(argv)

    if args.command == "init":
        _print(init(args.dir, args.name))
        return 0
    if args.command == "backup":
        _print(backup(args.dir, args.out))
        return 0
    if args.command == "status":
        node = open_node(args.dir)
        _print({**node.info(), "checkpoint": node.latest_checkpoint(), "anchors": node.store.stamp_counts()})
        return 0
    providers = providers_from(args)
    read_only = getattr(args, "read_only", False)
    node = open_node(args.dir, providers, read_only=read_only)
    if args.command == "cycle":
        _print(node.run_cycle())
        return 0

    from .http import serve
    config = load_config(args.dir)
    server = serve(node, None if args.read_only else config["token"], args.host, args.port)
    stop = threading.Event()

    def worker() -> None:
        while not stop.wait(args.interval):
            try:
                node.run_cycle()
            except Exception as exc:  # keep serving; the next cycle tries again
                print(f"cycle failed: {type(exc).__name__}: {exc}", file=sys.stderr)

    if args.interval > 0 and not read_only:      # a read-only node changes nothing, not even by its own cycle
        threading.Thread(target=worker, daemon=True).start()
    print(f"actmark-node: operator {node.operator_ref} on http://{args.host}:{server.server_port} "
          f"(anchors: {', '.join(node.providers) or 'none'})", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        time.sleep(0)
    return 0


def run() -> int:
    return main()


if __name__ == "__main__":
    raise SystemExit(main())
