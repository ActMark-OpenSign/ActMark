"""Command line for an ActMark log.

  actmark register NAME           create a key pair and register an entity
  actmark attest TEXT             sign and submit a statement
  actmark revise REF TEXT          a new version of a statement (what is signed is never withdrawn)
  actmark verify REF | --bundle FILE [--published HISTORY.jsonl]   (--bundle needs no log at all)
  actmark bundle REF              save a verification bundle

Give the log with --url or ACTMARK_URL, and its token with --api-key or ACTMARK_API_KEY.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable

COMMANDS = ("register", "attest", "revise", "verify", "bundle")


def print_json(value: Any) -> None:
    json.dump(value, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def add_arguments(parser: argparse.ArgumentParser, sub: Any) -> None:
    parser.add_argument("--url", default=os.environ.get("ACTMARK_URL"), help="URL of the log")
    parser.add_argument("--api-key", default=os.environ.get("ACTMARK_API_KEY"), help="the token the log expects for writing")
    parser.add_argument("--identity", default=os.environ.get("ACTMARK_IDENTITY", "identity.json"))
    register = sub.add_parser("register")
    register.add_argument("name")
    register.add_argument("--type", default="organization")
    register.add_argument("--private-name", action="store_true", help="keep the name private; by default it is public")
    attest = sub.add_parser("attest")
    attest.add_argument("text")
    attest.add_argument("--public", action="store_true", help="readable by anyone; the default is private to you")
    revise = sub.add_parser("revise", help="append a new version after the latest one; every version stays")
    revise.add_argument("ref")
    revise.add_argument("text")
    revise.add_argument("--public", action="store_true", help="readable by anyone; the default is private to you")
    verify = sub.add_parser("verify")
    verify.add_argument("ref", nargs="?")
    verify.add_argument("--bundle")
    verify.add_argument("--with", dest="rules", action="append", default=[], metavar="PACKAGE",
                        help="also apply the rules of a package that has enable(), for example actmark.recovery; repeatable")
    verify.add_argument("--published", action="append", default=[], metavar="FILE",
                        help="a published checkpoint history (JSON lines) to compare the package's checkpoints with; repeatable")
    verify.add_argument("--trust", metavar="FILE",
                        help="JSON: {log_operators: [entity refs], key_history_operators: [entity refs], "
                             "time_authorities: [certificate sha256], bitcoin_block_headers: {height: merkle root, or "
                             "{merkle_root, time}}}: "
                             "the parties you rely on")
    bundle = sub.add_parser("bundle")
    bundle.add_argument("ref")
    bundle.add_argument("--out")


def run_command(parser: argparse.ArgumentParser, args: argparse.Namespace,
                client_factory: Callable[[], Any] | None = None) -> int:
    """Run one of COMMANDS. ``client_factory`` supplies a client when no URL is given."""
    from .sdk import Client, Identity, verify_offline

    def client() -> Any:
        if args.url:
            return Client.http(args.url, api_key=args.api_key)
        if client_factory is None:
            parser.error("give the log with --url or ACTMARK_URL")
        return client_factory()

    if args.command == "register":
        if os.path.exists(args.identity):
            parser.error(f"{args.identity} already exists; refusing to overwrite a private key")
        identity = client().register(args.name, entity_type=args.type,
                                     profile_audience=None if args.private_name else "public")
        identity.save(args.identity)
        print_json({"entity_ref": identity.entity_ref, "identity_file": args.identity})
    elif args.command == "attest":
        result = client().attest(Identity.load(args.identity), args.text, audience="public" if args.public else None)
        print_json({"id": result["id"], "visibility": "public" if args.public else "private"})
    elif args.command == "revise":
        out = client().revise(Identity.load(args.identity), args.ref, args.text, audience="public" if args.public else None)
        print_json({"id": out["id"], "follows": out["follows"]})
    elif args.command == "verify":
        for name in args.rules:
            import importlib

            importlib.import_module(name).enable()
        return verify_command(parser, args, client, verify_offline)
    elif args.command == "bundle":
        data = client().bundle(args.ref)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, ensure_ascii=False)
        else:
            print_json(data)
    return 0


def verify_command(parser: argparse.ArgumentParser, args: argparse.Namespace, client: Callable[[], Any],
                   verify_offline: Callable[..., dict[str, Any]]) -> int:
    """``actmark verify``, shared by every command line built on this one."""
    from .core import now_utc as now

    # One flow for a file and for a reference: the same --trust and --published either way.
    # Files are read as text and parsed strictly, so a duplicated key is refused, not silently merged.
    from .core.canonical import CanonicalizationError, parse_strict

    def read(path: str, what: str) -> Any:
        try:
            with open(path, encoding="utf-8") as fh:
                return parse_strict(fh.read())
        except (OSError, CanonicalizationError, ValueError) as exc:
            print(f"actmark verify: {what} {path}: {exc}", file=sys.stderr)
            raise SystemExit(4) from None
    trust = read(args.trust, "trust file") if args.trust else None
    if args.bundle:
        package, as_of = read(args.bundle, "package"), None
    elif args.ref:
        package, as_of = client().bundle(args.ref), now()
    else:
        parser.error("give a reference or --bundle FILE")
        return 2
    report = verify_offline(package, as_of=as_of, trust=trust)
    if args.published:
        from .core.verify import apply_published
        from .sdk import check_published

        texts = []
        for path in args.published:
            try:
                with open(path, encoding="utf-8") as fh:
                    texts.append(fh.read())
            except OSError as exc:
                print(f"actmark verify: published history {path}: {exc}", file=sys.stderr)
                raise SystemExit(4) from None
        report["published"] = check_published(package, texts)
        apply_published(report, report["published"])
    print_json(report)
    # 0: passed; 1: failed; 3: insufficient; 2: a command-line error (as usual); 4: an input file that can not be
    # read. ``ok`` keeps its narrow meaning, for those who read the report.
    return {"passed": 0, "failed": 1}.get(report.get("verdict"), 3)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="actmark", description="ActMark - Self-Proving Agreements and Claims, independently verifiable by anyone, anywhere")
    add_arguments(parser, parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args(argv)
    return run_command(parser, args)


def run(entry: Callable[[], int] = main) -> int:
    """Entry point: like main(), but errors from the log become one clean line instead of a traceback."""
    from .sdk import ActMarkError

    try:
        return entry()
    except ActMarkError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run())
