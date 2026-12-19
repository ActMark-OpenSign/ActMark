"""Python SDK. Keys never leave the caller: objects are built and signed locally, then submitted.

    from actmark.sdk import Client, Identity
    client = Client.http("http://127.0.0.1:8700", api_key="amn_...")      # the log's token, needed to write
    me = client.register("Merchant A", entity_type="organization")
    me.save("identity.json")
    result = client.attest(me, "SKU X is priced at 19.90 USD")              # private to me
    client.disclose(me, result["id"], "public")                              # or a list of entity references
    report = client.verify(result["id"])                   # fetches a bundle, verifies it offline

Works with any log that serves the API in spec/api.yaml, such as the reference node ``actmark-node``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterable

from ..core import (build_entity, build_fact, build_profile, build_record, build_sealed, build_signature, digest_of,
                    generate_keypair, make_item, now_utc, public_key_of, ref_of, ref_of_bytes, verify_bundle)
from ..core.replay import Replay
from ..timestamp.check import check_attestation, refresh_timestamps  # noqa: F401  (refresh_timestamps: part of the SDK)


class ActMarkError(RuntimeError):
    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class KeyChangeInterrupted(ActMarkError):
    """A key change stopped half way. ``identity`` holds the new key (keep it: it may be in force), ``step`` says
    which step did not complete. Run the change again with the same arguments (and ``save_to``) to finish it."""

    def __init__(self, message: str, *, identity: "Identity", step: str) -> None:
        super().__init__(message)
        self.identity, self.step = identity, step


@dataclass
class Identity:
    """An entity and the private key that controls it. Treat the file like a password."""
    entity_ref: str
    name: str
    key_id: str
    private_key: str
    profile_ref: str | None = None

    def save(self, path: str, *, overwrite: bool = False) -> None:
        """Write the identity to ``path``, readable and writable by its owner only.

        An existing file is left alone unless ``overwrite``; then the new content goes to a private temporary file
        beside it, which replaces the old one in one step, so an interruption leaves either the old file or the whole
        new one, and never a file others can read."""
        if os.path.exists(path) and not overwrite:
            raise FileExistsError(f"{path} exists; pass overwrite=True to replace it")
        directory = os.path.dirname(os.path.abspath(path))
        tmp = os.path.join(directory, f".{os.path.basename(path)}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        try:
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
                json.dump(asdict(self), fh, indent=2, ensure_ascii=False)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    @classmethod
    def load(cls, path: str) -> "Identity":
        with open(path, encoding="utf-8") as fh:
            return cls(**json.load(fh))


class _HttpTransport:
    def __init__(self, base_url: str, timeout: float = 30.0, client: Any = None, api_key: str | None = None) -> None:
        import httpx

        self._http = client or httpx.Client(base_url=base_url.rstrip("/"), timeout=timeout)
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

    def _handle(self, resp: Any) -> Any:
        if resp.status_code >= 400:
            try:
                message = resp.json()["error"]["message"]
            except Exception:
                message = resp.text[:300]
            raise ActMarkError(message, resp.status_code)
        return resp.json()

    def submit(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        return self._handle(self._http.post("/v1/submit", json={"items": items}, headers=self._headers))

    def get(self, path: str, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> Any:
        params = {k: v for k, v in (params or {}).items() if v is not None}
        return self._handle(self._http.get("/v1" + path, headers={**self._headers, **(headers or {})}, params=params or None))

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        return self._handle(self._http.request(method, "/v1" + path, headers=self._headers, json=payload))


class _NodeTransport:
    """A log node in this process (``Client(node)``): the read paths of ``spec/api.yaml`` mapped onto the node's own
    methods, with the operator's view, as a client holding the node token sees over HTTP."""

    _REF = r"(sha256:[0-9a-f]{64})"
    _ROUTES = [
        (re.compile(rf"^/objects/{_REF}$"), lambda n, ref: n.get(ref)),
        (re.compile(rf"^/objects/{_REF}/state$"), lambda n, ref: n.state(ref)),
        (re.compile(rf"^/objects/{_REF}/history$"), lambda n, ref: {"history": n.history(ref)}),
        (re.compile(rf"^/objects/{_REF}/records$"), lambda n, ref: {"records": n.records(ref)}),
        (re.compile(rf"^/objects/{_REF}/proofs$"), lambda n, ref: {"proofs": n.proofs(ref)}),
        (re.compile(rf"^/objects/{_REF}/bundle$"), lambda n, ref: n.bundle(ref)),
        (re.compile(rf"^/objects/{_REF}/versions$"), lambda n, ref: n.versions(ref)),
        (re.compile(rf"^/log/proof/{_REF}$"), lambda n, ref: n.inclusion_proof(ref)),
    ]

    def __init__(self, node: Any) -> None:
        self.node = node

    @staticmethod
    def wraps(transport: Any) -> bool:
        """A node object rather than a transport: it answers by reference, not by path."""
        return not hasattr(transport, "request") and all(
            hasattr(transport, m) for m in ("submit", "bundle", "latest_checkpoint", "consistency_proof", "inclusion_proof"))

    def submit(self, items: Any) -> Any:
        return self.node.submit(items)

    def bundle(self, ref: str) -> Any:
        return self.node.bundle(ref)

    def get(self, path: str, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> Any:
        if path == "/info":
            return self.node.info()
        if path == "/log/checkpoint":
            return self.node.latest_checkpoint() or {"checkpoint_ref": None, "log_size": self.node.store.count()}
        if path == "/log/consistency":
            return self.node.consistency_proof(int((params or {})["first"]), int((params or {})["second"]))
        for pattern, answer in self._ROUTES:
            m = pattern.match(path)
            if m:
                return answer(self.node, m.group(1))
        raise ActMarkError(f"no such path on a log node: {path}", 404)

    def __getattr__(self, name: str) -> Any:   # anything else a caller used on the node itself
        return getattr(self.node, name)


class Client:

    def __init__(self, transport: Any) -> None:
        """``transport`` needs two methods: ``submit(items)`` and ``get(path)``. Use ``Client.http`` for a log, or
        pass a log node in this process (``Client(node)``)."""
        self._t = _NodeTransport(transport) if _NodeTransport.wraps(transport) else transport

    @classmethod
    def http(cls, base_url: str, *, api_key: str | None = None, timeout: float = 30.0, client: Any = None) -> "Client":
        """A client for a log at ``base_url``. ``api_key``: the token the log expects for writing (a node's token)."""
        return cls(_HttpTransport(base_url, timeout, client, api_key))

    def _submit(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        """Every write goes through here."""
        return self._t.submit(items)

    def register(self, name: str, *, entity_type: str = "organization", identifiers: Iterable[dict[str, str]] = (),
                 metadata: dict[str, Any] | None = None, profile_audience: str | Iterable[str] | None = "public") -> Identity:
        """Create a key pair locally and register the entity. Only the public key is sent.

        The entity itself is keys only: it is public and permanent, and carries no name.
        The name goes into a profile, which is public by default so that others can see who
        signed (pass ``profile_audience=None`` to keep it private). A profile can be erased later.
        """
        private_key, public_key = generate_keypair()
        entity = build_entity(public_key, entity_type=entity_type)
        identity = Identity(ref_of(entity), name, "key-1", private_key)
        items = [{"kind": "object", "data": entity}, {"kind": "proof", "data": self._sign(identity, entity)}]
        items += self._profile_items(identity, name, identifiers, metadata, profile_audience)
        identity.profile_ref = items[2]["data"] and ref_of(items[2]["data"])
        self._submit(items)
        return identity

    def _profile_items(self, identity: Identity, name: str, identifiers: Iterable[dict[str, str]],
                       metadata: dict[str, Any] | None, audience: str | Iterable[str] | None) -> list[dict[str, Any]]:
        profile = build_profile(identity.entity_ref, name, identifiers=identifiers, metadata=metadata, nonce=True)
        items = [{"kind": "object", "data": profile}, {"kind": "proof", "data": self._sign(identity, profile)}]
        if audience is not None:
            record = self._disclosure(identity, ref_of(profile), audience, "profile")
            items += [{"kind": "record", "data": record}, {"kind": "proof", "data": self._sign(identity, record)}]
        return items

    def set_profile(self, identity: Identity, name: str, *, identifiers: Iterable[dict[str, str]] = (),
                    metadata: dict[str, Any] | None = None, audience: str | Iterable[str] | None = "public") -> str:
        """Publish a new profile. The previous one is erased in the same step, so only one ever holds the name."""
        items = self._profile_items(identity, name, identifiers, metadata, audience)
        if identity.profile_ref:
            old = build_record("erased", "profile", identity.profile_ref, identity.entity_ref,
                               payload={"reason": "replaced by a newer profile"}, nonce=True)
            items += [{"kind": "record", "data": old}, {"kind": "proof", "data": self._sign(identity, old)}]
        self._submit(items)
        identity.name, identity.profile_ref = name, ref_of(items[0]["data"])
        return identity.profile_ref

    def erase_profile(self, identity: Identity, reason: str = "") -> str | None:
        """Have the current profile's content deleted. The entity and everything it signed stay valid."""
        if not identity.profile_ref:
            return None
        record = self._record(identity, "erased", "profile", identity.profile_ref, {"reason": reason} if reason else {})
        identity.profile_ref = None
        return record

    def keys(self, entity_ref: str) -> dict[str, dict[str, Any]]:
        """The entity's keys as its own records in the log make them: {key_id: {algorithm, public_key, active}}."""
        # a log node used in-process (Client(node)) answers bundle() itself; over HTTP it is a path
        bundle = self._t.bundle(entity_ref) if hasattr(self._t, "bundle") else self.bundle(entity_ref)
        r = Replay()
        for entry in bundle.get("items", []):
            r.feed(make_item(entry["kind"], entry["data"], strict=False), entry.get("received_at"))
        return {k: dict(v) for k, v in r.keys.get(entity_ref, {}).items()}

    def _confirm_key(self, entity_ref: str, key_id: str, public_key: str) -> None:
        """Make sure the key is in force in the log as given, before anyone relies on the private half."""
        got = self.keys(entity_ref).get(key_id)
        if not got or not got["active"] or got["public_key"] != public_key:
            raise ValueError(f"key {key_id!r} did not take effect in the log as given; do not rely on it")

    def add_backup_key(self, identity: Identity, key_id: str | None = None, *, save_to: str | None = None) -> Identity:
        """Register a second key for the same entity and return an identity that holds it. Keep it offline, apart
        from the first. If the first key is lost, ``replace_lost_key`` puts things right without anyone's help.

        Without ``key_id`` the next free ``backup-N`` is used; a ``key_id`` the entity already has is refused, since
        the log keeps the first key of an id and ignores another. With ``save_to`` the new identity
        is written there (privately) before it is registered, so it can not be lost to an interruption. The key is
        returned only once the log shows it in force."""
        existing = self.keys(identity.entity_ref)
        if key_id is None:
            key_id = next(f"backup-{n}" for n in range(1, len(existing) + 2) if f"backup-{n}" not in existing)
        elif key_id in existing:
            raise ValueError(f"the entity already has a key {key_id!r}; choose another key_id")
        private_key, public_key = generate_keypair()
        backup = Identity(identity.entity_ref, identity.name, key_id, private_key, identity.profile_ref)
        if save_to:
            backup.save(save_to)
        vm = {"key_id": key_id, "algorithm": "Ed25519", "public_key": public_key}
        self._record(identity, "key_added", "entity", identity.entity_ref, {"verification_method": vm})
        self._confirm_key(identity.entity_ref, key_id, public_key)
        return backup

    def _switch_key(self, signer: Identity, retired_key_id: str, new_key_id: str, reason: str, save_to: str | None,
                    profile_ref: str | None) -> Identity:
        """Add ``new_key_id``, then revoke ``retired_key_id``, both signed by ``signer``, so that a usable key is
        never lost on the way.

        Two steps, each confirmed in the log: until the new key is in force the old one stays in force, and once it
        is, the caller holds it. If a step's answer is lost, ``KeyChangeInterrupted`` carries the new identity and
        says which step did not complete; no state leaves the caller without a key it holds.

        With ``save_to`` the new identity is also written there before anything is sent, and a run again with the
        same ``save_to`` resumes with that key (never a fresh one). A file there that holds another identity is
        refused and left as it is."""
        entity = signer.entity_ref
        if new_key_id == retired_key_id:
            # the same id for the new and the old key would revoke the key just "added"
            raise ValueError(f"the new key needs another id than {retired_key_id!r}")
        new = None
        if save_to and os.path.exists(save_to):
            saved = Identity.load(save_to)
            if saved.entity_ref != entity or saved.key_id != new_key_id:
                raise FileExistsError(f"{save_to} holds another identity ({saved.key_id} of {saved.entity_ref[:19]}…); "
                                      "choose another file: it is left as it is")
            new = saved
        if new is None:
            new = Identity(entity, signer.name, new_key_id, generate_keypair()[0], profile_ref)
            if save_to:
                new.save(save_to)
        public_key = public_key_of(new.private_key)

        def state() -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
            keys = self.keys(entity)
            return keys.get(new_key_id), keys.get(retired_key_id)

        def step(records: list[tuple[str, dict[str, Any]]], done: Callable[[], bool], what: str) -> None:
            try:
                self._submit_records(signer, records)
            except Exception as exc:
                try:
                    if done():
                        return            # the answer was lost, the log took it
                except Exception:
                    pass
                raise KeyChangeInterrupted(f"{what} did not complete: {exc}", identity=new, step=what) from exc

        added, retired = state()           # nothing sent yet: an error here leaves everything as it was
        if added is not None and added["public_key"] != public_key:
            raise ValueError(f"the entity already has a different key {new_key_id!r}; choose another new_key_id")
        if retired is None:
            raise ValueError(f"the entity has no key {retired_key_id!r}")
        current = "adding the new key"
        try:
            if added is None:
                vm = {"key_id": new_key_id, "algorithm": "Ed25519", "public_key": public_key}
                step([("key_added", {"verification_method": vm})],
                     lambda: (state()[0] or {}).get("public_key") == public_key, current)
            self._confirm_key(entity, new_key_id, public_key)
            current = "revoking the old key"
            if retired["active"]:
                step([("key_revoked", {"key_id": retired_key_id, "reason": reason})],
                     lambda: not (state()[1] or {}).get("active", True), current)
            current = "confirming the change"
            if (state()[1] or {}).get("active"):
                raise KeyChangeInterrupted(f"key {retired_key_id!r} is still in force", identity=new,
                                           step="revoking the old key")
        except KeyChangeInterrupted:
            raise
        except Exception as exc:
            # once something may have been sent, every failure hands over the new key: the
            # caller keeps a key that may be the only one in force
            raise KeyChangeInterrupted(f"{current} did not complete: {exc}", identity=new, step=current) from exc
        return new

    def replace_lost_key(self, backup: Identity, lost_key_id: str, new_key_id: str, *,
                         save_to: str | None = None) -> Identity:
        """With the backup key: add a fresh everyday key, then revoke the lost one (see ``_switch_key``)."""
        return self._switch_key(backup, lost_key_id, new_key_id, "lost", save_to, backup.profile_ref)

    def rotate_key(self, identity: Identity, new_key_id: str, *, save_to: str | None = None) -> Identity:
        """Add a new key, then revoke the current one, both signed by the current key; the new identity keeps the
        profile and is never lost on the way (see ``_switch_key``)."""
        return self._switch_key(identity, identity.key_id, new_key_id, "rotated", save_to, identity.profile_ref)

    def attest(self, identity: Identity, text: str, value: Any = True, *, statement: dict[str, Any] | None = None,
               evidence: Iterable[dict[str, Any]] = (), metadata: dict[str, Any] | None = None,
               audience: str | Iterable[str] | None = None) -> dict[str, Any]:
        """Sign and submit a fact: 'this entity states <text>'.

        The claim is private to its issuer unless ``audience`` is given: ``"public"``, or the
        references of the entities allowed to read it. It can also be disclosed later.
        A random nonce is added so that the identifier of guessable content can not be guessed.
        """
        fact = build_fact(identity.entity_ref, text, value, statement=statement, evidence=evidence, metadata=metadata,
                          nonce=True)
        ref = ref_of(fact)
        items = [{"kind": "object", "data": fact}, {"kind": "proof", "data": self._sign(identity, fact)}]
        if audience is not None:
            record = self._disclosure(identity, ref, audience)
            items += [{"kind": "record", "data": record}, {"kind": "proof", "data": self._sign(identity, record)}]
        self._submit(items)
        return {"id": ref, "object": fact}

    def _sign(self, identity: Identity, target: dict[str, Any]) -> dict[str, Any]:
        return build_signature(target, identity.entity_ref, identity.private_key, key_id=identity.key_id)

    @staticmethod
    def _disclosure(identity: Identity, ref: str, audience: str | Iterable[str], target_type: str = "claim", *,
                    level: str | None = None, label: str | None = None, checkable: Iterable[str] = ()) -> dict[str, Any]:
        value = "public" if audience == "public" else sorted(set(audience))
        payload: dict[str, Any] = {"audience": value}
        if level:
            payload["level"] = level
        if label:
            payload["label"] = label        # how long a log accepts is its policy; /v1/info shows it
        hashes = sorted({h if h.startswith("sha256:") else "sha256:" + h for h in checkable})
        if hashes:
            payload["checkable"] = hashes
        return build_record("disclosed", target_type, ref, identity.entity_ref, payload=payload, nonce=True)

    def submit(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        """Submit items you built and signed yourself (``{"kind": ..., "data": ...}``), as one atomic batch."""
        return self._submit(items)

    def _publish(self, identity: Identity, obj: dict[str, Any], audience: str | Iterable[str] | None) -> str:
        """Sign and submit an object, optionally disclosing it in the same step. Returns its reference."""
        ref = ref_of(obj)
        items = [{"kind": "object", "data": obj}, {"kind": "proof", "data": self._sign(identity, obj)}]
        if audience is not None:
            record = self._disclosure(identity, ref, audience, obj["object_type"])
            items += [{"kind": "record", "data": record}, {"kind": "proof", "data": self._sign(identity, record)}]
        self._submit(items)
        return ref

    def seal(self, identity: Identity, content: Any, sealed_type: str, *, about: dict[str, Any] | None = None,
             supersedes: str | None = None, audience: str | Iterable[str] | None = None) -> str:
        """Register that ``content`` exists now, without sending it. Only its digest leaves this process.

        Keep the content: showing it later is the only way to prove what was registered
        (``check_revealed``). Returns the reference of the registration.
        """
        return self._publish(identity, build_sealed(identity.entity_ref, digest_of(content), sealed_type, about=about,
                                                    supersedes=supersedes, nonce=True), audience)

    def disclose(self, identity: Identity, claim_ref: str, audience: str | Iterable[str], target_type: str = "claim", *,
                 level: str | None = None, label: str | None = None, checkable: Iterable[str] = ()) -> str:
        """Let ``audience`` read an object: ``"public"`` or a list of entity references. Can not be undone.

        With ``"public"``: ``level="verifiable"`` shows who signed, how and when, and keeps the content hidden (the
        object must be registered by a sealed registration); ``level="public"`` shows the content too. ``label``: a public title.
        ``checkable``: file fingerprints anyone may check a copy against. On an object others co-signed, it takes
        effect once every signer has done the same."""
        record = self._disclosure(identity, claim_ref, audience, target_type, level=level, label=label, checkable=checkable)
        self._submit([{"kind": "record", "data": record}, {"kind": "proof", "data": self._sign(identity, record)}])
        return ref_of(record)

    def name_signers(self, identity: Identity, ref: str, signers: Iterable[str], target_type: str = "claim") -> str:
        """Name entities that sign ``ref``. At the start an owner names them: it leads; each named entity joins
        only by signing the object (``cosign``). Once anyone has joined, adding a signer takes every current signer:
        any of them may propose it with this call, and each of the others signs the returned record with
        ``cosign(identity, record_ref, "record")``. Names are only added; a signer is never removed."""
        record = build_record("signers_named", target_type, ref, identity.entity_ref, nonce=True,
                              payload={"signers": sorted(set(signers))})
        self._submit([{"kind": "record", "data": record}, {"kind": "proof", "data": self._sign(identity, record)}])
        return ref_of(record)

    def cosign(self, identity: Identity, ref: str, target_type: str = "claim") -> str:
        """Sign an item someone else made: an object, to join it as a signer you were named for, or a record such as a
        proposal to add a signer (``target_type="record"``). Only the reference is signed; the content need not be
        visible to you. A signature nobody asked for stays valid and gives no say."""
        from ..core.builders import _HEAD
        from ..core.signing import sign_ref
        from datetime import datetime, timedelta, timezone
        at = now_utc()
        for _ in range(5):
            proof = {**_HEAD, "proof_type": "signature", "target_type": target_type, "target_ref": ref,
                     "algorithm": "Ed25519", "verification_method": identity.key_id, "signer_ref": identity.entity_ref,
                     "proof_value": sign_ref(identity.private_key, ref, "Ed25519"), "created_at": at}
            accepted = (self._submit([{"kind": "proof", "data": proof}]) or {}).get("accepted") or [{}]
            if accepted[0].get("new", True):
                return ref_of(proof)
            # The very same signature was already in the log: signed within the same second, so it is the same item
            # and can not count as signing again (after being named, say). Sign again with the next second as the
            # signer's stated time; the time a signer states is never evidence anyway.
            at = (datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                  + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        raise RuntimeError("could not make a new signature: the log already holds each one made")

    def revise(self, identity: Identity, ref: str, text: str, value: Any = True, *, statement: dict[str, Any] | None = None,
               evidence: Iterable[dict[str, Any]] = (), metadata: dict[str, Any] | None = None,
               audience: str | Iterable[str] | None = None) -> dict[str, Any]:
        """Append a new version of one of this identity's claims. ``ref`` must be the latest version (the log
        refuses any other: a chain never forks); the earlier versions stay as they are, readable as before. The new
        version starts private unless ``audience`` says otherwise, like any claim."""
        fact = build_fact(identity.entity_ref, text, value, statement=statement, evidence=evidence, metadata=metadata,
                          references=[{"relation_type": "supersedes", "target_ref": ref}], nonce=True)
        new = ref_of(fact)
        items = [{"kind": "object", "data": fact}, {"kind": "proof", "data": self._sign(identity, fact)}]
        if audience is not None:
            record = self._disclosure(identity, new, audience)
            items += [{"kind": "record", "data": record}, {"kind": "proof", "data": self._sign(identity, record)}]
        self._submit(items)
        return {"id": new, "object": fact, "follows": ref}

    def versions(self, ref: str) -> list[dict[str, Any]]:
        """Every version of the object, oldest first: [{version, ref (None if not yours to see), added_at, level,
        latest, this}]."""
        return self._t.get(f"/objects/{ref}/versions")["versions"]

    def _submit_records(self, identity: Identity, records: list[tuple[str, dict[str, Any]]]) -> list[str]:
        """Several records about the entity itself, signed by ``identity``, in one submission (all or nothing)."""
        items: list[dict[str, Any]] = []
        refs: list[str] = []
        for record_type, payload in records:
            record = build_record(record_type, "entity", identity.entity_ref, identity.entity_ref, payload=payload,
                                  nonce=True)
            items += [{"kind": "record", "data": record},
                      {"kind": "proof", "data": build_signature(record, identity.entity_ref, identity.private_key,
                                                                key_id=identity.key_id)}]
            refs.append(ref_of(record))
        self._submit(items)
        return refs

    def _record(self, identity: Identity, record_type: str, target_type: str, target_ref: str,
                payload: dict[str, Any]) -> str:
        record = build_record(record_type, target_type, target_ref, identity.entity_ref, payload=payload, nonce=True)
        self._submit([
            {"kind": "record", "data": record},
            {"kind": "proof", "data": build_signature(record, identity.entity_ref, identity.private_key, key_id=identity.key_id)},
        ])
        return ref_of(record)

    def get(self, ref: str) -> dict[str, Any]:
        return self._t.get(f"/objects/{ref}")

    def state(self, ref: str) -> dict[str, Any]:
        return self._t.get(f"/objects/{ref}/state")

    def history(self, ref: str) -> list[dict[str, Any]]:
        return self._t.get(f"/objects/{ref}/history")["history"]

    def bundle(self, ref: str) -> dict[str, Any]:
        """Everything needed to verify ``ref`` offline."""
        return self._t.get(f"/objects/{ref}/bundle")

    def checkpoint(self) -> dict[str, Any] | None:
        """The latest signed commitment of the log operator to the whole log."""
        return self._t.get("/log/checkpoint")

    def inclusion_proof(self, ref: str) -> dict[str, Any]:
        return self._t.get(f"/log/proof/{ref}")

    def log_extends(self, earlier: dict[str, Any]) -> dict[str, Any]:
        """Check, here, that the log as it is now is an extension of a checkpoint you saved earlier
        (the result of ``checkpoint()``): nothing recorded before it was changed, removed or reordered.

        Keep the returned ``checkpoint`` and pass it next time.
        """
        from ..core.ids import ref_digest
        from ..core.merkle import verify_consistency

        now = self.checkpoint()
        if not now or not now.get("checkpoint_ref") or not earlier or not earlier.get("checkpoint_ref"):
            return {"extends": None, "reason": "no checkpoint to compare", "checkpoint": now}
        if now["tree_size"] < earlier["tree_size"]:
            return {"extends": False, "reason": "the log is shorter than it was", "checkpoint": now}
        proof = self._t.get("/log/consistency", {"first": earlier["tree_size"], "second": now["tree_size"]})
        ok = verify_consistency(earlier["tree_size"], now["tree_size"], ref_digest(earlier["root_hash"]), ref_digest(now["root_hash"]),
                                [bytes.fromhex(h) for h in proof["path"]])
        return {"extends": ok, "reason": "ok" if ok else "the earlier checkpoint is not a prefix of the current log",
                "from_size": earlier["tree_size"], "to_size": now["tree_size"], "checkpoint": now}

    def verify(self, ref: str) -> dict[str, Any]:
        """Download the bundle and verify it here. The server's opinion is not consulted."""
        return verify_offline(self.bundle(ref), as_of=now_utc())

def verify_offline(bundle: dict[str, Any], *, as_of: str | None = None, trust: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify a bundle with no network access at all.

    ``as_of`` is the moment at which deadlines and challenge windows are judged; by default the
    receipt time of the newest item in the bundle. ``trust``: the log operators, time-stamping authorities and
    Bitcoin block headers this reader relies on (see ``actmark.core.verify``).
    """
    return verify_bundle(bundle, attestation_checker=check_attestation, as_of=as_of, trust=trust)


def file_evidence(path: str, *, evidence_type: str = "document", media_type: str | None = None,
                  source_uri: str | None = None, storage: str | None = None, file_name: str | None = None) -> dict[str, Any]:
    """Describe a local file as evidence by its content hash. The file itself is not uploaded.

    ``storage`` says where the file is kept, so that whoever checks the claim knows whom to ask for it: "platform"
    (the organisation keeps it), "holder" (the person who made the claim keeps it), or anything else you name. It
    is a label, not a promise; the hash is what is checked (``check_file``)."""
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    out: dict[str, Any] = {"evidence_type": evidence_type, "content_hash": "sha256:" + digest.hexdigest()}
    meta: dict[str, Any] = {"byte_size": size}
    if storage:
        meta["storage"] = storage
    if file_name:
        meta["file_name"] = file_name
    out["metadata"] = meta
    if media_type:
        out["media_type"] = media_type
    if source_uri:
        out["source_uri"] = source_uri
    return out


def check_file(evidence: dict[str, Any], source: str | bytes) -> bool:
    """Is this the file the evidence names? Hashes it and compares: the only check that matters."""
    digest = hashlib.sha256()
    for block in _chunks(source)():
        digest.update(block)
    return "sha256:" + digest.hexdigest() == evidence.get("content_hash")


def _chunks(source: str | bytes, size: int = 8 * 1024 * 1024):
    """A reader that can be run more than once: 8 MB blocks of a path or of bytes."""
    def read():
        if isinstance(source, (bytes, bytearray)):
            if not source:
                yield b""
            for start in range(0, len(source), size):
                yield bytes(source[start:start + size])
            return
        with open(source, "rb") as fh:
            first = True
            while True:
                block = fh.read(size)
                if not block:
                    if first:
                        yield b""
                    return
                first = False
                yield block
    return read


def bytes_evidence(data: bytes, *, evidence_type: str = "document", media_type: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"evidence_type": evidence_type, "content_hash": ref_of_bytes(data)}
    if media_type:
        out["media_type"] = media_type
    return out


__all__ = ["ActMarkError", "Client", "Identity", "bytes_evidence", "check_file", "file_evidence", "refresh_timestamps",
           "verify_offline"]
