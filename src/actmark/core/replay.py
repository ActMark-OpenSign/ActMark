"""Replay: the single code path that turns an ordered stream of items into state.

The server uses it to decide what to accept and to project state. A verifier
uses the very same code offline on a bundle. Nothing here touches a database,
the network or the clock.

Rules:
  * every item is re-hashed; a claimed id that does not match is rejected
  * a signature counts only if its key belonged to the signer at that point in the stream
  * a record takes effect only once it carries a valid signature of its actor AND the actor is authorised for that
    record type (unauthorised records are kept for audit but change nothing)
  * key_added / key_revoked change the signer's key set from that point on
  * a webauthn proof counts like a signature; it is checked against the same key set
  * objects are private until their owner discloses them, to named entities or to the public
  * erased removes the content of a profile from the log; the identifier, signatures and history remain
  * a new version names the one it follows; every version stays
  * withheld content: a signed `sealed` registration commits to an object that never enters the
    log. The object's identifier is its `digest`. Records and signatures may target it; its issuer and type are
    taken from the registration until the content is revealed. Content revealed later (off the log, by whoever
    holds it) counts only if it hashes to the digest and its type and issuer match the registration; it then
    stands at the registration's place in the stream.

Record types and object types beyond these are added by other packages through the tables below.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .ids import ref_of_bytes
from .schema import ValidationError, is_extension_type, is_interpreted, validate_object, validate_proof, validate_record
from .signing import UnsupportedAlgorithm, check_webauthn, verify_ref

KINDS = ("object", "record", "proof")
ANCHORED = ("anchored", "verified")
# Keys, log commitments and the rules of verification must be readable by anyone, or nothing can be checked.
ALWAYS_PUBLIC = ["entity", "checkpoint"]
# Object types whose content says which object they are about; indexed so they can be found from that object.
_ABOUT = {"sealed": "supersedes_ref"}
# Content fields that name other items an object depends on (one reference, or a list of them).
CONTEXT_FIELDS = ["supersedes_ref"]
CONTEXT_LIST_FIELDS: list[str] = []
# Object types whose content may be withheld: committed in the log by a sealed registration, revealed off the log.
WITHHOLDABLE = ["claim", "profile"]
# Object types that can be followed by a new version, and those that name the earlier version in their content.
VERSIONED = ["claim", "profile"]
SUPERSEDES_IN_CONTENT: list[str] = []
# The rule of each record type: called with (replay, status, record, target) once the actor's signature is in.
# The lists and tables above and these hooks are how a package adds types of its own (see schema.register_schemas).
RECORD_RULES: dict[str, Any] = {}
REAPPLY_WHEN_SIGNED: set[str] = {"signers_named"}   # record types that may wait for a further signature
CAN_VIEW_RULES: list[Any] = []             # (replay, ref, viewer entities) -> bool: further ways to be allowed to read
STATE_RULES: list[Any] = []                # (replay, ref, state): add to an object's derived state
IN_FLIGHT = ("queued", "submitted", "pending")


@dataclass
class Item:
    kind: str
    id: str
    data: dict[str, Any]
    canonical: bytes

    @property
    def type(self) -> str:
        return self.data[{"object": "object_type", "record": "record_type", "proof": "proof_type"}[self.kind]]

    @property
    def target_ref(self) -> str | None:
        """What this item is about: the target of a record or proof; for an object, the item its type says it is
        about (``_ABOUT``), such as the version a sealed registration replaces."""
        if self.kind != "object":
            return self.data.get("target_ref")
        content = self.data.get("content", {})
        subtype = content.get("claim_type") if self.type == "claim" else self.type
        return content.get(_ABOUT[subtype]) if subtype in _ABOUT else None

    @property
    def context_refs(self) -> list[str]:
        """Every other item this one refers to, so the log can load them before judging it."""
        refs = [self.target_ref, self.actor_ref]
        refs += [r["target_ref"] for r in self.data.get("references", [])]
        if self.kind == "object" and is_interpreted(self.type):
            content = self.data.get("content", {})
            refs += [content.get(name) for name in CONTEXT_FIELDS]
            for name in CONTEXT_LIST_FIELDS:
                refs += content.get(name, [])
        return [r for r in refs if isinstance(r, str)]

    @property
    def actor_ref(self) -> str | None:
        if self.kind == "record":
            return self.data["actor_ref"]
        if self.kind == "proof":
            return self.data.get("signer_ref")
        if self.kind == "object" and is_interpreted(self.type):
            return self.data.get("content", {}).get("issuer_ref")
        return None


def make_item(kind: str, data: dict[str, Any], strict: bool = True) -> Item:
    """Validate ``data`` and compute its identifier. ``strict=False`` (a verifier reading someone else's log) lets
    through types no loaded schema defines: they are hashed and kept, not interpreted."""
    if kind == "object":
        canonical = validate_object(data, strict)
    elif kind == "record":
        canonical = validate_record(data, strict)
    elif kind == "proof":
        canonical = validate_proof(data, strict)
    else:
        raise ValidationError(f"unknown item kind {kind!r}")
    return Item(kind, ref_of_bytes(canonical), data, canonical)


@dataclass
class RecordStatus:
    id: str
    record_type: str
    target_ref: str
    actor_ref: str
    signed: bool = False
    # None: not judged here, because no rule for this record type is loaded (an extension's type, verified without
    # the extension). False would read as "refused", which this verifier can not say.
    authorized: bool | None = False
    effective: bool = False
    reason: str = "awaiting a valid signature of the actor"


@dataclass
class Replay:
    objects: dict[str, dict[str, Any]] = field(default_factory=dict)
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    proofs: dict[str, dict[str, Any]] = field(default_factory=dict)
    keys: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    signatures: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    record_status: dict[str, RecordStatus] = field(default_factory=dict)
    timestamp_requests: dict[str, list[str]] = field(default_factory=dict)
    audiences: dict[str, set[str]] = field(default_factory=dict)
    public: set[str] = field(default_factory=set)
    # verifiable = public who signed, how and when; the content stays withheld. A co-signed object
    # opens up only once every signer disclosed at that level: consents[ref][entity] = the level it agreed to
    verifiable: set[str] = field(default_factory=set)
    labels: dict[str, str] = field(default_factory=dict)
    checkable: dict[str, set[str]] = field(default_factory=dict)
    consents: dict[str, dict[str, str]] = field(default_factory=dict)
    # who the owner named as signers: only a named entity that also signed is a co-signer
    named: dict[str, set[str]] = field(default_factory=dict)
    # where in the stream each entity was named: only a signature after that joins
    named_at: dict[str, dict[str, int]] = field(default_factory=dict)
    fed_at: dict[str, int] = field(default_factory=dict)
    erased: set[str] = field(default_factory=set)
    order: list[str] = field(default_factory=list)
    received: dict[str, str] = field(default_factory=dict)  # when the log says it received each item
    timeline: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    # withheld content: digest -> {"sealed_ref", "issuer_ref", "object_type"}; revealed object -> its registration
    withheld: dict[str, dict[str, str]] = field(default_factory=dict)
    revealed: dict[str, str] = field(default_factory=dict)
    _offered: dict[str, Item] = field(default_factory=dict, repr=False)
    _sequence: list[str] | None = field(default=None, repr=False)

    # ---- withheld content --------------------------------------------------------

    def offer(self, item: Item) -> None:
        """Supply withheld content from outside the log. It is placed when (or if) its registration is in the stream."""
        if item.id in self.withheld:
            self._reveal(item)
        else:
            self._offered[item.id] = item

    LEVELS = ("verifiable", "public")

    def _signed(self, ref: str) -> set[str]:
        """Every entity with a valid signature on the object (or, for withheld content, on its registration)."""
        sealed = self.withheld.get(ref, {}).get("sealed_ref") or self.revealed.get(ref)
        return {s["signer_ref"] for target in (ref, sealed) for s in self.signatures.get(target or "", []) if s["valid"]}

    def _signed_after_named(self, ref: str) -> set[str]:
        """Named entities with a valid signature made after they were named (a signature given before can not
        have agreed to a role it did not know of)."""
        sealed = self.withheld.get(ref, {}).get("sealed_ref") or self.revealed.get(ref)
        when = self.named_at.get(ref, {})
        return {s["signer_ref"] for target in (ref, sealed) for s in self.signatures.get(target or "", [])
                if s["valid"] and s["signer_ref"] in when and self.fed_at.get(s["proof_id"], -1) > when[s["signer_ref"]]}

    def signers(self, ref: str) -> set[str]:
        """The object's signers: its owners, and every entity an owner named as a signer that has signed it
        since. Both sides agree to it: the owner names, the signer signs. Nobody becomes a signer of someone else's
        object by signing it uninvited, nor by having signed it before being named; such a signature stays valid and
        provable, it is not agreement to the role."""
        return set(self.owners(ref)) | self._signed_after_named(ref)

    def invited(self, ref: str) -> set[str]:
        """Named by an owner, not signed since."""
        return self.named.get(ref, set()) - self.signers(ref) - set(self.owners(ref))

    def signed_before_named(self, ref: str) -> set[str]:
        """Named, and signed only before being named: not a signer until it signs again, but its signature is on the
        object, so opening the object up still waits for its agreement."""
        return self.invited(ref) & self._signed(ref)

    def unnamed_signers(self, ref: str) -> set[str]:
        """Signed without being named by an owner: their signatures are valid, they are not signers of the object."""
        return self._signed(ref) - self.signers(ref) - self.named.get(ref, set())

    def _rule_signers_named(self, status: RecordStatus, rec: dict[str, Any], target: dict[str, Any]) -> None:
        """Who signs the object. At the start the owner names them: it leads, it does not decide, since
        each named entity joins only by signing the object itself. Once anyone has joined, the signers have agreed on
        who they are: adding someone then takes every current signer, each signing this record. Names are only added;
        a signer can not be removed, so an object can not be opened up without its agreement."""
        ref, actor = rec["target_ref"], rec["actor_ref"]
        if target["object_type"] in ALWAYS_PUBLIC:
            status.reason = f"{target['object_type']} objects have no co-signers"
            return
        current = self.signers(ref)
        joined = current - set(self.owners(ref))
        if not joined:
            if actor not in self.owners(ref):
                status.reason = "only an owner of an object names its signers"
                return
        else:
            if actor not in current:
                status.reason = "only a signer of the object may propose another signer"
                return
            status.authorized = True
            signed = {s["signer_ref"] for s in self.signatures.get(status.id, []) if s["valid"]}
            missing = current - signed
            if missing:
                status.reason = f"adding a signer needs every current signer: waiting for {len(missing)} more"
                return
        self.named.setdefault(ref, set()).update(rec["payload"]["signers"])
        when = self.named_at.setdefault(ref, {})
        for entity in rec["payload"]["signers"]:
            when.setdefault(entity, len(self.order) - 1)
        status.authorized = status.effective = True
        status.reason = "ok"

    def _open_up(self, status: RecordStatus, rec: dict[str, Any], target: dict[str, Any]) -> None:
        """A public disclosure at a level. Verifiable needs withheld content: without it the signatures can not be
        shown without the content. Co-signed: in force once every signer has agreed at that level or higher."""
        ref, actor = rec["target_ref"], rec["actor_ref"]
        level = rec["payload"].get("level", "public")
        # everyone whose signature is on it has a say: the signers, and those named who signed only before
        signers = self.signers(ref) | self.signed_before_named(ref)
        if actor not in signers:
            status.reason = "only a signer of an object may open it up"
            return
        if level == "verifiable" and not (ref in self.withheld or ref in self.revealed):
            status.reason = "verifiable needs withheld content: the signatures commit to a digest, the content stays hidden"
            return
        status.authorized = True
        rank = self.LEVELS.index
        mine = self.consents.setdefault(ref, {})
        if actor not in mine or rank(level) > rank(mine[actor]):
            mine[actor] = level
        if rec["payload"].get("label") and (actor in self.owners(ref) or ref not in self.labels):
            self.labels[ref] = rec["payload"]["label"]
        if rec["payload"].get("checkable"):
            self.checkable.setdefault(ref, set()).update(rec["payload"]["checkable"])
        missing = [e for e in signers if rank(mine.get(e, "verifiable")) < rank(level) or e not in mine]
        if missing:
            status.reason = f"waiting for {len(missing)} more signer(s) to agree"
            return
        status.effective, status.reason = True, "ok"
        self.verifiable.add(ref)
        if level == "public":
            self.public.add(ref)

    def level(self, ref: str) -> str:
        """private | verifiable | public."""
        obj = self.objects.get(ref)
        if ref in self.public or (obj is not None and obj["object_type"] in ALWAYS_PUBLIC):
            return "public"
        return "verifiable" if ref in self.verifiable else "private"

    def _register_withheld(self, sealed_ref: str, data: dict[str, Any]) -> None:
        content = data["content"]
        if content["sealed_type"] not in WITHHOLDABLE or content["digest"] in self.withheld:
            return
        self.withheld[content["digest"]] = {"sealed_ref": sealed_ref, "issuer_ref": content["issuer_ref"],
                                            "object_type": content["sealed_type"]}
        if content["digest"] in self._offered:
            self._reveal(self._offered.pop(content["digest"]))

    def _reveal(self, item: Item) -> None:
        w = self.withheld[item.id]
        if item.id in self.objects:
            return
        issuer = item.data.get("content", {}).get("issuer_ref") if item.kind == "object" else None
        if item.kind != "object" or item.type != w["object_type"] or issuer != w["issuer_ref"]:
            self.problems.append(f"revealed content {item.id[:19]}… does not match its sealed registration (type or issuer)")
            return
        self.objects[item.id] = item.data
        self.revealed[item.id] = w["sealed_ref"]
        self._sequence = None
        self.timeline.append({"event": "revealed", "ref": item.id, "type": item.type, "at": item.data["created_at"],
                              "sealed_ref": w["sealed_ref"]})

    def is_withheld(self, ref: str) -> bool:
        """Registered by a sealed registration and its content not in this replay."""
        return ref in self.withheld and ref not in self.objects

    def object_type_of(self, ref: str) -> str | None:
        obj = self.objects.get(ref)
        if obj is not None:
            return obj["object_type"]
        return self.withheld[ref]["object_type"] if ref in self.withheld else None

    def _target(self, ref: str) -> dict[str, Any] | None:
        """An object as the record rules see it. For withheld content: type and issuer from its registration."""
        obj = self.objects.get(ref)
        if obj is None and ref in self.withheld:
            w = self.withheld[ref]
            return {"object_type": w["object_type"], "content": {"issuer_ref": w["issuer_ref"]}, "withheld": True}
        return obj

    def sequence(self) -> list[str]:
        """The stream in order, with each revealed object placed right after its sealed registration."""
        if self._sequence is None:
            out = []
            for ref in self.order:
                if ref in self.revealed:
                    continue                      # placed at its registration
                out.append(ref)
                obj = self.objects.get(ref)
                if obj is not None and obj["object_type"] == "sealed" and self.revealed.get(obj["content"]["digest"]) == ref:
                    out.append(obj["content"]["digest"])
            self._sequence = out
        return self._sequence

    # ---- feeding -----------------------------------------------------------------

    def feed(self, item: Item, received_at: str | None = None) -> None:
        if item.id not in self.objects and item.id not in self.records and item.id not in self.proofs:
            self.fed_at[item.id] = len(self.order)
            self.order.append(item.id)
            self._sequence = None
            if received_at:
                self.received[item.id] = received_at
        if item.kind == "object":
            self._feed_object(item)
        elif item.kind == "record":
            self._feed_record(item)
        else:
            self._feed_proof(item)

    def _feed_object(self, item: Item) -> None:
        if item.id in self.objects:
            return
        if item.id in self.withheld:
            # withheld content entering the stream itself (made public, say): it must still match its registration
            w = self.withheld[item.id]
            if item.type != w["object_type"] or item.data.get("content", {}).get("issuer_ref") != w["issuer_ref"]:
                self.problems.append(f"object {item.id[:19]}… does not match its sealed registration (type or issuer)")
            else:
                self.revealed[item.id] = w["sealed_ref"]    # it was committed earlier: it stands there
        self.objects[item.id] = item.data
        if item.type == "sealed":
            self._register_withheld(item.id, item.data)
        if item.type == "entity":
            self.keys[item.id] = {
                vm["key_id"]: {"algorithm": vm["algorithm"], "public_key": vm["public_key"], "active": True}
                for vm in item.data["content"]["verification_methods"]
            }
        self.timeline.append({"event": "created", "ref": item.id, "type": item.type, "at": item.data["created_at"]})

    def _feed_record(self, item: Item) -> None:
        if item.id in self.records:
            return
        rec = item.data
        self.records[item.id] = rec
        self.record_status[item.id] = RecordStatus(item.id, rec["record_type"], rec["target_ref"], rec["actor_ref"])
        self.timeline.append({"event": "record", "ref": item.id, "type": rec["record_type"],
                              "target_ref": rec["target_ref"], "actor_ref": rec["actor_ref"], "at": rec["recorded_at"]})

    def _feed_proof(self, item: Item) -> None:
        if item.id in self.proofs:
            return
        proof = item.data
        self.proofs[item.id] = proof
        if proof["proof_type"] == "timestamp":
            self.timestamp_requests.setdefault(proof["target_ref"], []).append(item.id)
            return
        if proof["proof_type"] not in ("signature", "webauthn"):
            return  # extension proof types are stored and referencable, not interpreted
        valid, reason, facts = self.check_proof(proof)
        entry = {"proof_id": item.id, "signer_ref": proof["signer_ref"], "key_id": proof["verification_method"],
                 "algorithm": proof["algorithm"], "method": proof["proof_type"], "valid": valid, "reason": reason,
                 "created_at": proof["created_at"], **facts}
        self.signatures.setdefault(proof["target_ref"], []).append(entry)
        if valid:
            self.timeline.append({"event": "signed", "ref": proof["target_ref"], "proof_id": item.id,
                                  "signer_ref": proof["signer_ref"], "at": proof["created_at"]})
            status = self.record_status.get(proof["target_ref"])
            if status and not status.signed and proof["signer_ref"] == status.actor_ref:
                status.signed = True
                self._apply_record(status)
            elif status and status.signed and not status.effective and status.record_type in REAPPLY_WHEN_SIGNED:
                self._apply_record(status)          # the co-signature it was waiting for may just have arrived

    # ---- rules -------------------------------------------------------------------

    def check_signature(self, proof: dict[str, Any]) -> tuple[bool, str]:
        valid, reason, _ = self.check_proof(proof)
        return valid, reason

    def check_proof(self, proof: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        """A signature or a webauthn assertion, against the signer's keys as they stand at this point of the stream."""
        keys = self.keys.get(proof["signer_ref"])
        if keys is None:
            return False, "signer is not a known entity", {}
        key = keys.get(proof["verification_method"])
        if key is None:
            return False, "key does not belong to the signer", {}
        if not key["active"]:
            return False, "key was revoked before this signature was received", {}
        if key["algorithm"] != proof["algorithm"]:
            return False, "algorithm does not match the key", {}
        if proof["proof_type"] == "webauthn":
            return check_webauthn(key["public_key"], proof["algorithm"], proof["target_ref"], proof)
        try:
            ok = verify_ref(key["public_key"], proof["target_ref"], proof["proof_value"], proof["algorithm"])
        except UnsupportedAlgorithm:
            return False, f"unsupported algorithm {proof['algorithm']}", {}
        return (True, "ok", {}) if ok else (False, "signature does not verify", {})

    def matches_key(self, proof_id: str) -> bool | None:
        """Does the signature check against the key it names, whatever that key's state? For explaining a signature
        made with a revoked key (it matched, the key was no longer valid) apart from one that never matched.
        None when there is no such key to check against."""
        proof = self.proofs.get(proof_id) or {}
        key = (self.keys.get(proof.get("signer_ref")) or {}).get(proof.get("verification_method"))
        if key is None or key["algorithm"] != proof.get("algorithm"):
            return None
        try:
            if proof["proof_type"] == "webauthn":
                return bool(check_webauthn(key["public_key"], proof["algorithm"], proof["target_ref"], proof)[0])
            return bool(verify_ref(key["public_key"], proof["target_ref"], proof["proof_value"], proof["algorithm"]))
        except Exception:
            return False

    def _apply_record(self, status: RecordStatus) -> None:
        rec = self.records[status.id]
        rtype, target = rec["record_type"], self._target(rec["target_ref"])
        if is_extension_type(rtype):
            status.authorized, status.reason = True, "extension record: stored, no effect on core state"
            return
        if target is None:
            status.reason = "target object is not known"
            return
        rule = RECORD_RULES.get(rtype)
        if rule is None:
            status.authorized = None
            status.reason = (f"not interpreted by this verifier: no rule for record type {rtype!r} is loaded; "
                             "it has no effect on this result")
            return
        rule(self, status, rec, target)

    def _rule_disclosed_or_erased(self, status: RecordStatus, rec: dict[str, Any], target: dict[str, Any]) -> None:
        rtype = rec["record_type"]
        if rtype == "disclosed" and rec["payload"]["audience"] == "public" and target["object_type"] not in ALWAYS_PUBLIC:
            self._open_up(status, rec, target)
        elif rtype == "disclosed" and rec["payload"].get("level"):
            status.reason = "a level goes with audience 'public'"
        elif rtype in ("disclosed", "erased"):
            if target["object_type"] in ALWAYS_PUBLIC:
                status.reason = f"{target['object_type']} objects are always public and can not be {rtype}"
            elif rec["actor_ref"] not in self.owners(rec["target_ref"]):
                status.reason = f"only the owner of an object may mark it {rtype}"
            else:
                status.authorized = status.effective = True
                status.reason = "ok"
                if rtype == "erased":
                    self.erased.add(rec["target_ref"])
                elif rec["payload"]["audience"] == "public":
                    self.public.add(rec["target_ref"])
                else:
                    self.audiences.setdefault(rec["target_ref"], set()).update(rec["payload"]["audience"])

    def _rule_keys(self, status: RecordStatus, rec: dict[str, Any], target: dict[str, Any]) -> None:
        rtype = rec["record_type"]
        if rtype in ("key_added", "key_revoked"):
            if target["object_type"] != "entity" or rec["target_ref"] != rec["actor_ref"]:
                status.reason = "only the entity itself may change its keys"
                return
            keys = self.keys[rec["target_ref"]]
            if rtype == "key_added":
                vm = rec["payload"]["verification_method"]
                if vm["key_id"] in keys:
                    status.authorized, status.reason = True, "key_id already exists; ignored"
                    return
                keys[vm["key_id"]] = {"algorithm": vm["algorithm"], "public_key": vm["public_key"], "active": True}
            else:
                key = keys.get(rec["payload"]["key_id"])
                if key is None:
                    status.authorized, status.reason = True, "unknown key_id; ignored"
                    return
                key["active"] = False
            status.authorized = status.effective = True
            status.reason = "ok"

    # ---- queries -----------------------------------------------------------------

    def issuer_of(self, ref: str) -> str | None:
        obj = self.objects.get(ref)
        if obj is None:
            return self.withheld[ref]["issuer_ref"] if ref in self.withheld else None
        if obj["object_type"] == "entity":
            return ref
        if not is_interpreted(obj["object_type"]):
            return None  # extension content, or a type no loaded schema defines: not interpreted
        return obj.get("content", {}).get("issuer_ref")

    # ---- versions: a signed object is never withdrawn or overwritten; it can only be followed by a
    # new version, and every version stays. A new version names the one it replaces: a claim (or other object) by a
    # ``supersedes`` reference; withheld content by its sealed registration's ``supersedes_ref`` (the earlier
    # registration, or the earlier digest). Only the issuer of the earlier version may follow it, the follower must be
    # signed by that issuer, and the first such follower in the log is the next version: the chain never forks.

    def _own_predecessor(self, ref: str) -> str | None:
        """What this object says it replaces (unchecked); for withheld content, through its registration."""
        if ref in self.withheld:
            reg = self.objects.get(self.withheld[ref]["sealed_ref"]) or {}
            prev = (reg.get("content") or {}).get("supersedes_ref")
            if prev is None:
                return None
            prev_obj = self.objects.get(prev)
            if prev_obj is not None and prev_obj.get("object_type") == "sealed":
                return prev_obj["content"]["digest"]
            return prev
        obj = self.objects.get(ref)
        if obj is None or obj.get("object_type") not in VERSIONED:
            return None
        for r in obj.get("references", []):
            if r.get("relation_type") == "supersedes":
                return r["target_ref"]
        prev = (obj.get("content") or {}).get("supersedes_ref") if obj.get("object_type") in SUPERSEDES_IN_CONTENT else None
        return prev

    def _signed_by_issuer(self, ref: str) -> bool:
        if ref in self.withheld:
            return bool(self.issuer_signatures(self.withheld[ref]["sealed_ref"]))
        return bool(self.issuer_signatures(ref))

    def successors(self) -> dict[str, str]:
        """earlier version -> the next one, for the whole log (first valid follower wins)."""
        out: dict[str, str] = {}
        candidates = list(self.objects) + [d for d in self.withheld if d not in self.objects]
        for ref in candidates:
            if self.objects.get(ref, {}).get("object_type") == "sealed":
                continue                              # a registration stands for its digest, handled as the digest
            prev = self._own_predecessor(ref)
            if (prev is None or prev in out or prev == ref or self.issuer_of(prev) is None
                    or self.issuer_of(prev) != self.issuer_of(ref) or not self._signed_by_issuer(ref)):
                continue
            out[prev] = ref
        return out

    def predecessor(self, ref: str) -> str | None:
        prev = self._own_predecessor(ref)
        return prev if prev is not None and self.successors().get(prev) == ref else None

    def successor(self, ref: str) -> str | None:
        return self.successors().get(ref)

    def versions(self, ref: str) -> list[str]:
        """Every version of the object ``ref`` belongs to, oldest first."""
        nxt = self.successors()
        back = {v: k for k, v in nxt.items()}
        first, seen = ref, {ref}
        while first in back and back[first] not in seen:
            first = back[first]
            seen.add(first)
        chain, cur = [first], first
        while cur in nxt and nxt[cur] not in chain:
            cur = nxt[cur]
            chain.append(cur)
        return chain

    def profile_of(self, entity_ref: str) -> str | None:
        """The entity's current profile: the latest one it signed. None if that one was erased.

        An erased profile does not bring an older one back: erasing means "show nothing".
        """
        for ref in reversed(self.sequence()):
            obj = self.objects.get(ref)
            if (obj is not None and obj["object_type"] == "profile" and obj["content"]["issuer_ref"] == entity_ref
                    and self.issuer_signatures(ref)):
                return None if ref in self.erased else ref
        return None

    def name_of(self, entity_ref: str | None) -> str | None:
        if not entity_ref:
            return None
        profile = self.profile_of(entity_ref)
        if profile:
            return self.objects[profile]["content"]["name"]
        return (self.objects.get(entity_ref) or {}).get("content", {}).get("name")  # retired entity schema 1.0

    def owners(self, ref: str) -> set[str]:
        """Who controls an object: its issuer, or for extension objects whoever validly signed it."""
        issuer = self.issuer_of(ref)
        if issuer:
            return {issuer}
        return {s["signer_ref"] for s in self.signatures.get(ref, []) if s["valid"]}

    def visibility(self, ref: str) -> dict[str, Any]:
        obj = self.objects.get(ref)
        if obj is not None and obj["object_type"] in ALWAYS_PUBLIC:
            return {"public": True, "audience": set()}
        return {"public": ref in self.public, "audience": set(self.audiences.get(ref, ()))}

    def can_view(self, ref: str, viewer_entities: set[str] | frozenset[str]) -> bool:
        vis = self.visibility(ref)
        if vis["public"] or ref in self.verifiable or (self.owners(ref) | vis["audience"]) & set(viewer_entities):
            return True
        return any(rule(self, ref, viewer_entities) for rule in CAN_VIEW_RULES)

    def position(self, ref: str) -> int:
        """Index of an item in the stream, or a number past the end if it is not there."""
        seq = self.sequence()
        try:
            return seq.index(ref)
        except ValueError:
            return len(seq)

    def signed_objects(self, object_type: str, **content: Any) -> list[str]:
        """Objects of one type, carrying their issuer's signature, whose content matches, in stream order."""
        out = []
        for ref in self.sequence():
            obj = self.objects.get(ref)
            if (obj is not None and obj["object_type"] == object_type and self.issuer_signatures(ref)
                    and all(obj["content"].get(k) == v for k, v in content.items())):
                out.append(ref)
        return out

    def effective_records(self, record_type: str, target_ref: str) -> list[str]:
        return [rid for rid in self.order if rid in self.record_status and self.record_status[rid].effective
                and self.record_status[rid].record_type == record_type and self.record_status[rid].target_ref == target_ref]

    def issuer_signatures(self, ref: str) -> list[dict[str, Any]]:
        issuer = self.issuer_of(ref)
        return [s for s in self.signatures.get(ref, []) if s["valid"] and s["signer_ref"] == issuer]

    def timestamp_targets(self, ref: str) -> list[str]:
        """An anchor on the object or on any of its issuer signatures counts for the object."""
        return [ref] + [s["proof_id"] for s in self.issuer_signatures(ref)]

    def state(self, ref: str, timestamps: dict[str, dict[str, Any]] | None = None,
              extra_anchor_statuses: tuple[str, ...] | list[str] = ()) -> dict[str, Any]:
        """Derived state of an object.

        ``timestamps`` maps timestamp proof id -> attestation. ``extra_anchor_statuses``
        carries anchors that reach the object through a log checkpoint.
        """
        timestamps = timestamps or {}
        signed = bool(self.issuer_signatures(ref))
        statuses = [timestamps.get(pid, {}).get("status", "queued")
                    for target in self.timestamp_targets(ref) for pid in self.timestamp_requests.get(target, [])]
        statuses += list(extra_anchor_statuses)
        if not signed:
            proof = "unsigned"
        elif any(s in ANCHORED for s in statuses):
            proof = "anchored"
        elif any(s in IN_FLIGHT for s in statuses):
            proof = "pending_anchor"
        else:
            proof = "signed"
        vis = self.visibility(ref)
        disclosure = "public" if vis["public"] else ("partial" if vis["audience"] else "private")
        state = {"proof": proof, "disclosure": disclosure}
        for rule in STATE_RULES:
            rule(self, ref, state)
        return state


RECORD_RULES.update({"disclosed": Replay._rule_disclosed_or_erased, "erased": Replay._rule_disclosed_or_erased,
                     "key_added": Replay._rule_keys, "key_revoked": Replay._rule_keys,
                     "signers_named": Replay._rule_signers_named})


def replay(items: list[Item]) -> Replay:
    r = Replay()
    for item in items:
        r.feed(item)
    return r

