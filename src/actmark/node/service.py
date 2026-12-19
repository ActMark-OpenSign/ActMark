"""The reference log node: accepts signed items, keeps them in an append-only Merkle log, checkpoints the log,
anchors checkpoints in time, and hands out bundles that anyone can verify offline with ``actmark.core``.

It is deliberately small: one operator, one SQLite file, no accounts. Everything it decides about acceptance is
stated here; everything that decides a verification result lives in ``actmark.core`` and is not repeated.

Who may read what:
  * the operator (holding the node token) reads everything;
  * anyone else reads what the protocol makes public: entities, checkpoints, verification policies, and what
    their owners disclosed to the public. Hidden and unknown are indistinguishable (``NotFound`` for both).
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from ..core import (build_checkpoint, build_entity, build_profile, build_record, build_signature,
                    build_timestamp_request, public_key_of, ref_of)
from ..core.ids import is_ref, ref_digest
from ..core.policy import LogPolicy
from ..core.replay import ALWAYS_PUBLIC, Item, Replay, make_item
from ..core.schema import ValidationError, is_extension_type, is_retired
from ..core.semantics import UNCHECKED, check_object
from ..core.timeutil import now_utc
from ..core.verify import BUNDLE_VERSION, verify_bundle
from ..timestamp.base import TimestampProvider
from .store import Store, Stored, VersionConflict

MAX_ATTEMPTS = 30
_KIND_ORDER = {"object": 0, "record": 1, "proof": 2}
_META_ENTITY, _META_KEY_ID = "operator_entity_ref", "operator_key_id"


class Rejected(ValueError):
    """The submission was understood and refused. Safe to show to the caller."""


class NotFound(LookupError):
    """Unknown, or not visible to this reader. The two are deliberately indistinguishable."""


class Erased(LookupError):
    """The content was removed at its owner's request. The identifier and its history remain."""


@dataclass(frozen=True)
class Reader:
    operator: bool = False   # holds the node token: reads everything


OPERATOR, PUBLIC = Reader(True), Reader(False)


def in_dependency_order(batch: list[Item]) -> list[Item]:
    """Objects first, then records, each followed by the proofs about it; other proofs last."""
    proofs = [it for it in batch if it.kind == "proof"]
    out: list[Item] = []
    for item in sorted((it for it in batch if it.kind != "proof"), key=lambda it: _KIND_ORDER[it.kind]):
        out.append(item)
        out += [p for p in proofs if p.target_ref == item.id]
    placed = {it.id for it in out}
    return out + [p for p in proofs if p.id not in placed]


class LogNode:
    def __init__(self, store: Store, operator_key: str, *, name: str = "ActMark reference log node",
                 providers: Iterable[TimestampProvider] = (), policy: LogPolicy | None = None) -> None:
        self.store = store
        self.policy = policy or LogPolicy()   # what this log accepts: the operator's choice
        self.providers = {p.name: p for p in providers}
        self._key = operator_key
        self.operator_ref, self.key_id = self._bootstrap(name)
        if not getattr(store, "read_only", False):
            store.relink_sealed_versions()      # a log made by an earlier version: once, idempotent
        elif hasattr(store, "up_to_date") and not store.up_to_date():
            raise ValueError("this archive was written by an earlier version and can not be brought up to date "
                             "read-only: open a writable copy once (actmark-node status --dir COPY), then serve the "
                             "copy read-only")

    # ---- the operator's own entity --------------------------------------------------
    def _bootstrap(self, name: str) -> tuple[str, str]:
        ref = self.store.get_meta(_META_ENTITY)
        if ref is not None:
            key_id = self.store.get_meta(_META_KEY_ID) or "key-1"
            replay = self._replay(self._closure([ref]))
            key = replay.keys.get(ref, {}).get(key_id)
            if not key or not key["active"] or key["public_key"] != public_key_of(self._key):
                raise RuntimeError("the operator key does not match the log operator entity in this database")
            return ref, key_id
        entity = build_entity(public_key_of(self._key), entity_type="service")
        ref = ref_of(entity)
        profile = build_profile(ref, name, metadata={"role": "log operator"})
        public = build_record("disclosed", "profile", ref_of(profile), ref, payload={"audience": "public"})
        items = []
        for kind, data in (("object", entity), ("object", profile), ("record", public)):
            items += [make_item(kind, data), make_item("proof", build_signature(data, ref, self._key))]
        self.store.append(in_dependency_order(items))
        self.store.set_meta(_META_ENTITY, ref)
        self.store.set_meta(_META_KEY_ID, "key-1")
        return ref, "key-1"

    def info(self) -> dict[str, Any]:
        latest = self.store.latest_checkpoint()
        return {"service": "actmark-node", "operator_ref": self.operator_ref, "log_size": self.store.count(),
                "checkpoint_size": latest[1] if latest else 0, "timestamp_providers": sorted(self.providers),
                "bundle_version": BUNDLE_VERSION, "policy": self.policy.as_dict()}

    # ---- writing --------------------------------------------------------------------
    def submit(self, entries: Sequence[dict[str, Any]]) -> dict[str, Any]:
        """Atomically accept a batch of ``{"kind": ..., "data": ...}`` entries."""
        if not entries:
            raise Rejected("empty submission")
        if len(entries) > self.policy.max_batch_items:
            raise Rejected(f"at most {self.policy.max_batch_items} items per submission")
        batch: list[Item] = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict) or not isinstance(entry.get("data"), dict):
                raise Rejected(f"item {index}: expected an object with 'kind' and 'data'")
            try:
                item = make_item(entry.get("kind"), entry["data"])
            except ValidationError as exc:
                raise Rejected(f"item {index}: {exc}") from exc
            over = self.policy.check_item(item)
            if over:
                raise Rejected(f"item {index}: {over} (this log's policy)")
            if item.kind == "proof" and item.type == "timestamp":
                raise Rejected(f"item {index}: timestamp proofs are created by the log operator")
            if item.kind == "object" and item.type == "checkpoint":
                raise Rejected(f"item {index}: checkpoints are issued by the log operator only")
            if item.kind == "object" and is_retired(item.type, item.data["schema_version"]):
                raise Rejected(f"item {index}: {item.type} schema {item.data['schema_version']} is retired")
            if item.id not in {b.id for b in batch}:
                batch.append(item)
        return self._append(batch)

    def _append(self, batch: list[Item], *, timestamps: Sequence[tuple[str, str]] = (),
                checkpoint: tuple[str, int, str] | None = None, trusted: bool = False) -> dict[str, Any]:
        batch = in_dependency_order(batch)
        existing = {s.id for s in self.store.get_many([it.id for it in batch])}
        new = [it for it in batch if it.id not in existing]
        replay = self._replay(self._closure([r for it in batch for r in (it.id, *it.context_refs)]))
        now = now_utc()
        for item in new:
            replay.feed(item, now)
        links: list[tuple[str, str]] = []
        if not trusted:
            for item in new:
                self._check_acceptable(item, replay)
                link = self._check_permanence(item, replay, links)
                if link:
                    links.append(link)
        erase = [it.data["target_ref"] for it in new
                 if it.kind == "record" and it.type == "erased" and replay.record_status[it.id].effective]
        try:
            self.store.append(new, erase=erase, timestamps=timestamps, checkpoint=checkpoint, versions=links)
        except VersionConflict as exc:
            raise Rejected(f"{str(exc.args[0])[:19]}… already has a next version: a new version is appended after the "
                           "latest one") from None
        return {"accepted": [{"kind": it.kind, "id": it.id, "type": it.type, "new": it.id not in existing} for it in batch],
                "erased": erase}

    def _check_acceptable(self, item: Item, replay: Replay) -> None:
        short = f"{item.kind} {item.id[:19]}…"
        if item.kind == "object":
            signatures = replay.signatures.get(item.id, [])
            valid = [s for s in signatures if s["valid"]]
            if item.type == "entity":
                if not any(s["signer_ref"] == item.id for s in valid):
                    raise Rejected(f"{short}: an entity must be submitted with a valid signature made by one of its own keys")
            elif is_extension_type(item.type):
                if not valid:
                    raise Rejected(f"{short}: an extension object must be signed by a registered entity")
            else:
                issuer = replay.issuer_of(item.id)
                if issuer not in replay.objects or replay.objects[issuer]["object_type"] != "entity":
                    raise Rejected(f"{short}: issuer {issuer} is not a registered entity")
                if not any(s["signer_ref"] == issuer for s in valid):
                    failed = [s["reason"] for s in signatures if s["signer_ref"] == issuer]
                    raise Rejected(f"{short}: must be submitted with a valid signature of its issuer"
                                   + (f" ({failed[0]})" if failed else ""))
                problem = check_object(replay, item.id)
                if problem:  # the node sees everything: a reference it can not find does not exist
                    raise Rejected(f"{short}: {problem.replace(UNCHECKED, 'refers to something unknown: ')}")
        elif item.kind == "record":
            rec = item.data
            if rec["target_ref"] not in replay.objects:
                raise Rejected(f"{short}: target {rec['target_ref']} is not a known object, or its content was erased")
            if replay.object_type_of(rec["target_ref"]) != rec["target_type"]:
                raise Rejected(f"{short}: target_type does not match the target object")
            if not replay.record_status[item.id].signed:
                raise Rejected(f"{short}: a record must be submitted with a valid signature of its actor")
        elif item.type in ("signature", "webauthn"):
            proof = item.data
            if proof["target_ref"] not in replay.objects and proof["target_ref"] not in replay.records:
                raise Rejected(f"{short}: target {proof['target_ref']} is not known")
            entry = next(s for s in replay.signatures[proof["target_ref"]] if s["proof_id"] == item.id)
            if not entry["valid"]:
                raise Rejected(f"{short}: {entry['reason']}")
        elif not is_extension_type(item.type):
            raise Rejected(f"{short}: unsupported proof type")

    # ---- nothing signed is withdrawn, erased or overwritten; versions are only appended ----------------------

    def _check_permanence(self, item: Item, replay: Replay, pending: Sequence[tuple[str, str]]) -> tuple[str, str] | None:
        """Apply this log's policy to erasures, and check that a new version comes from the issuer of the version it
        follows, with that issuer's signature. Whether a version may have a second follower is the policy too.
        Returns (earlier version, new version) for a new version."""
        short = f"{item.kind} {item.id[:19]}…"
        if item.kind == "record" and item.type == "erased":
            target = replay.objects.get(item.data["target_ref"])
            if target is None or target.get("object_type") not in self.policy.erasable_types:
                allowed = ", ".join(self.policy.erasable_types) or "nothing"
                raise Rejected(f"{short}: this log does not erase {target.get('object_type') if target else 'that'}: "
                               f"signed content stays (erasable here: {allowed})")
        if item.kind != "object":
            return None
        ref = item.data["content"]["digest"] if item.type == "sealed" else item.id
        prev = replay._own_predecessor(ref)
        if prev is None:
            return None
        if replay.issuer_of(prev) is None:
            raise Rejected(f"{short}: the version it follows, {prev[:19]}…, is not known here")
        if replay.issuer_of(prev) != replay.issuer_of(ref):
            raise Rejected(f"{short}: only the issuer of {prev[:19]}… may append its next version")
        if not replay._signed_by_issuer(ref):
            raise Rejected(f"{short}: a new version must be submitted with its issuer's signature")
        if item.type == "sealed":
            # Versions are listed by the identifiers people hold: for withheld content that is its registration, not
            # the digest of content the log never saw. The rules above judge by content.
            prev, ref = item.data["content"]["supersedes_ref"], item.id
        if self.store.next_version(prev) is not None or any(p == prev for p, _ in pending):
            if self.policy.allow_version_branches:
                return None        # a branch: accepted and verifiable; the version list keeps to the first follower
            latest = self.store.version_chain(prev)[-1]["ref"]
            raise Rejected(f"{short}: {prev[:19]}… already has a next version; versions are only appended: "
                           f"follow the latest, {latest}")
        return prev, ref

    def versions(self, ref: str, reader: Reader = OPERATOR) -> dict[str, Any]:
        """Every version of an object, oldest first. The reader sees the reference of each version it may open;
        the others are counted, not named."""
        self._open(ref, reader)                       # NotFound unless the reader may see this one
        chain = self.store.version_chain(ref)
        out = []
        for n, v in enumerate(chain, start=1):
            seen = self._visible(v["ref"], reader)
            level = None
            if seen:
                _, _, replay = self._open(v["ref"], reader)
                level = "public" if replay.visibility(v["ref"])["public"] else "private"
            out.append({"version": n, "ref": v["ref"] if seen else None, "added_at": v["added_at"], "level": level,
                        "latest": n == len(chain), "this": v["ref"] == ref})
        return {"id": ref, "versions": out, "count": len(out)}

    # ---- time: checkpoints and anchors ---------------------------------------------
    def make_checkpoint(self) -> dict[str, Any] | None:
        """Sign a commitment to the whole log and queue a time anchor for it with each provider. None if nothing new."""
        size = self.store.count()
        latest = self.store.latest_checkpoint()
        if latest is not None:
            after = self.store.after(latest[1], 16)
            own = {latest[0]} | {s.id for s in after if s.target_ref == latest[0]}
            if all(s.id in own or s.target_ref in own for s in after):
                return None  # only the previous checkpoint's own items were added since
        root = "sha256:" + self.store.log_root(size).hex()
        checkpoint = build_checkpoint(self.operator_ref, size, root, previous_ref=latest[0] if latest else None)
        signature = build_signature(checkpoint, self.operator_ref, self._key, key_id=self.key_id)
        items = [make_item("object", checkpoint), make_item("proof", signature)]
        stamps = []
        for name in sorted(self.providers):
            request = make_item("proof", build_timestamp_request(items[1].id, "proof", name))
            items.append(request)
            stamps.append((request.id, name))
        self._append(items, timestamps=stamps, checkpoint=(items[0].id, size, root), trusted=True)
        return {"checkpoint_ref": items[0].id, "tree_size": size, "root_hash": root}

    def process_timestamps(self, limit: int = 50) -> dict[str, int]:
        """Submit queued digests to their provider; upgrade pending attestations."""
        counts: dict[str, Any] = {"submitted": 0, "anchored": 0, "still_pending": 0, "errors": 0, "failed": 0}
        waiting = self.store.stamps_without_provider(["queued", "pending"], sorted(self.providers))
        if waiting:
            # kept as they are, to resume when the provider is configured again; said, not hidden
            counts["waiting_for_provider"] = waiting
        for ts in self.store.stamps_in(["queued", "pending"], limit, sorted(self.providers)):
            provider = self.providers.get(ts.provider)
            stored = self.store.get(ts.proof_id)
            if provider is None or stored is None or stored.item is None:
                continue
            digest = ref_digest(stored.item.data["target_ref"])
            try:
                att = provider.submit(digest) if ts.status == "queued" else provider.upgrade(digest, ts.data or b"")
            except Exception as exc:
                detail = {**ts.detail, "last_error": f"{type(exc).__name__}: {exc}"[:300]}
                failed = ts.status == "queued" and ts.attempts + 1 >= MAX_ATTEMPTS
                self.store.update_stamp(ts.proof_id, "failed" if failed else ts.status, ts.data, detail, attempt=True)
                counts["failed" if failed else "errors"] += 1
                continue
            self.store.update_stamp(ts.proof_id, att.status, att.data, att.detail, attempt=False)
            if att.status in ("anchored", "verified"):
                counts["anchored"] += 1
            elif ts.status == "queued":
                counts["submitted"] += 1
            else:
                counts["still_pending"] += 1
        return counts

    def run_cycle(self) -> dict[str, Any]:
        """One worker cycle: checkpoint the log if it grew, then drive the time anchors."""
        return {"checkpoint": self.make_checkpoint(), "timestamps": self.process_timestamps()}

    # ---- reading --------------------------------------------------------------------
    def _get(self, ref: str) -> Stored:
        if not is_ref(ref):
            raise Rejected("not a valid reference")
        stored = self.store.get(ref)
        if stored is None:
            raise NotFound(ref)
        return stored

    def _closure(self, roots: Sequence[str]) -> list[Stored]:
        """Everything that bears on ``roots``: the entities involved, and the records and proofs about them."""
        found: dict[str, Stored] = {}

        def add(items: Iterable[Stored]) -> list[Stored]:
            fresh = [s for s in items if s.id not in found]
            found.update((s.id, s) for s in fresh)
            return fresh

        level0 = add(self.store.get_many(roots))
        # records and proofs about the roots; objects that merely point at a root are subjects of their own
        level1 = add(s for s in self.store.by_target([s.id for s in level0]) if s.kind != "object")
        parties = [s.actor_ref for s in level0 + level1 if s.actor_ref]
        parties += [s.target_ref for s in level0 if s.kind != "object" and s.target_ref]
        entities = add(self.store.get_many(parties))
        # records and proofs about those entities, never objects (an object about an entity is its issuer's to disclose)
        entity_items = add(s for s in self.store.by_target([s.id for s in entities]) if s.kind != "object")
        # whoever made records about those entities: their keys are needed to check their signatures
        vouchers = add(self.store.get_many([s.actor_ref for s in entity_items if s.kind == "record" and s.actor_ref]))
        entity_items += add(s for s in self.store.by_target([v.id for v in vouchers])
                            if s.kind == "proof" or s.type in ("key_added", "key_revoked"))
        level2 = add(s for s in self.store.by_target([s.id for s in level1 + entity_items]) if s.kind != "object")
        add(self.store.by_target([s.id for s in level2 if s.kind == "proof"]))
        return sorted(found.values(), key=lambda s: s.seq)

    @staticmethod
    def _replay(stored: Sequence[Stored]) -> Replay:
        r = Replay()
        for s in stored:
            if s.item is not None:
                r.feed(s.item, s.received_at)
        return r

    def _subject_of(self, stored: Stored) -> Stored:
        for _ in range(4):
            if stored.kind == "object" or not stored.target_ref:
                return stored
            target = self.store.get(stored.target_ref)
            if target is None:
                return stored
            stored = target
        return stored

    def _open(self, ref: str, reader: Reader) -> tuple[Stored, list[Stored], Replay]:
        stored = self._get(ref)
        subject = self._subject_of(stored)
        roots = [ref] if subject.id == ref else [ref, subject.id]
        closure = self._closure(roots)
        replay = self._replay(closure)
        if not reader.operator and subject.type not in ALWAYS_PUBLIC:
            if subject.item is None or not replay.can_view(subject.id, frozenset()):
                raise NotFound(ref)
        return stored, closure, replay

    def _visible(self, ref: str | None, reader: Reader) -> bool:
        if not ref:
            return False
        try:
            self._open(ref, reader)
        except (NotFound, Rejected):
            return False
        return True

    def get(self, ref: str, reader: Reader = OPERATOR) -> dict[str, Any]:
        stored, _, _ = self._open(ref, reader)
        if stored.item is None:
            raise Erased(ref)
        return {"id": stored.id, "kind": stored.kind, "type": stored.type, "data": stored.item.data,
                "received_at": stored.received_at, "seq": stored.seq}

    def _attestations(self, stored: Sequence[Stored]) -> dict[str, dict[str, Any]]:
        ids = [s.id for s in stored if s.kind == "proof" and s.type == "timestamp"]
        return {pid: {"provider": ts.provider, "status": ts.status, "detail": ts.detail, "updated_at": ts.updated_at,
                      "data": base64.b64encode(ts.data).decode("ascii") if ts.data else None}
                for pid, ts in self.store.stamps_for(ids).items()}

    def _context(self, subject: Stored, reader: Reader, depth: int = 0) -> list[str]:
        """Other objects needed to judge ``subject``: the earlier versions it names, as far as this reader may see."""
        if subject.item is None or subject.kind != "object" or depth > 2:
            return []
        wanted = [r for r in subject.item.context_refs if r != subject.actor_ref]
        out: list[str] = []
        for ref in dict.fromkeys(r for r in wanted if r and r != subject.id):
            found = self.store.get(ref)
            if found is not None and found.kind == "object" and found.type != "entity" and self._visible(ref, reader):
                out.append(ref)
                out += self._context(found, reader, depth + 1)
        return list(dict.fromkeys(out))

    def _profile(self, entity_ref: str | None, reader: Reader) -> str | None:
        """The entity's current profile, if this reader may see it. An erased profile means: show no name."""
        latest = self.store.latest_by_actor("object", "profile", entity_ref) if entity_ref else None
        if latest is None or latest.item is None or not self._visible(latest.id, reader):
            return None
        return latest.id

    def _checkpoints_for(self, subject: str, closure: Sequence[Stored], replay: Replay) -> list[tuple[str, int, str]]:
        """The earliest checkpoint covering the subject's signature (tightest time bound) and the latest (widest order proof)."""
        latest = self.store.latest_checkpoint()
        if latest is None:
            return []
        sig_ids = {s["proof_id"] for s in replay.issuer_signatures(subject)}
        indexes = [s.index for s in closure if s.id in sig_ids]
        first = self.store.first_checkpoint_covering(min(indexes)) if indexes else None
        return [cp for cp in dict.fromkeys([first, latest]) if cp is not None]

    def bundle(self, ref: str, reader: Reader = OPERATOR) -> dict[str, Any]:
        """A self-contained package that lets anyone verify ``ref`` offline."""
        subject, closure, replay = self._open(ref, reader)
        if subject.kind != "object":
            raise Rejected("bundles are built for objects; pass the id of an entity or a claim")
        if subject.item is None:
            raise Erased(ref)
        context = self._context(subject, reader)
        checkpoints = self._checkpoints_for(ref, closure, replay)
        issuer = replay.issuer_of(ref)
        profiles = [p for p in [self._profile(issuer, reader)] if p]
        if checkpoints or profiles or context:
            closure = self._closure([ref] + context + [cp[0] for cp in checkpoints] + profiles)
            replay = self._replay(closure)
        present = [s for s in closure if s.item is not None]
        sig_ids = {ref} | {s["proof_id"] for s in replay.issuer_signatures(ref)}
        log = []
        for i, (cp_ref, size, root) in enumerate(checkpoints):
            covered = [s for s in present if s.index < size]
            if i == 0 and len(checkpoints) > 1:
                covered = [s for s in covered if s.id in sig_ids]   # the early checkpoint only dates the signature
            paths = self.store.log_paths([s.index for s in covered], size)
            log.append({"checkpoint_ref": cp_ref, "tree_size": size, "root_hash": root,
                        "inclusion": {s.id: {"index": s.index, "path": [h.hex() for h in paths[s.index]]} for s in covered}})
        sizes = sorted({size for _, size, _ in checkpoints})
        consistency = [{"first": a, "second": b, "path": [h.hex() for h in self.store.log_consistency(a, b)]}
                       for a, b in zip(sizes, sizes[1:])]
        return {"bundle_version": BUNDLE_VERSION, "subject": ref,
                "items": [{"kind": s.kind, "id": s.id, "data": s.item.data, "received_at": s.received_at} for s in present],
                "timestamps": self._attestations(present), "log": log,
                **({"consistency": consistency} if consistency else {})}

    def verify(self, ref: str, reader: Reader = OPERATOR) -> dict[str, Any]:
        """Runs the exact code an offline verifier runs."""
        return verify_bundle(self.bundle(ref, reader), as_of=now_utc())

    def state(self, ref: str, reader: Reader = OPERATOR) -> dict[str, Any]:
        stored, _, _ = self._open(ref, reader)
        if stored.item is None:
            return {"id": ref, "object_type": stored.type, "state": {"content": "erased"}, "erased_at": stored.erased_at,
                    "signed_by_issuer": None, "timestamps": []}
        report = self.verify(ref, reader)
        return {"id": ref, "object_type": report.get("object_type"), "state": {**report.get("state", {}), "content": "present"},
                "signed_by_issuer": report["signed_by_issuer"], "timestamps": report.get("timestamps", []),
                "order_verified": report.get("order_verified", False)}

    def history(self, ref: str, reader: Reader = OPERATOR) -> list[dict[str, Any]]:
        """Everything recorded about an object, in the order the node received it."""
        subject, closure, replay = self._open(ref, reader)
        attestations = self._attestations(closure)
        targets = {ref} | {s.id for s in closure if s.kind == "proof" and s.type == "signature" and s.target_ref == ref}
        out: list[dict[str, Any]] = []
        for s in closure:
            base = {"seq": s.seq, "received_at": s.received_at, "id": s.id}
            data = s.item.data if s.item is not None else None
            if s.id == ref:
                out.append({**base, "event": "created", **({"claimed_at": data["created_at"]} if data else {"content": "erased"})})
            elif s.kind == "proof" and s.type == "signature" and s.target_ref == ref:
                out.append({**base, "event": "signed", "signer_ref": s.actor_ref})
            elif s.kind == "proof" and s.type == "timestamp" and s.target_ref in targets:
                att = attestations.get(s.id, {})
                out.append({**base, "event": "anchor", "provider": att.get("provider"), "status": att.get("status"),
                            "detail": att.get("detail", {})})
            elif s.kind == "record" and s.target_ref == ref:
                st = replay.record_status.get(s.id)
                entry = {**base, "event": s.type, "actor_ref": s.actor_ref}
                if st is not None and data is not None:
                    entry.update(authorized=st.authorized, effective=st.effective, note=st.reason, payload=data["payload"],
                                 claimed_at=data["recorded_at"])
                out.append(entry)
        if subject.erased_at:
            out.append({"event": "content_erased", "received_at": subject.erased_at, "id": ref})
        return out

    def records(self, ref: str, reader: Reader = OPERATOR) -> list[dict[str, Any]]:
        self._open(ref, reader)
        return [{"id": s.id, "data": s.item.data, "received_at": s.received_at}
                for s in self.store.by_target([ref]) if s.kind == "record" and s.item is not None]

    def proofs(self, ref: str, reader: Reader = OPERATOR) -> list[dict[str, Any]]:
        self._open(ref, reader)
        stored = [s for s in self.store.by_target([ref]) if s.kind == "proof" and s.item is not None]
        att = self._attestations(stored)
        return [{"id": s.id, "data": s.item.data, "received_at": s.received_at,
                 **({"attestation": att[s.id]} if s.id in att else {})} for s in stored]

    # ---- the log, for anyone ---------------------------------------------------------
    def latest_checkpoint(self) -> dict[str, Any] | None:
        latest = self.store.latest_checkpoint()
        if latest is None:
            return None
        ref, size, root = latest
        stored = self.store.get(ref)
        return {"checkpoint_ref": ref, "tree_size": size, "root_hash": root, "received_at": stored.received_at if stored else None,
                "issuer_ref": self.operator_ref, "log_size": self.store.count()}

    def consistency_proof(self, first: int, second: int) -> dict[str, Any]:
        """Proof that the log of ``second`` items extends the log of ``first`` items. Reveals only hashes."""
        latest = self.store.latest_checkpoint()
        limit = latest[1] if latest else 0
        if not 0 < first <= second <= limit:
            raise Rejected(f"need 0 < first <= second <= {limit}, the size of the latest checkpoint")
        return {"first": first, "second": second, "path": [h.hex() for h in self.store.log_consistency(first, second)],
                "first_root": "sha256:" + self.store.log_root(first).hex(),
                "second_root": "sha256:" + self.store.log_root(second).hex()}

    def inclusion_proof(self, ref: str) -> dict[str, Any]:
        """Where an item sits in the log. Reveals a position, never content."""
        stored = self._get(ref)
        latest = self.store.latest_checkpoint()
        if latest is None or stored.index >= latest[1]:
            return {"id": ref, "included": False, "note": "not covered by a checkpoint yet"}
        path = self.store.log_paths([stored.index], latest[1])[stored.index]
        return {"id": ref, "included": True, "index": stored.index, "checkpoint_ref": latest[0], "tree_size": latest[1],
                "root_hash": latest[2], "path": [h.hex() for h in path]}
