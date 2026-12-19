"""Replacing a lost key: an optional reference, not part of the protocol.

The protocol lets an entity change its own keys and nothing else. Whether a lost key can be replaced at all, and by
whom, depends on the application: some must never allow it, some want two parties, some want six people. So the
kernel has no rule for it. This package is one way to do it, small enough to read and to change, and off until
``enable()`` is called. A verifier that has not enabled it lists these records as uninterpreted and does not accept a
key installed this way.

Two record types, both about an entity:

* ``recovery_set``: made by the entity itself, with one of its current keys. It names the entities that may replace
  its keys (``guardians``) and how many of them it takes (``threshold``). The latest one counts; an empty list turns
  recovery off. An entity that never made one can not be recovered.
* ``key_replaced``: made by a guardian. It takes effect once ``threshold`` of the guardians the entity named have
  signed the record: the listed keys are revoked and the new one is added. A request still waiting for signatures
  lapses when the entity makes a new ``recovery_set``: that is how the entity calls one off.

The one thing to keep if you write your own: the parties that may replace a key are chosen beforehand by the entity,
with its own key. Without that, any two entities could name themselves the guardians of a third.
"""
from __future__ import annotations

from typing import Any

from ..core import schema
from ..core.replay import RECORD_RULES, REAPPLY_WHEN_SIGNED, RecordStatus, Replay

RECORD_TYPES = ("recovery_set", "key_replaced")


def guardians_of(self: Replay, entity_ref: str) -> tuple[list[str], int]:
    """The guardians the entity named last, and how many of them it takes. ([], 0): recovery is off."""
    latest = self.effective_records("recovery_set", entity_ref)
    if not latest:
        return [], 0
    payload = self.records[latest[-1]]["payload"]
    return list(payload["guardians"]), payload["threshold"]


def apply_record(self: Replay, status: RecordStatus, rec: dict[str, Any], target: dict[str, Any]) -> None:
    payload, entity_ref = rec["payload"], rec["target_ref"]
    if target["object_type"] != "entity":
        status.reason = "recovery is about an entity's keys"
    elif rec["record_type"] == "recovery_set":
        guardians, threshold = payload["guardians"], payload["threshold"]
        if rec["actor_ref"] != entity_ref:
            status.reason = "only the entity itself names its guardians"
        elif entity_ref in guardians:
            status.reason = "an entity can not be its own guardian"
        elif threshold > len(guardians) or (guardians and threshold < 1):
            status.reason = "the threshold is between 1 and the number of guardians"
        else:
            status.authorized = status.effective = True
            status.reason = "ok"
    else:
        guardians, threshold = guardians_of(self, entity_ref)
        if not guardians:
            status.reason = "this entity has named no guardians: its keys can not be replaced"
            return
        if rec["actor_ref"] not in guardians:
            status.reason = "only a guardian the entity named may replace its keys"
            return
        latest = self.effective_records("recovery_set", entity_ref)[-1]
        if status.id in self.order and self.order.index(status.id) < self.order.index(latest):
            status.reason = "the entity named its guardians again after this request: it no longer counts"
            return
        agreed = {s["signer_ref"] for s in self.signatures.get(status.id, []) if s["valid"]} & set(guardians)
        if len(agreed) < threshold:
            status.reason = f"waiting for {threshold - len(agreed)} more of the entity's guardians"
            return
        keys, method = self.keys[entity_ref], payload["verification_method"]
        if method["key_id"] in keys:
            status.authorized, status.reason = True, "key_id already exists; ignored"
            return
        for key_id in payload["revoke_key_ids"]:
            if key_id in keys:
                keys[key_id]["active"] = False
        keys[method["key_id"]] = {"algorithm": method["algorithm"], "public_key": method["public_key"], "active": True}
        status.authorized = status.effective = True
        status.reason = "ok"


def enable() -> None:
    """Load these types and rules into this process. Call it before validating, replaying or verifying."""
    schema.register_schemas(__name__)
    RECORD_RULES.update({rtype: apply_record for rtype in RECORD_TYPES})
    REAPPLY_WHEN_SIGNED.add("key_replaced")
