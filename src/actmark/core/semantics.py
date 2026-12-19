"""Semantic checks that a JSON Schema can not express: do the things an object refers to exist, and do they fit.

``check_object`` runs against a Replay that already holds the object's context.
A log refuses objects that fail; an offline verifier reports the failure.
"""
from __future__ import annotations

from typing import Any

from .replay import Replay


def _typed(r: Replay, ref: str, object_type: str) -> dict[str, Any] | None:
    obj = r.objects.get(ref)
    return obj if obj is not None and obj["object_type"] == object_type else None


UNCHECKED = "could not be checked here: "


def _absent(r: Replay, ref: str, wrong: str) -> str:
    """A reference that is simply not available (hidden from this viewer, say) is different from a wrong one."""
    if ref not in r.objects:
        return f"{UNCHECKED}{ref[:19]}… is not available"
    return wrong


def is_unchecked(message: str | None) -> bool:
    return bool(message) and message.startswith(UNCHECKED)


def _supersedes(obj: dict[str, Any]) -> list[str]:
    return [ref["target_ref"] for ref in obj.get("references", []) if ref["relation_type"] == "supersedes"]


def check_replacement(r: Replay, ref: str) -> str | None:
    """An object that names an earlier version in ``supersedes_ref``: the earlier one must be of the same type, by the
    same issuer, and registered first."""
    obj = r.objects[ref]
    kind, content = obj["object_type"], obj["content"]
    old_ref = content.get("supersedes_ref")
    if old_ref:
        old = _typed(r, old_ref, kind)
        if old is None:
            return _absent(r, old_ref, f"supersedes_ref does not point to a {kind} object")
        if old["content"]["issuer_ref"] != content["issuer_ref"]:
            return "only its issuer may replace a registration"
        if kind == "sealed" and old["content"]["sealed_type"] != content["sealed_type"]:
            return "a sealed registration can only replace one of the same sealed_type"
        if r.position(old_ref) > r.position(ref):
            return "the version being replaced must be registered first"
    return None


# object type -> (replay, ref) -> why the object is unacceptable, or None. Other packages add their types.
CHECKERS: dict[str, Any] = {"sealed": check_replacement}


def check_object(r: Replay, ref: str) -> str | None:
    """Return why the object is unacceptable, or None. Types without a checker are not judged."""
    checker = CHECKERS.get(r.objects[ref]["object_type"])
    return checker(r, ref) if checker else None
