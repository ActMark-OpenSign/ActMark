"""What a log accepts: choices for whoever runs it, not rules of the protocol.

The protocol fixes what makes evidence checkable by anyone: identifiers, signatures, the log's proofs, who may change
keys, who co-signs (see ``spec/design.md``). A log operator still decides a few things the protocol does not need to
fix, because they depend on who uses the log and under which law. They live here, with cautious defaults,
 and a log takes them from its configuration (``node.json``, section ``policy``).

A verifier does not read this. Evidence accepted under one policy verifies everywhere: these settings only decide
what a log refuses at submission. The schemas keep wider bounds of their own, which exist so that a verifier is
never asked to process unbounded input; a policy may stay within them, not beyond.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, fields
from typing import Any, Mapping

from .replay import Item


@dataclass(frozen=True)
class LogPolicy:
    # Which object types the owner may erase (the content leaves the log; the entry and its identifier stay).
    # Default: only a profile (a name), so that signed content stays; a log under other law may allow more.
    erasable_types: tuple[str, ...] = ("profile",)
    # A version follows the latest one only (one line, no branches). With branches allowed, a second follower
    # of the same version is accepted and verifiable; the version list keeps following the first (the main line).
    allow_version_branches: bool = False
    # Submission size: protection for the log, not the protocol.
    max_batch_items: int = 64
    max_item_bytes: int = 262_144
    # What one disclosure or naming may carry. The schemas allow more (see their bounds); these are the log's limits.
    max_label_chars: int = 200
    max_note_chars: int = 2000
    max_checkable: int = 16
    max_audience: int = 64
    max_named_signers: int = 64

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> "LogPolicy":
        """From a configuration section; unknown keys are refused, so that a typo is not silently ignored."""
        raw = dict(raw or {})
        known = {f.name for f in fields(cls)}
        unknown = sorted(set(raw) - known)
        if unknown:
            raise ValueError(f"unknown policy setting(s): {', '.join(unknown)}")
        # each value of its own type, named in the error with an example: the text "false" is not
        # false, and a single type name is not a list of its letters
        if "allow_version_branches" in raw and not isinstance(raw["allow_version_branches"], bool):
            raise ValueError("policy allow_version_branches must be true or false (JSON booleans, not text), "
                             'e.g. "allow_version_branches": false')
        if "erasable_types" in raw:
            types = raw["erasable_types"]
            if not isinstance(types, (list, tuple)) or not all(
                    isinstance(t, str) and re.fullmatch(r"[a-z][a-z0-9_]*(:[a-z][a-z0-9_.]*)?", t) for t in types):
                raise ValueError('policy erasable_types must be a list of object type names, e.g. "erasable_types": '
                                 '["profile"]')
            raw["erasable_types"] = tuple(types)
        for name, value in raw.items():
            if name.startswith("max_") and (not isinstance(value, int) or isinstance(value, bool) or value < 1):
                raise ValueError(f"policy {name} must be a positive whole number")
        return cls(**raw)

    def as_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["erasable_types"] = list(self.erasable_types)
        return out

    def check_item(self, item: Item) -> str | None:
        """Why this log refuses the item under its limits, or None."""
        if len(item.canonical) > self.max_item_bytes:
            return f"larger than {self.max_item_bytes} bytes"
        if item.kind != "record":
            return None
        payload = item.data.get("payload") or {}
        if item.type == "disclosed":
            if len(payload.get("label") or "") > self.max_label_chars:
                return f"a label longer than {self.max_label_chars} characters"
            if len(payload.get("note") or "") > self.max_note_chars:
                return f"a note longer than {self.max_note_chars} characters"
            if len(payload.get("checkable") or ()) > self.max_checkable:
                return f"more than {self.max_checkable} checkable fingerprints"
            if isinstance(payload.get("audience"), list) and len(payload["audience"]) > self.max_audience:
                return f"an audience of more than {self.max_audience} entities"
        if item.type == "signers_named" and len(payload.get("signers") or ()) > self.max_named_signers:
            return f"more than {self.max_named_signers} named signers"
        return None
