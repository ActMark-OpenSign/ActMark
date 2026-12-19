"""Content addressing: every object, record and proof is identified by its hash."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .canonical import canonicalize

REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def ref_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def ref_of(value: Any) -> str:
    """Identifier of a JSON value: SHA-256 over its canonical bytes."""
    return ref_of_bytes(canonicalize(value))


def is_ref(value: Any) -> bool:
    return isinstance(value, str) and REF_RE.match(value) is not None


def ref_digest(ref: str) -> bytes:
    if not is_ref(ref):
        raise ValueError(f"not a reference: {ref!r}")
    return bytes.fromhex(ref[7:])
