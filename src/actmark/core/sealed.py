"""Sealed registrations: committing to content without handing it over, and checking it when it is shown."""
from __future__ import annotations

from typing import Any

from .ids import ref_of, ref_of_bytes


def digest_of(content: Any) -> str:
    """Identifier of content that will be kept outside the log: bytes as they are, text as UTF-8,
    anything else as canonical JSON. Guessable content should carry a random field, or its digest gives it away."""
    if isinstance(content, (bytes, bytearray)):
        return ref_of_bytes(bytes(content))
    if isinstance(content, str):
        return ref_of_bytes(content.encode("utf-8"))
    return ref_of(content)


def check_revealed(registration: dict[str, Any], original: Any) -> list[str]:
    """Problems found when ``original`` is shown for an object that commits to it by digest (a ``sealed`` registration); empty if it matches."""
    content = registration["content"]
    problems = []
    if digest_of(original) != content["digest"]:
        problems.append("the content shown is not the content that was registered")
    if (registration["object_type"] == "sealed" and isinstance(original, dict) and "object_type" in original
            and original["object_type"] != content["sealed_type"]):
        problems.append(f"registered as {content['sealed_type']!r} but the content is a {original['object_type']!r}")
    return problems
