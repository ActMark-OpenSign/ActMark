"""Canonical JSON for ActMark (RFC 8785 JCS, restricted profile).

Profile restrictions:
  * no floating point numbers anywhere in hashed content; decimals travel as strings
  * integers must fit in the IEEE-754 safe range (|n| <= 2**53 - 1)
  * strings must be valid Unicode in NFC form
  * object keys must be unique strings

Within this profile the output is byte-identical to RFC 8785 and to
``JSON.stringify`` over key-sorted objects in ECMAScript.
"""
from __future__ import annotations

import json
import unicodedata
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


class CanonicalizationError(ValueError):
    """Raised when a value is outside the ActMark canonical JSON profile."""


def _string(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("string contains a lone surrogate") from exc
    if not unicodedata.is_normalized("NFC", s):
        raise CanonicalizationError("string is not in Unicode NFC form")
    # json.dumps escaping matches ECMAScript JSON.stringify for well-formed strings.
    return json.dumps(s, ensure_ascii=False)


def _serialize(value: Any, depth: int) -> str:
    if depth > 64:
        raise CanonicalizationError("nesting deeper than 64 levels")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError("integer outside the safe range; use a decimal string")
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError("floating point numbers are not allowed; use a decimal string")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(v, depth + 1) for v in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_string(k) + ":" + _serialize(value[k], depth + 1) for k in keys) + "}"
    raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes of ``value``."""
    return _serialize(value, 0).encode("utf-8")


def _reject_float(text: str) -> Any:
    raise CanonicalizationError(f"floating point number {text!r} is not allowed; use a decimal string")


def _reject_constant(text: str) -> Any:
    raise CanonicalizationError(f"{text} is not valid JSON")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise CanonicalizationError(f"duplicate object key {key!r}")
        out[key] = val
    return out


def parse_strict(data: bytes | str) -> Any:
    """Parse JSON, rejecting floats, NaN/Infinity and duplicate keys."""
    if isinstance(data, bytes):
        try:
            data = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanonicalizationError("input is not valid UTF-8") from exc
    try:
        return json.loads(
            data,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except json.JSONDecodeError as exc:
        raise CanonicalizationError(f"invalid JSON: {exc.msg}") from exc
    except RecursionError as exc:
        raise CanonicalizationError("nesting too deep") from exc
