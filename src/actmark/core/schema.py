"""Schema validation and the type registry.

Core types are validated strictly. Extension types (``namespace:name``) are
accepted, hashed, stored and referencable, but the core does not interpret them.

A package may add types of its own with ``register_schemas``: its schemas and its additions to the registry are
then used beside the core's. A verifier that meets a type nobody registered treats it as opaque (``strict=False``):
kept, hashed, not interpreted. A log refuses it (``strict=True``).
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

from .canonical import CanonicalizationError, canonicalize


class ValidationError(ValueError):
    """Input rejected: malformed, unknown core type, or outside the canonical profile."""


class UnknownType(ValidationError):
    """A type without a namespace that no registered schema package defines."""


_PACKAGES = ["actmark.schemas"]          # later packages come first: they may add types and replace schemas
_MERGED = ("registry", "record_payloads")   # these are joined across packages, section by section


def register_schemas(package: str) -> None:
    """Add a package of JSON Schemas (and a registry.json listing its types) to the ones validation uses."""
    if package not in _PACKAGES:
        _PACKAGES.append(package)
        load_schema.cache_clear()
        _validator.cache_clear()


def _read(package: str, name: str) -> dict[str, Any] | None:
    source = resources.files(package).joinpath(f"{name}.json")
    return json.loads(source.read_text(encoding="utf-8")) if source.is_file() else None


@lru_cache(maxsize=None)
def load_schema(name: str) -> dict[str, Any]:
    found = [s for s in (_read(package, name) for package in _PACKAGES) if s is not None]
    if not found:
        raise FileNotFoundError(f"no schema named {name!r}")
    if name not in _MERGED:
        return found[-1]
    merged: dict[str, Any] = {}
    for schema in found:
        for key, value in schema.items():
            merged[key] = {**merged[key], **value} if isinstance(value, dict) and isinstance(merged.get(key), dict) else value
    return merged


@lru_cache(maxsize=None)
def _validator(name: str, key: str | None = None) -> Draft202012Validator:
    schema = load_schema(name)
    return Draft202012Validator(schema[key] if key else schema)


def registry() -> dict[str, Any]:
    return load_schema("registry")


def is_extension_type(type_name: str) -> bool:
    return ":" in type_name


def is_interpreted(type_name: str) -> bool:
    """Is this an object type the loaded schemas define? Extension types and unknown ones are opaque."""
    return registry()["object_types"].get(type_name) == "implemented"


def _check(validator: Draft202012Validator, value: Any, what: str) -> None:
    errors = sorted(validator.iter_errors(value), key=lambda e: list(e.absolute_path))
    if errors:
        err = errors[0]
        path = "/".join(str(p) for p in err.absolute_path) or "(root)"
        raise ValidationError(f"{what}: {err.message[:300]} at {path}")


def _check_type(kind: str, type_name: str, what: str, strict: bool = True) -> str:
    """Return the registry status of a type. An unknown type without a namespace: raise, or "opaque" if not strict."""
    if is_extension_type(type_name):
        return "extension"
    status = registry()[kind].get(type_name)
    if status is None:
        if not strict:
            return "opaque"
        raise UnknownType(f"{what}: unknown type {type_name!r}; extension types need a namespace prefix")
    return status


# Schemas of core object types by version. A type not listed here has the single version "1.0".
_VERSIONED = {"entity": {"1.0": "entity", "2.0": "entity_v2"}}


def _schema_name(object_type: str, version: str) -> str:
    versions = _VERSIONED.get(object_type, {"1.0": object_type})
    if version not in versions:
        raise ValidationError(f"{object_type}: unsupported schema_version {version!r}")
    return versions[version]


def is_retired(object_type: str, version: str) -> bool:
    """Retired schema versions still verify, but a log refuses new submissions that use them."""
    return registry().get("schema_versions", {}).get(object_type, {}).get(version) == "retired"


def _canonical(value: Any, what: str) -> bytes:
    try:
        return canonicalize(value)
    except CanonicalizationError as exc:
        raise ValidationError(f"{what}: {exc}") from exc


def validate_object(envelope: Any, strict: bool = True) -> bytes:
    """Validate an object envelope and return its canonical bytes."""
    _check(_validator("envelope"), envelope, "envelope")
    status = _check_type("object_types", envelope["object_type"], "envelope", strict)
    if status == "reserved":
        raise ValidationError(f"object type {envelope['object_type']!r} is not available yet")
    if status == "implemented":
        name = _schema_name(envelope["object_type"], envelope["schema_version"])
        _check(_validator(name), envelope["content"], f"{envelope['object_type']} content")
    if envelope["object_type"] == "entity":
        key_ids = [vm["key_id"] for vm in envelope["content"]["verification_methods"]]
        if len(set(key_ids)) != len(key_ids):
            raise ValidationError("entity content: duplicate key_id")
    return _canonical(envelope, "envelope")


def validate_record(record: Any, strict: bool = True) -> bytes:
    _check(_validator("record"), record, "record")
    status = _check_type("record_types", record["record_type"], "record", strict)
    if status == "reserved":
        raise ValidationError(f"record type {record['record_type']!r} is not available yet")
    if status == "derived":
        raise ValidationError(
            f"record type {record['record_type']!r} is derived from objects and proofs and can not be submitted"
        )
    if status == "implemented":
        _check(_validator("record_payloads", record["record_type"]), record["payload"], f"{record['record_type']} payload")
    return _canonical(record, "record")


def validate_proof(proof: Any, strict: bool = True) -> bytes:
    _check(_validator("proof"), proof, "proof")
    status = _check_type("proof_types", proof["proof_type"], "proof", strict)
    if status == "reserved":
        raise ValidationError(f"proof type {proof['proof_type']!r} is not available yet")
    return _canonical(proof, "proof")
