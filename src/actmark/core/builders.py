"""Helpers that build well-formed envelopes, records and proofs. Pure functions, no IO."""
from __future__ import annotations

from typing import Any, Callable, Iterable

from .. import PROTOCOL, PROTOCOL_VERSION
import base64
import os

from .ids import ref_of
from .signing import b64e, sign_ref, signing_message
from .timeutil import now_utc

_HEAD = {"protocol": PROTOCOL, "protocol_version": PROTOCOL_VERSION}


def new_nonce() -> str:
    """Random value that makes the identifier of private, guessable content unguessable."""
    return base64.b64encode(os.urandom(18)).decode("ascii")


def _with_nonce(obj: dict[str, Any], nonce: str | bool | None) -> dict[str, Any]:
    if nonce:
        obj["nonce"] = new_nonce() if nonce is True else nonce
    return obj


def build_object(object_type: str, content: dict[str, Any], *, references: Iterable[dict[str, Any]] = (),
                 created_at: str | None = None, schema_version: str = "1.0",
                 nonce: str | bool | None = None) -> dict[str, Any]:
    return _with_nonce({**_HEAD, "object_type": object_type, "schema_version": schema_version,
                        "created_at": created_at or now_utc(), "content": content, "references": list(references)}, nonce)


def build_entity(public_key: str, *, entity_type: str = "organization", key_id: str = "key-1",
                 algorithm: str = "Ed25519", created_at: str | None = None) -> dict[str, Any]:
    """An entity is its keys and nothing else. It is public and permanent, so it must not carry personal data.

    Names and other descriptive data go in a profile (``build_profile``), which can be kept private and erased.
    """
    content: dict[str, Any] = {
        "entity_type": entity_type,
        "verification_methods": [{"key_id": key_id, "algorithm": algorithm, "public_key": public_key}],
    }
    return build_object("entity", content, created_at=created_at, schema_version="2.0")


def build_profile(issuer_ref: str, name: str, *, identifiers: Iterable[dict[str, str]] = (),
                  metadata: dict[str, Any] | None = None, created_at: str | None = None,
                  nonce: str | bool | None = None) -> dict[str, Any]:
    """How an entity describes itself. The latest profile that is not erased is the one shown."""
    content: dict[str, Any] = {"issuer_ref": issuer_ref, "name": name}
    if identifiers:
        content["identifiers"] = list(identifiers)
    if metadata:
        content["metadata"] = metadata
    return build_object("profile", content, created_at=created_at, nonce=nonce)


def build_fact(issuer_ref: str, text: str, value: Any = True, *, statement: dict[str, Any] | None = None,
               evidence: Iterable[dict[str, Any]] = (), references: Iterable[dict[str, Any]] = (),
               metadata: dict[str, Any] | None = None, issued_at: str | None = None,
               created_at: str | None = None, nonce: str | bool | None = None) -> dict[str, Any]:
    now = created_at or now_utc()
    content = {
        "claim_type": "fact", "issuer_ref": issuer_ref,
        "statement": {"text": text, **(statement or {})},
        "assertion": {"mode": "exact", "value": value},
        "temporal": {"issued_at": issued_at or now},
        "evidence": list(evidence), "metadata": metadata or {},
    }
    return build_object("claim", content, references=references, created_at=now, nonce=nonce)


def build_record(record_type: str, target_type: str, target_ref: str, actor_ref: str, *,
                 payload: dict[str, Any] | None = None, references: Iterable[dict[str, Any]] = (),
                 previous_record_refs: Iterable[str] = (), recorded_at: str | None = None,
                 nonce: str | bool | None = None) -> dict[str, Any]:
    return _with_nonce({**_HEAD, "record_type": record_type, "target_type": target_type, "target_ref": target_ref,
                        "actor_ref": actor_ref, "recorded_at": recorded_at or now_utc(), "payload": payload or {},
                        "references": list(references), "previous_record_refs": list(previous_record_refs)}, nonce)


def build_checkpoint(issuer_ref: str, tree_size: int, root_hash: str, *, previous_ref: str | None = None,
                     created_at: str | None = None) -> dict[str, Any]:
    content: dict[str, Any] = {"issuer_ref": issuer_ref, "tree_size": tree_size, "root_hash": root_hash}
    if previous_ref:
        content["previous_ref"] = previous_ref
    return build_object("checkpoint", content, created_at=created_at)


def build_signature(target: dict[str, Any], signer_ref: str, private_key: str | None, *, key_id: str = "key-1",
                    algorithm: str = "Ed25519", created_at: str | None = None,
                    sign: Callable[[bytes], bytes] | None = None) -> dict[str, Any]:
    """Sign an object or a record. The proof lives outside the hashed content.

    ``sign``: for a key that never leaves a hardware module (an HSM, a cloud KMS): it gets the exact message an
    Ed25519 signature covers and returns the raw signature. Then ``private_key`` is not used (pass None)."""
    target_ref = ref_of(target)
    target_type = target.get("object_type") or "record"
    value = b64e(sign(signing_message(target_ref))) if sign is not None else sign_ref(private_key, target_ref, algorithm)
    return {**_HEAD, "proof_type": "signature", "target_type": target_type, "target_ref": target_ref,
            "algorithm": algorithm, "verification_method": key_id, "signer_ref": signer_ref,
            "proof_value": value, "created_at": created_at or now_utc()}


def build_webauthn_proof(target_ref: str, target_type: str, signer_ref: str, key_id: str, assertion: dict[str, str], *,
                         algorithm: str = "ES256", created_at: str | None = None) -> dict[str, Any]:
    """Wrap what a passkey returned for ``webauthn_challenge(target_ref)``.

    ``assertion``: ``authenticator_data``, ``client_data_json`` and the signature as ``proof_value``, all base64.
    """
    return {**_HEAD, "proof_type": "webauthn", "target_type": target_type, "target_ref": target_ref,
            "algorithm": algorithm, "verification_method": key_id, "signer_ref": signer_ref,
            "proof_value": assertion["proof_value"], "authenticator_data": assertion["authenticator_data"],
            "client_data_json": assertion["client_data_json"], "created_at": created_at or now_utc()}


def build_timestamp_request(target_ref: str, target_type: str, provider: str, *,
                            created_at: str | None = None) -> dict[str, Any]:
    return {**_HEAD, "proof_type": "timestamp", "target_type": target_type, "target_ref": target_ref,
            "provider": provider, "digest_algorithm": "sha256", "created_at": created_at or now_utc()}


def build_sealed(issuer_ref: str, digest: str, sealed_type: str, *, about: dict[str, Any] | None = None,
                 supersedes: str | None = None, created_at: str | None = None,
                 nonce: str | bool | None = None) -> dict[str, Any]:
    """Register that content with this digest exists, without handing the content over."""
    content: dict[str, Any] = {"issuer_ref": issuer_ref, "digest": digest, "sealed_type": sealed_type}
    if about:
        content["about"] = about
    if supersedes:
        content["supersedes_ref"] = supersedes
    return build_object("sealed", content, created_at=created_at, nonce=nonce)
