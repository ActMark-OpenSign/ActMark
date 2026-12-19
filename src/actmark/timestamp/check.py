"""Client-side checking of timestamp attestations.

``verify_bundle`` can be handed ``check_attestation`` so that the status of
every timestamp is re-derived from the attestation bytes themselves instead of
taken from what the server reported.
"""
from __future__ import annotations

import json
from typing import Any

from ..core.ids import ref_digest
from ..core.signing import b64d, b64e


def _check_local_dev(digest: bytes, data: bytes) -> dict[str, Any]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    info = json.loads(data)
    if info["digest"] != digest.hex():
        raise ValueError("attestation is for a different digest")
    message = b"ACTMARK-LOCAL-TS-V1\n" + digest + info["time"].encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(b64d(info["public_key"])).verify(b64d(info["signature"]), message)
    except InvalidSignature as exc:
        raise ValueError("local-dev attestation signature is invalid") from exc
    return {"status": "anchored", "detail": {"time": info["time"],
            "warning": "development only: self-issued, not an independent time anchor"}}


def _check_ots(digest: bytes, data: bytes) -> dict[str, Any]:
    from .ots import inspect

    detail = inspect(digest, data)
    return {"status": "anchored" if "bitcoin_block_height" in detail else "pending", "detail": detail}


def _check_rfc3161(digest: bytes, data: bytes) -> dict[str, Any]:
    from .rfc3161 import inspect

    return {"status": "anchored", "detail": inspect(digest, data)}


def check_attestation(provider: str, target_ref: str, data_b64: str) -> dict[str, Any] | None:
    """Derive status and detail from attestation bytes. None for providers this client does not know."""
    digest, data = ref_digest(target_ref), b64d(data_b64)
    if provider == "local-dev":
        return _check_local_dev(digest, data)
    if provider == "opentimestamps":
        return _check_ots(digest, data)
    if provider == "rfc3161":
        return _check_rfc3161(digest, data)
    return None


def refresh_timestamps(bundle: dict[str, Any], *, calendars: list[str] | None = None,
                       explorer_url: str | None = None) -> dict[str, int]:
    """Upgrade pending OpenTimestamps attestations inside a bundle by asking the calendars directly.

    The holder of a bundle does not need the log for this: once the
    calendars have a Bitcoin attestation, the bundle becomes self-sufficient.
    Mutates ``bundle``; returns counts.
    """
    from .ots import DEFAULT_CALENDARS, OpenTimestampsProvider

    provider = OpenTimestampsProvider(calendars or DEFAULT_CALENDARS, explorer_url=explorer_url)
    targets = {e["id"]: e["data"]["target_ref"] for e in bundle.get("items", [])
               if e.get("kind") == "proof" and e["data"].get("proof_type") == "timestamp"}
    counts = {"anchored": 0, "pending": 0, "skipped": 0}
    for proof_id, att in (bundle.get("timestamps") or {}).items():
        if att.get("provider") != "opentimestamps" or not att.get("data") or proof_id not in targets:
            counts["skipped"] += 1
            continue
        result = provider.upgrade(ref_digest(targets[proof_id]), b64d(att["data"]))
        att.update(status=result.status, detail=result.detail, data=b64e(result.data))
        counts["anchored" if result.status in ("anchored", "verified") else "pending"] += 1
    return counts
