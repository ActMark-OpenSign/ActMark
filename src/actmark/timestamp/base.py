"""Timestamp providers. A provider turns a 32-byte digest into evidence that the digest existed by some time."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..core.signing import b64d, b64e, generate_keypair, public_key_of
from ..core.timeutil import now_utc


@dataclass
class Attestation:
    status: str  # queued | pending | anchored | verified | failed
    data: bytes | None = None
    detail: dict[str, Any] = field(default_factory=dict)


class TimestampProvider(Protocol):
    name: str

    def submit(self, digest: bytes) -> Attestation: ...

    def upgrade(self, digest: bytes, data: bytes) -> Attestation: ...


class LocalDevProvider:
    """Development-only stand-in: this process signs (digest, time) itself.

    It proves nothing to a third party. It exists so tests and offline demos can
    exercise the full flow without waiting hours for a Bitcoin confirmation.
    """

    name = "local-dev"
    WARNING = "development only: self-issued, not an independent time anchor"

    def __init__(self, private_key: str | None = None) -> None:
        self._private = private_key or generate_keypair()[0]
        self.public_key = public_key_of(self._private)

    def submit(self, digest: bytes) -> Attestation:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        at = now_utc()
        message = b"ACTMARK-LOCAL-TS-V1\n" + digest + at.encode("ascii")
        signature = Ed25519PrivateKey.from_private_bytes(b64d(self._private)).sign(message)
        data = json.dumps({"digest": digest.hex(), "time": at, "public_key": self.public_key,
                           "signature": b64e(signature)}, sort_keys=True).encode("utf-8")
        return Attestation("anchored", data, {"time": at, "warning": self.WARNING})

    def upgrade(self, digest: bytes, data: bytes) -> Attestation:
        info = json.loads(data)
        return Attestation("anchored", data, {"time": info["time"], "warning": self.WARNING})
