"""Signatures with domain separation and an algorithm registry.

A signature never covers raw content. It covers a domain-separated message
built from the target's content hash, so a signature made for ActMark can not
be replayed in another protocol, and the proof stays outside the hashed object.
"""
from __future__ import annotations

import base64
import binascii
from typing import Callable

import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .ids import is_ref

SIGNATURE_DOMAIN = b"ACTMARK-SIG-V1\n"


class UnsupportedAlgorithm(ValueError):
    pass


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc


def signing_message(target_ref: str) -> bytes:
    if not is_ref(target_ref):
        raise ValueError("target_ref must be a sha256 reference")
    return SIGNATURE_DOMAIN + target_ref.encode("ascii")


def generate_keypair() -> tuple[str, str]:
    """Return (private_key, public_key), both base64 of the raw 32-byte Ed25519 keys."""
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64e(private), b64e(public)


def public_key_of(private_key: str) -> str:
    key = Ed25519PrivateKey.from_private_bytes(b64d(private_key))
    return b64e(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def _ed25519_sign(private_key: str, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(b64d(private_key)).sign(message)


def _ed25519_verify(public_key: str, message: bytes, signature: bytes) -> bool:
    try:
        raw = b64d(public_key)
        if len(raw) != 32:
            return False
        Ed25519PublicKey.from_public_bytes(raw).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ES256: ECDSA over P-256 with SHA-256. Public key: base64 of the SPKI DER encoding, which is what a
# browser hands over for a passkey (AuthenticatorAttestationResponse.getPublicKey()). Private key: base64 of PKCS#8 DER.
# Signature: DER-encoded (r, s), as WebAuthn authenticators produce it.

def _es256_public(public_key: str) -> ec.EllipticCurvePublicKey | None:
    try:
        key = serialization.load_der_public_key(b64d(public_key))
    except (ValueError, TypeError):
        return None
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return None
    return key


def _es256_sign(private_key: str, message: bytes) -> bytes:
    key = serialization.load_der_private_key(b64d(private_key), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("not a P-256 private key")
    try:   # RFC 6979 where the library has it, so that test vectors are reproducible
        algorithm = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
    except TypeError:
        algorithm = ec.ECDSA(hashes.SHA256())
    return key.sign(message, algorithm)


def _es256_verify(public_key: str, message: bytes, signature: bytes) -> bool:
    key = _es256_public(public_key)
    if key is None:
        return False
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_es256_keypair() -> tuple[str, str]:
    """Return (private_key, public_key) for ES256: base64 PKCS#8 DER and base64 SPKI DER."""
    key = ec.generate_private_key(ec.SECP256R1())
    return es256_from_private(key)


def es256_from_private(key: ec.EllipticCurvePrivateKey) -> tuple[str, str]:
    private = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return b64e(private), b64e(public)


_SIGNERS: dict[str, Callable[[str, bytes], bytes]] = {"Ed25519": _ed25519_sign, "ES256": _es256_sign}
_VERIFIERS: dict[str, Callable[[str, bytes, bytes], bool]] = {"Ed25519": _ed25519_verify, "ES256": _es256_verify}


def supported_algorithms() -> list[str]:
    return sorted(_VERIFIERS)


def sign_ref(private_key: str, target_ref: str, algorithm: str = "Ed25519") -> str:
    if algorithm not in _SIGNERS:
        raise UnsupportedAlgorithm(algorithm)
    return b64e(_SIGNERS[algorithm](private_key, signing_message(target_ref)))


def verify_ref(public_key: str, target_ref: str, signature: str, algorithm: str = "Ed25519") -> bool:
    if algorithm not in _VERIFIERS:
        raise UnsupportedAlgorithm(algorithm)
    try:
        sig = b64d(signature)
    except ValueError:
        return False
    return _VERIFIERS[algorithm](public_key, signing_message(target_ref), sig)


# ---- WebAuthn --------------------------------------------------------------------
# A passkey can not sign an arbitrary message: it signs authenticatorData || SHA-256(clientDataJSON), and the
# browser puts the challenge it was given into clientDataJSON. The challenge is the same domain-separated message
# an ordinary signature covers, so a WebAuthn proof commits to exactly the same thing and can not be replayed
# against another target or protocol.

WEBAUTHN_ALGORITHMS = ("ES256",)
_FLAG_USER_PRESENT, _FLAG_USER_VERIFIED = 0x01, 0x04


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def webauthn_challenge(target_ref: str) -> str:
    """The challenge a page must pass to navigator.credentials.get() to sign ``target_ref``: base64url, no padding."""
    return b64url(signing_message(target_ref))


def check_webauthn(public_key: str, algorithm: str, target_ref: str, proof: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
    """Check a WebAuthn assertion over ``target_ref``. Returns (valid, reason, facts the report may show)."""
    facts: dict[str, Any] = {}
    if algorithm not in WEBAUTHN_ALGORITHMS:
        return False, f"unsupported algorithm {algorithm} for a webauthn proof", facts
    try:
        auth_data = b64d(proof["authenticator_data"])
        client_bytes = b64d(proof["client_data_json"])
        signature = b64d(proof["proof_value"])
        client = json.loads(client_bytes.decode("utf-8"))
    except (KeyError, ValueError, UnicodeDecodeError, TypeError):
        return False, "webauthn data is not readable", facts
    if not isinstance(client, dict) or len(auth_data) < 37:
        return False, "webauthn data is not readable", facts
    flags = auth_data[32]
    facts = {"origin": client.get("origin") if isinstance(client.get("origin"), str) else None,
             "user_verified": bool(flags & _FLAG_USER_VERIFIED), "rp_id_hash": auth_data[:32].hex()}
    if client.get("type") != "webauthn.get":
        return False, "client data is not a webauthn assertion", facts
    if client.get("challenge") != webauthn_challenge(target_ref):
        return False, "the webauthn challenge is not this target", facts
    if not flags & _FLAG_USER_PRESENT:
        return False, "the authenticator did not report the user as present", facts
    message = auth_data + hashlib.sha256(client_bytes).digest()
    if not _VERIFIERS[algorithm](public_key, message, signature):
        return False, "signature does not verify", facts
    return True, "ok", facts


def webauthn_assertion(private_key: str, target_ref: str, *, rp_id: str = "example.com",
                       origin: str = "https://example.com", user_verified: bool = True,
                       sign_count: int = 0) -> dict[str, str]:
    """What a browser and authenticator would return for ``target_ref``. For tests and software authenticators."""
    flags = _FLAG_USER_PRESENT | (_FLAG_USER_VERIFIED if user_verified else 0)
    auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + sign_count.to_bytes(4, "big")
    client = json.dumps({"type": "webauthn.get", "challenge": webauthn_challenge(target_ref), "origin": origin,
                         "crossOrigin": False}, separators=(",", ":")).encode()
    signature = _es256_sign(private_key, auth_data + hashlib.sha256(client).digest())
    return {"authenticator_data": b64e(auth_data), "client_data_json": b64e(client), "proof_value": b64e(signature)}
