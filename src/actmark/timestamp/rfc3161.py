"""RFC 3161 time-stamping: a time-stamping authority (TSA) signs (digest, time).

The attestation is the TSA's TimeStampToken (CMS SignedData, DER). Checking it needs no network: the token says
which digest it covers and when, and carries the TSA's certificate. What it can not say is whether the reader should
trust that TSA - that is the reader's decision, so the check reports the TSA's name and certificate fingerprint and
does not judge them. Lawyers and courts know RFC 3161; it complements the OpenTimestamps anchor in Bitcoin.

Needs ``asn1crypto`` (in the ``timestamps`` extra).
"""
from __future__ import annotations

import hashlib
import os
import urllib.request
from typing import Any

from .base import Attestation

_HASHES = {"sha256": "SHA256", "sha384": "SHA384", "sha512": "SHA512", "sha1": "SHA1"}
NOTE = "the TSA's certificate is reported, not judged: whether to trust this time-stamping authority is the reader's decision"


def _request(digest: bytes) -> tuple[bytes, int]:
    from asn1crypto import tsp

    nonce = int.from_bytes(os.urandom(8), "big")
    req = tsp.TimeStampReq({"version": 1, "nonce": nonce, "cert_req": True,
                            "message_imprint": {"hash_algorithm": {"algorithm": "sha256"}, "hashed_message": digest}})
    return req.dump(), nonce


def inspect(digest: bytes, token_der: bytes) -> dict[str, Any]:
    """Check a TimeStampToken against ``digest``. Returns what it shows; raises ValueError if it does not hold."""
    from asn1crypto import cms, tsp
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    try:
        info = cms.ContentInfo.load(token_der)
        signed = info["content"]
        raw = signed["encap_content_info"]["content"].contents
        tst = tsp.TSTInfo.load(raw)
        imprint = tst["message_imprint"]
        signer = signed["signer_infos"][0]
    except Exception as exc:                          # noqa: BLE001 - any parse failure means the token is unusable
        raise ValueError(f"not a readable time-stamp token: {type(exc).__name__}") from exc
    if imprint["hash_algorithm"]["algorithm"].native != "sha256" or imprint["hashed_message"].native != digest:
        raise ValueError("the time-stamp token is for a different digest")
    algorithm = signer["digest_algorithm"]["algorithm"].native
    if algorithm not in _HASHES:
        raise ValueError(f"unsupported digest algorithm {algorithm}")
    hash_cls = getattr(hashes, _HASHES[algorithm])
    attrs = signer["signed_attrs"]
    if not attrs:
        raise ValueError("the token carries no signed attributes")
    by_type = {a["type"].native: a["values"][0].native for a in attrs}
    if by_type.get("content_type") != "tst_info":
        raise ValueError("the signed content is not a time-stamp")
    h = hashes.Hash(hash_cls())
    h.update(raw)
    if by_type.get("message_digest") != h.finalize():
        raise ValueError("the signed attributes do not match the time-stamp")
    # the certificate that made the signature
    sid, cert = signer["sid"], None
    for choice in signed["certificates"] or []:
        c = choice.chosen
        if sid.name == "issuer_and_serial_number":
            if c.issuer == sid.chosen["issuer"] and c.serial_number == sid.chosen["serial_number"].native:
                cert = c
        elif c.key_identifier == sid.chosen.native:
            cert = c
    if cert is None:
        raise ValueError("the token does not carry the certificate that signed it")
    key = x509.load_der_x509_certificate(cert.dump()).public_key()
    signed_bytes = b"\x31" + attrs.dump()[1:]           # signed over as a SET OF, not as the implicit [0]
    signature = signer["signature"].native
    scheme = signer["signature_algorithm"]["algorithm"].native
    try:
        if isinstance(key, rsa.RSAPublicKey):
            if scheme == "rsassa_pss":
                params = signer["signature_algorithm"]["parameters"]
                pss_hash = getattr(hashes, _HASHES[params["hash_algorithm"]["algorithm"].native])()
                key.verify(signature, signed_bytes, padding.PSS(padding.MGF1(pss_hash), params["salt_length"].native), pss_hash)
            else:
                key.verify(signature, signed_bytes, padding.PKCS1v15(), hash_cls())
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, signed_bytes, ec.ECDSA(hash_cls()))
        else:
            raise ValueError("unsupported TSA key type")
    except InvalidSignature as exc:
        raise ValueError("the TSA's signature does not verify") from exc
    at = tst["gen_time"].native
    return {"time": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "tsa": cert.subject.human_friendly,
            "tsa_certificate_sha256": hashlib.sha256(cert.dump()).hexdigest(), "serial": str(tst["serial_number"].native),
            "policy": tst["policy"].dotted, "note": NOTE}


class Rfc3161Provider:
    """Asks one TSA for a token. The answer is immediate, so there is nothing to upgrade later."""

    name = "rfc3161"

    def __init__(self, url: str, timeout: float = 30.0) -> None:
        self.url, self.timeout = url, timeout

    def submit(self, digest: bytes) -> Attestation:
        from asn1crypto import tsp

        body, nonce = _request(digest)
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/timestamp-query"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - the operator sets the URL
            answer = tsp.TimeStampResp.load(resp.read())
        status = answer["status"]["status"].native
        if status not in ("granted", "granted_with_mods"):
            raise RuntimeError(f"the TSA refused: {status}")
        token = answer["time_stamp_token"]
        tst = tsp.TSTInfo.load(token["content"]["encap_content_info"]["content"].contents)
        if tst["nonce"].native != nonce:
            raise RuntimeError("the TSA answered a different request")
        data = token.dump()
        return Attestation("anchored", data, {**inspect(digest, data), "url": self.url})

    def upgrade(self, digest: bytes, data: bytes) -> Attestation:
        return Attestation("anchored", data, {**inspect(digest, data), "url": self.url})
