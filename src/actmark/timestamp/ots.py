"""OpenTimestamps provider.

The stored attestation is a standard detached ``.ots`` file whose "file" is the
canonical bytes of the target item. Anyone can check it with the stock
OpenTimestamps tools, without ActMark: save the canonical bytes to a file, save
the attestation next to it as ``<file>.ots``, run ``ots verify``.

Calendars answer immediately with a pending attestation. The Bitcoin
attestation appears after the calendar's next aggregation is confirmed, which
takes hours. Until then the status is ``pending``; that is normal.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from typing import Any, Iterator

from opentimestamps.calendar import CommitmentNotFoundError, RemoteCalendar
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile
from opentimestamps.core.timestamp import Timestamp as OtsTimestamp

from .base import Attestation

def install_ripemd160_fallback(force: bool = False) -> bool:
    """Make RIPEMD-160 steps in old proofs work where OpenSSL no longer provides the hash."""
    from opentimestamps.core.op import OpRIPEMD160

    if not force:
        try:
            hashlib.new("ripemd160")
            return False
        except ValueError:
            pass
    from ._ripemd160 import ripemd160

    OpRIPEMD160._do_op_call = lambda self, msg: ripemd160(bytes(msg))
    return True


install_ripemd160_fallback()

DEFAULT_CALENDARS = (
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
)


def _walk(stamp: OtsTimestamp) -> Iterator[OtsTimestamp]:
    yield stamp
    for child in stamp.ops.values():
        yield from _walk(child)


def _dump(file: DetachedTimestampFile) -> bytes:
    ctx = BytesSerializationContext()
    file.serialize(ctx)
    return ctx.getbytes()


def _load(data: bytes) -> DetachedTimestampFile:
    return DetachedTimestampFile.deserialize(BytesDeserializationContext(data))


def inspect(digest: bytes, data: bytes) -> dict[str, Any]:
    """Offline summary of an .ots attestation. Raises ValueError if it is for another digest."""
    file = _load(data)
    if file.file_digest != digest:
        raise ValueError("attestation is for a different digest")
    pending, heights, roots = [], [], {}
    for msg, att in file.timestamp.all_attestations():
        if isinstance(att, PendingAttestation):
            pending.append(att.uri)
        elif isinstance(att, BitcoinBlockHeaderAttestation):
            heights.append(att.height)
            roots[att.height] = msg[::-1].hex()     # the merkle root as a block explorer shows it
    detail: dict[str, Any] = {"pending_calendars": sorted(set(pending))}
    if heights:
        detail["bitcoin_block_height"] = min(heights)
        # what a reader compares with a Bitcoin block header it trusts (verify_bundle, trust["bitcoin_block_headers"])
        detail["bitcoin_merkle_roots"] = {str(h): roots[h] for h in sorted(roots)}
    return detail


class OpenTimestampsProvider:
    name = "opentimestamps"

    def __init__(self, calendars: tuple[str, ...] | list[str] = DEFAULT_CALENDARS, *, timeout: int = 10,
                 min_calendars: int = 1, explorer_url: str | None = None) -> None:
        self.calendars = tuple(c.rstrip("/") for c in calendars)
        self.timeout = timeout
        self.min_calendars = min_calendars
        self.explorer_url = explorer_url.rstrip("/") if explorer_url else None

    def submit(self, digest: bytes) -> Attestation:
        file = DetachedTimestampFile(OpSHA256(), OtsTimestamp(digest))
        # A random nonce keeps the calendar from learning or correlating our digests.
        commitment = file.timestamp.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256())
        accepted, errors = [], {}
        for url in self.calendars:
            try:
                commitment.merge(RemoteCalendar(url, user_agent="actmark").submit(commitment.msg, timeout=self.timeout))
                accepted.append(url)
            except Exception as exc:  # one calendar failing must not fail the submission
                errors[url] = f"{type(exc).__name__}: {exc}"[:200]
        if len(accepted) < self.min_calendars:
            raise RuntimeError(f"no calendar accepted the digest: {errors}")
        detail = inspect(digest, _dump(file))
        detail["submitted_to"] = accepted
        if errors:
            detail["calendar_errors"] = errors
        return Attestation("pending", _dump(file), detail)

    def upgrade(self, digest: bytes, data: bytes) -> Attestation:
        file = _load(data)
        if file.file_digest != digest:
            raise ValueError("attestation is for a different digest")
        for stamp in list(_walk(file.timestamp)):
            for att in list(stamp.attestations):
                if not isinstance(att, PendingAttestation):
                    continue
                uri = att.uri.rstrip("/")
                if uri not in self.calendars:
                    continue  # never follow a calendar URL we did not choose
                try:
                    stamp.merge(RemoteCalendar(uri, user_agent="actmark").get_timestamp(stamp.msg, timeout=self.timeout))
                except CommitmentNotFoundError:
                    pass  # not aggregated into a Bitcoin transaction yet
                except Exception:
                    pass  # transient calendar failure; try again next cycle
        new_data = _dump(file)
        detail = inspect(digest, new_data)
        if "bitcoin_block_height" not in detail:
            return Attestation("pending", new_data, detail)
        status = "anchored"
        if self.explorer_url:
            try:
                detail.update(self._check_block(file))
                status = "verified"
            except Exception as exc:
                detail["block_check_error"] = f"{type(exc).__name__}: {exc}"[:200]
        return Attestation(status, new_data, detail)

    def _check_block(self, file: DetachedTimestampFile) -> dict[str, Any]:
        """Compare the attested merkle root with the block header served by a block explorer."""
        for msg, att in file.timestamp.all_attestations():
            if isinstance(att, BitcoinBlockHeaderAttestation):
                block_hash = self._get(f"/block-height/{att.height}").decode("ascii").strip()
                header = json.loads(self._get(f"/block/{block_hash}"))
                if bytes.fromhex(header["merkle_root"])[::-1] != msg:
                    raise ValueError("merkle root does not match the Bitcoin block header")
                return {"bitcoin_block_hash": block_hash, "bitcoin_block_time": header["timestamp"],
                        "block_checked_against": self.explorer_url}
        raise ValueError("no Bitcoin attestation")

    def _get(self, path: str) -> bytes:
        req = urllib.request.Request(self.explorer_url + path, headers={"User-Agent": "actmark"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.read(1_000_000)
