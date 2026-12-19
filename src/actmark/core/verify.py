"""Offline verification of a bundle. No network, no database, no trust in the log's operator.

A bundle is what a log hands out for a reference: the subject, the
entities involved, every record and proof that bears on them, and, once the
log has been checkpointed, inclusion proofs that pin each item to its position
in the append-only log.

The verifier re-hashes everything, replays it in order, checks the inclusion
proofs against the checkpoint root, and reports what it could and could not
establish.

``checks`` answers each question separately, with one of four results: ``passed``, ``failed``,
``insufficient`` (this bundle, or what the reader trusts, does not settle it) and ``unsupported``.
``verdict`` sums up the six that decide whether the evidence holds (integrity, signature,
key_authorization, order, time, and ``bundle``: nothing in it is wrong): ``failed`` if any failed, ``passed`` only if all passed,
``insufficient`` otherwise. ``ok`` keeps its old, narrower meaning: the content is intact, the issuer's
key signed it, and nothing in the bundle is wrong. It does not mean the time, the order or the key's
authorization were proven. None of this means the content is true.

What a reader trusts is passed as ``trust``: log operators (entity refs whose checkpoints count), log operators
it relies on to keep key histories complete (``key_history_operators``; without one, a key's authorization is at
most ``insufficient``, since a checkpoint proves where the items shown sit, not that nothing was left out),
time-stamping authorities (SHA-256 of their certificates) and Bitcoin block headers (height -> merkle
root, or -> {merkle_root, time}, as a block explorer shows them). Without it, the order and the time are reported as resting on
parties the reader has not named, and a time is never "passed".
"""
from __future__ import annotations

from typing import Any, Callable

from .ids import is_ref, ref_digest
from .merkle import leaf_hash, root_from_path, verify_consistency
from .replay import ANCHORED, Item, Replay, make_item
from .schema import ValidationError, is_extension_type, registry
from .semantics import check_object, is_unchecked

BUNDLE_VERSION = "1"

# How a package that adds types of its own takes part in a report (see schema.register_schemas):
DESCRIBERS: list[Any] = []     # (replay, subject, as_of) -> dict: the derived state of an object of its types
DETAIL_RULES: list[Any] = []   # (report, replay, subject, detail): fold that state into the report
REPORT_RULES: list[Any] = []   # (report, replay, subject, issuer): conclusions added once the report is complete

# (provider, target_ref, attestation data as base64) -> {"status": ..., "detail": ...}; raises if invalid.
AttestationChecker = Callable[[str, str, str], dict[str, Any]]


def _timestamps_for(r: Replay, ref: str, attestations: dict[str, dict[str, Any]],
                    checker: AttestationChecker | None, problems: list[str]) -> list[dict[str, Any]]:
    out = []
    for target in r.timestamp_targets(ref):
        for pid in r.timestamp_requests.get(target, []):
            att = attestations.get(pid, {}) or {}
            entry = {"proof_id": pid, "target_ref": target, "provider": r.proofs[pid]["provider"],
                     "status": att.get("status", "queued"), "detail": att.get("detail", {}), "checked_locally": False}
            if checker is not None and att.get("data"):
                try:
                    result = checker(entry["provider"], target, att["data"])
                except ImportError:
                    entry["check_note"] = "install the 'opentimestamps' package to check this attestation locally"
                except Exception as exc:
                    entry.update(status="invalid", check_note=f"{type(exc).__name__}: {exc}"[:200])
                    problems.append(f"timestamp {pid[:19]}… failed its local check")
                else:
                    if result is not None:
                        entry.update(status=result["status"], detail=result["detail"], checked_locally=True)
            out.append(entry)
    return out


def _check_log(r: Replay, bundle: dict[str, Any], subject: str, attestations: dict[str, dict[str, Any]],
               checker: AttestationChecker | None, problems: list[str]) -> tuple[list[dict[str, Any]], bool, list[dict[str, Any]]]:
    """Verify inclusion proofs. Returns (log summaries, order_verified, timestamps reaching the subject)."""
    content_refs = {subject} | ({r.revealed[subject]} if subject in r.revealed else set())
    signature_refs = {s["proof_id"] for ref in content_refs for s in r.issuer_signatures(ref)}
    subject_refs = content_refs | signature_refs  # withheld content is in the log through its registration
    summaries: list[dict[str, Any]] = []
    via: list[dict[str, Any]] = []
    widest: tuple[int, dict[str, int]] = (0, {})
    for entry in bundle.get("log", []) or []:
        cp_ref = entry.get("checkpoint_ref")
        cp = r.objects.get(cp_ref)
        if cp is None or cp["object_type"] != "checkpoint":
            problems.append("log entry refers to a checkpoint that is not in the bundle")
            continue
        size, root = cp["content"]["tree_size"], ref_digest(cp["content"]["root_hash"])
        proven: dict[str, int] = {}
        for item_id, proof in (entry.get("inclusion") or {}).items():
            known = item_id in r.objects or item_id in r.records or item_id in r.proofs
            try:
                path = [bytes.fromhex(h) for h in proof["path"]]
                ok = known and root_from_path(leaf_hash(item_id), proof["index"], size, path) == root
            except (KeyError, TypeError, ValueError):
                ok = False
            if ok:
                proven[item_id] = proof["index"]
            else:
                problems.append(f"inclusion proof for {str(item_id)[:19]}… does not match checkpoint {cp_ref[:19]}…")
        stamps = _timestamps_for(r, cp_ref, attestations, checker, problems)
        covers = bool(subject_refs & set(proven))
        best = next((s for s in ("verified", "anchored", "pending", "submitted", "queued")
                     if any(t["status"] == s for t in stamps)), None)
        summaries.append({"checkpoint_ref": cp_ref, "issuer_ref": cp["content"]["issuer_ref"], "tree_size": size,
                          "signed_by_issuer": bool(r.issuer_signatures(cp_ref)), "items_proven": len(proven),
                          "covers_subject": covers, "covers_content": bool(content_refs & set(proven)),
                          "covers_signature": bool(signature_refs & set(proven)), "anchor_status": best})
        if covers:
            via += [{**t, "via_checkpoint": cp_ref} for t in stamps]
        # Order rests on the operator's word: anyone can build a tree with inclusion proofs, so only a checkpoint
        # signed by its issuer can say where things sit in the log. (A time anchor needs no signature: whoever built
        # a tree that contains an item, the anchor dates the tree and so the item.)
        if summaries[-1]["signed_by_issuer"] and size >= widest[0]:
            widest = (size, proven)

    # Order: under the widest checkpoint, proven items must appear in the bundle in log order,
    # and nothing unproven may sit before a proven item.
    order_verified = bool(widest[1])
    last, tail = -1, False
    for item_id in r.order:
        index = widest[1].get(item_id)
        if index is None:
            tail = True
            continue
        if tail or index <= last:
            order_verified = False
            problems.append("bundle order contradicts the log order proven by the checkpoint")
            break
        last = index
    proven_subject = subject_refs - ({subject} if subject in r.revealed else set())
    if order_verified and not proven_subject <= set(widest[1]):
        order_verified = False  # the subject itself is newer than the last checkpoint
    return summaries, order_verified, via


def _check_consistency(r: Replay, bundle: dict[str, Any], log: list[dict[str, Any]], problems: list[str]) -> str:
    """Do the checkpoints in the bundle describe logs that only grew? Returns verified, failed, not_provided or single.

    Checked per log (the operator named in the checkpoints): two checkpoints of one log with the same size and
    different roots are a fork, whatever other sizes the bundle carries; the same root twice is fine. Whether the
    operator signed them is judged for order, not here: these are statements about the trees the bundle shows."""
    by_log: dict[str, dict[int, set[str]]] = {}
    for entry in log:
        root = r.objects[entry["checkpoint_ref"]]["content"]["root_hash"]
        by_log.setdefault(entry["issuer_ref"], {}).setdefault(entry["tree_size"], set()).add(root)
    proofs = {(p.get("first"), p.get("second")): p.get("path") for p in bundle.get("consistency", []) or [] if isinstance(p, dict)}
    statuses: list[str] = []
    for operator, roots in sorted(by_log.items()):
        forked = sorted(size for size, found in roots.items() if len(found) > 1)
        if forked:
            problems.append(f"two checkpoints of the same size ({forked[0]} items) of the log of {operator[:19]}… carry "
                            "different roots: the log was forked")
            statuses.append("failed")
            continue
        sizes = sorted(roots)
        if len(sizes) < 2:
            statuses.append("single")
            continue
        status = "verified"
        for first, second in zip(sizes, sizes[1:]):
            path = proofs.get((first, second))
            if path is None:
                status = "not_provided" if status == "verified" else status
                continue
            try:
                ok = verify_consistency(first, second, ref_digest(next(iter(roots[first]))),
                                        ref_digest(next(iter(roots[second]))), [bytes.fromhex(h) for h in path])
            except (TypeError, ValueError):
                ok = False
            if not ok:
                problems.append(f"the checkpoint of {second} items is not an extension of the checkpoint of {first} items")
                status = "failed"
        statuses.append(status)
    for status in ("failed", "not_provided", "verified"):
        if status in statuses:
            return status
    return "single"


PASSED, FAILED, INSUFFICIENT, UNSUPPORTED = "passed", "failed", "insufficient", "unsupported"
DECISIVE = ("integrity", "signature", "key_authorization", "order", "time", "bundle")


def _check(status: str, why: str, **more: Any) -> dict[str, Any]:
    return {"status": status, "why": why, **more}


def _bitcoin_headers(given: dict[Any, Any]) -> dict[str, dict[str, Any]]:
    """trust.bitcoin_block_headers: {height: merkle root} or {height: {"merkle_root": ..., "time": ...}}, the time as
    an ISO 8601 UTC string or Unix seconds, as a block explorer the reader trusts shows them."""
    from datetime import datetime, timezone
    out: dict[str, dict[str, Any]] = {}
    for height, value in given.items():
        header = value if isinstance(value, dict) else {"merkle_root": value}
        time = header.get("time")
        if isinstance(time, (int, float)) and not isinstance(time, bool):
            time = datetime.fromtimestamp(int(time), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out[str(height)] = {"merkle_root": str(header.get("merkle_root", "")).lower(),
                            **({"time": str(time)} if time else {})}
    return out


def _time_check(report: dict[str, Any], trust: dict[str, Any]) -> dict[str, Any]:
    """Is the content, and is the signature, covered by a time proof this reader can rely on?

    A proof counts only if it was checked here (not taken from the bundle) and its source is one the reader
    trusts: an RFC 3161 authority by its certificate, a Bitcoin block by its header."""
    authorities = set(trust.get("time_authorities") or [])
    headers = _bitcoin_headers(trust.get("bitcoin_block_headers") or {})
    cover = {entry["checkpoint_ref"]: entry for entry in report.get("log", [])}
    seen: dict[str, list[dict[str, Any]]] = {"content": [], "signature": []}
    for stamp in report.get("timestamps", []):
        via = stamp.get("via_checkpoint")
        parts = ["content"] if via is None else [p for p in ("content", "signature") if cover.get(via, {}).get("covers_" + p)]
        detail = stamp.get("detail") or {}
        when, source, block = None, None, None
        if stamp["status"] not in ("anchored", "verified"):
            state, kind, why = INSUFFICIENT, "pending", f"{stamp['provider']}: still {stamp['status']}"
        elif not stamp.get("checked_locally"):
            state, kind, why = INSUFFICIENT, "not_checked", f"{stamp['provider']}: its status is the bundle's word, not checked here"
        elif stamp["provider"] == "rfc3161":
            trusted = detail.get("tsa_certificate_sha256") in authorities
            state, kind = (PASSED, "trusted") if trusted else (INSUFFICIENT, "untrusted")
            when = detail.get("time") if trusted else None
            source = {"time_authorities": detail.get("tsa_certificate_sha256")} if trusted else None
            why = (f"RFC 3161 time-stamp by {detail.get('tsa', 'an unnamed authority')}"
                   + ("; checked against the certificate you named: its chain, revocation status and policy were not "
                      "checked" if trusted else ": valid, but not an authority this verifier was told to trust"))
        elif stamp["provider"] == "opentimestamps":
            roots = detail.get("bitcoin_merkle_roots") or {}
            # every block the proof reaches that matches a header the reader supplied; the lowest one first
            match = sorted((h for h, root in roots.items() if headers.get(h, {}).get("merkle_root") == root), key=int)
            state, kind = (PASSED, "trusted") if match else (INSUFFICIENT, "untrusted")
            if match:
                # Inclusion in a block is what the proof shows. The header's time is the miner's: it only has to be
                # later than the median of the 11 blocks before, and nodes refuse one too far ahead. It is given for
                # reference and never as the moment of signing.
                height = match[0]
                block = {"block_height": int(height), "block_time": headers[height].get("time"),
                         "also_in_blocks": [int(h) for h in match[1:]]}
                source = {"bitcoin_block_headers": height}
                why = (f"included in Bitcoin block {height}, compared with the block header you supplied"
                       + (f"; the block header gives {block['block_time']} (UTC), for reference only: it does not "
                          "establish when it was signed" if block["block_time"] else "; no time can be read from it"))
            else:
                why = f"Bitcoin block {detail.get('bitcoin_block_height')}: not compared with a block header this verifier trusts"
        else:
            state, kind, why = INSUFFICIENT, "not_independent", f"{stamp['provider']}: not an independent time source"
        for part in parts:
            seen[part].append({"status": state, "kind": kind, "why": why, "time": when, "proof_id": stamp["proof_id"],
                               **({"source": source} if source else {}), **(block or {})})

    def judge(part: str) -> dict[str, Any]:
        found = seen[part]
        good = [f for f in found if f["status"] == PASSED]
        if good:
            used = [f["proof_id"] for f in good]
            timed = [f for f in good if f["time"]]
            if timed:
                # an authority's time stamp: the earliest is the strongest "no later than"
                best = min(timed, key=lambda f: f["time"])
                return _check(PASSED, f"this {part} existed no later than {best['time']} ({best['why']})",
                              at=best["time"], source=best["why"], used=used, proofs=found)
            best = min((f for f in good if "block_height" in f), key=lambda f: f["block_height"], default=good[0])
            return _check(PASSED, f"this {part} is covered by a time proof you trust: {best['why']}; no exact time "
                          "follows from it", at=None, source=best["why"], used=used, proofs=found,
                          **{k: best[k] for k in ("block_height", "block_time") if k in best})
        return _check(INSUFFICIENT, found[0]["why"] if found else f"no time proof covers the {part}", proofs=found)
    content, signature = judge("content"), judge("signature")
    # "signed no later than" needs the signature covered; the content alone only shows it existed
    overall = _check(signature["status"], signature["why"], content=content, signature=signature)
    return overall


def _with_checks(report: dict[str, Any], r: Replay | None, subject: str, trust: dict[str, Any] | None) -> dict[str, Any]:
    """Answer each question on its own (see the module), then sum up the decisive ones."""
    trust = trust or {}
    problems = report.get("problems", [])
    checks: dict[str, Any] = {}
    if r is None or not report.get("integrity"):
        checks["integrity"] = _check(FAILED, problems[0] if problems else "the subject could not be checked")
        for name in DECISIVE[1:]:
            checks[name] = _check(INSUFFICIENT, "nothing else can be judged without the subject")
    else:
        checks["integrity"] = _check(PASSED, "the content hashes to its identifier")
        checks["signature"] = (_check(PASSED, "a key registered for the issuer made the signature") if report["signed_by_issuer"]
                               else _check(FAILED, "no valid signature of the issuer"))
        if not report["signed_by_issuer"]:
            # say which failure it is: a signature that matches a revoked key is not a forgery
            mine = [s for s in report.get("signatures", []) if s["signer_ref"] == report.get("issuer_ref")]
            revoked_sig = next((s for s in mine if s.get("reason") == "key was revoked before this signature was received"), None)
            if revoked_sig is not None:
                matched = r.matches_key(revoked_sig["proof_id"])
                checks["signature"] = _check(FAILED, "the signature matches the issuer's key, but that key had been revoked "
                                             "before it" if matched else "the signature does not match the issuer's key "
                                             "(which had also been revoked before it)", matches_key=matched,
                                             key_revoked=True)
            elif mine:
                checks["signature"] = _check(FAILED, "the signature does not match the issuer's key: " + mine[0]["reason"],
                                             matches_key=False)
        operators = set(trust.get("log_operators") or [])
        covering = [e for e in report.get("log", []) if e.get("signed_by_issuer") and e.get("covers_subject")]
        log_broken = any(p.startswith(("inclusion proof", "bundle order contradicts", "two checkpoints of the same size",
                                       "the checkpoint of")) for p in problems)
        if log_broken:
            checks["order"] = _check(FAILED, next(p for p in problems if p.startswith(("inclusion", "bundle order", "two check", "the checkpoint of"))))
        elif not report.get("order_verified") or not covering:
            checks["order"] = _check(INSUFFICIENT, "no signed checkpoint in this bundle proves where the subject and its signature sit in the log")
        elif operators and not {e["issuer_ref"] for e in covering} & operators:
            checks["order"] = _check(INSUFFICIENT, "the checkpoint is signed by a log operator this verifier was not told to trust",
                                     rests_on=sorted({e["issuer_ref"] for e in covering}))
        else:
            checks["order"] = _check(PASSED, "proven against a checkpoint signed by the log operator",
                                     rests_on=sorted({e["issuer_ref"] for e in covering}))
        # Which keys were valid comes from the records in the bundle, and a bundle can leave out a later one (a key
        # revocation). A checkpoint proves where the items shown sit, not that the key's history shown is complete, so
        # without a party the reader relies on for that, the most a bundle can show is "insufficient".
        revoked = [s for s in report.get("signatures", []) if s["signer_ref"] == report.get("issuer_ref")
                   and s.get("reason") == "key was revoked before this signature was received"]
        history_ops = set(trust.get("key_history_operators") or [])
        if not report["signed_by_issuer"] and revoked:
            checks["key_authorization"] = _check(FAILED, "by the records in this bundle the signing key was revoked before "
                                                 "this signature", key_id=revoked[0]["key_id"])
        elif checks["signature"]["status"] == FAILED:
            checks["key_authorization"] = _check(FAILED, "there is no valid signature to authorize")
        elif checks["order"]["status"] != PASSED:
            checks["key_authorization"] = _check(INSUFFICIENT, "the key was valid by the records in this bundle, but the bundle "
                                                 "could leave out a later revocation, and its place in the log is not proven",
                                                 by_bundle="valid")
        elif set(checks["order"]["rests_on"]) & history_ops:
            checks["key_authorization"] = _check(PASSED, "the key was valid by the records in this bundle, and you rely on "
                                                 "this log operator to keep key histories complete and to refuse "
                                                 "signatures made with revoked keys", by_bundle="valid",
                                                 rests_on=sorted(set(checks["order"]["rests_on"]) & history_ops))
        else:
            checks["key_authorization"] = _check(INSUFFICIENT, "the key was valid by the records in this bundle and the "
                                                 "signature's place in the log is proven, but nothing independent shows "
                                                 "that the key's history in the bundle is complete: a revocation could "
                                                 "have been left out", by_bundle="valid", order_rests_on=checks["order"]["rests_on"])
        checks["time"] = _time_check(report, trust)
        if r.successor(subject):
            checks["latest_version"] = _check(FAILED, "a newer version is in this bundle", newer=r.successor(subject))
        else:
            checks["latest_version"] = _check(INSUFFICIENT, "a newer version may exist that this bundle does not show")
        named = r.named.get(subject, set()) | r.named.get(r.revealed.get(subject, ""), set())
        if named or r.unnamed_signers(subject):
            checks["co_signers"] = _check(PASSED, "who signs, and who agreed to open it up, follow the protocol's rules",
                                          signers=sorted(r.signers(subject)), invited=sorted(r.invited(subject)),
                                          unnamed_signers=sorted(r.unnamed_signers(subject)),
                                          signed_before_named=sorted(r.signed_before_named(subject)),
                                          level=r.level(subject), agreed=r.consents.get(subject, {}))
    checks["bundle"] = (_check(FAILED, "; ".join(problems)) if problems
                        else _check(PASSED, "nothing in the bundle contradicts itself"))
    consistency = report.get("log_consistency")
    if consistency == "failed":
        checks["independent_comparison"] = _check(FAILED, "two checkpoints of this log contradict each other")
    else:
        checks["independent_comparison"] = _check(INSUFFICIENT, "the checkpoints were not compared with an independent copy "
                                                  "(a witness, or a copy kept by someone other than the log operator)")
    for name, check in checks.items():
        if check["status"] == INSUFFICIENT and "missing" not in check:
            check.update(_what_is_missing(name, check, report))
    report["checks"] = checks
    # what the reader said it trusts (nothing by default), and what of it a passed check actually used
    report["trust_given"] = {"log_operators": sorted(trust.get("log_operators") or []),
                             "key_history_operators": sorted(trust.get("key_history_operators") or []),
                             "time_authorities": sorted(trust.get("time_authorities") or []),
                             "bitcoin_block_headers": sorted(str(h) for h in (trust.get("bitcoin_block_headers") or {}))}
    used: dict[str, set[str]] = {k: set() for k in report["trust_given"]}
    if checks["order"]["status"] == PASSED and trust.get("log_operators"):
        used["log_operators"] |= set(checks["order"].get("rests_on") or [])
    if checks["key_authorization"]["status"] == PASSED:
        used["key_history_operators"] |= set(checks["key_authorization"].get("rests_on") or [])
    for part in ("content", "signature"):
        for f in (checks["time"].get(part) or {}).get("proofs") or []:
            if f["status"] == PASSED:
                for kind, value in (f.get("source") or {}).items():
                    used[kind].add(str(value))
    report["relied_on"] = {k: sorted(v) for k, v in used.items()}
    statuses = [checks[n]["status"] for n in DECISIVE]
    report["verdict"] = FAILED if FAILED in statuses else PASSED if all(s == PASSED for s in statuses) else INSUFFICIENT
    report["summary"] = summarize(checks)
    return report


def _what_is_missing(name: str, check: dict[str, Any], report: dict[str, Any]) -> dict[str, str]:
    """For an "insufficient" answer: what is missing, and how a reader could supply it."""
    if not report.get("integrity"):
        return {"missing": "the subject itself", "remedy": "obtain a bundle that contains the subject"}
    if name == "order":
        if check.get("rests_on"):
            return {"missing": "a checkpoint signed by a log operator you trust",
                    "remedy": "add this operator to trust.log_operators (actmark verify --trust) if you rely on it, or obtain a "
                              "bundle from a log you trust"}
        return {"missing": "a signed checkpoint covering the subject and its signature",
                "remedy": "fetch the bundle again after the log's next checkpoint"}
    if name == "key_authorization":
        if check.get("order_rests_on"):
            return {"missing": "evidence that the signing key's history in the bundle is complete",
                    "remedy": "name a log operator you rely on to keep key histories complete (trust.key_history_operators, "
                              "with actmark verify --trust); "
                              "this version of the protocol has no verifiable index of key state"}
        return {"missing": "a proven place in the log for the signature, and evidence that the key's history is complete",
                "remedy": "fetch the bundle again after the log's next checkpoint, then name a log operator you rely on "
                          "for key histories (trust.key_history_operators, with actmark verify --trust)"}
    if name == "time":
        found = (check.get("signature") or {}).get("proofs") or []
        kinds = {f.get("kind") for f in found}
        if "untrusted" in kinds:
            pass   # checked here: what is missing is a source the reader trusts (below)
        elif "not_checked" in kinds:
            return {"missing": "a time proof checked by this verifier",
                    "remedy": "check it locally with a verifier that checks time proofs (actmark verify, with the "
                              "opentimestamps and asn1crypto packages installed)"}
        elif "pending" in kinds:
            return {"missing": "a completed time proof", "remedy": "fetch the bundle again once the time proof is complete"}
        if not found:
            return {"missing": "a time proof covering the signature",
                    "remedy": "fetch the bundle again after the log's next checkpoint and its time proofs"}
        return {"missing": "a time source you trust",
                "remedy": "name the time-stamping authority's certificate (trust.time_authorities) or supply Bitcoin block "
                          "headers from a source you trust (trust.bitcoin_block_headers), with actmark verify --trust"}
    if name == "latest_version":
        return {"missing": "the log's current list of versions of this record",
                "remedy": "ask the log for the record's versions, or fetch a newer bundle"}
    if name == "independent_comparison":
        return {"missing": "a copy of the log's checkpoints kept by someone other than the log operator",
                "remedy": "compare with a witness, or with checkpoints you or someone else saved earlier"}
    if name == "published_history":
        return {"missing": "the history the log operator published", "remedy": "run actmark verify --published FILE"}
    return {"missing": "evidence this bundle does not carry", "remedy": "see why"}


def summarize(checks: dict[str, Any]) -> list[str]:
    """The report in sentences, decisive questions first, each saying what holds and what is missing."""
    say = {
        # each sentence speaks of its own question only, so no two can contradict each other
        "integrity": {PASSED: "The content is exactly what was signed.",
                      FAILED: "The content does not match what was registered, or could not be checked.",
                      INSUFFICIENT: "The content itself is not in the bundle."},
        "signature": {PASSED: "The issuer's key made the signature.",
                      FAILED: "The issuer's signature could not be confirmed."},
        "key_authorization": {PASSED: "The signing key was valid when it signed, as the log operator you rely on for key "
                                      "histories shows.",
                              INSUFFICIENT: "The bundle shows the signing key valid when it signed, but can not show that "
                                            "no revocation was left out.",
                              FAILED: "The signing key was not valid for this signature."},
        "order": {PASSED: "Its place in the log is proven by a signed checkpoint.",
                  INSUFFICIENT: "Its place in the log is not proven.", FAILED: "The log proofs do not hold."},
        "time": {PASSED: "A time proof from a source you trust covers the signature.",
                 INSUFFICIENT: "No time proof from a source you trust covers the signature.",
                 FAILED: "A time proof in the bundle does not hold."},
        "latest_version": {FAILED: "A newer version exists.",
                           INSUFFICIENT: "Whether this is the latest version can not be told from this bundle."},
        "independent_comparison": {FAILED: "The log was shown in two versions.",
                                   INSUFFICIENT: "The log was not compared with an independent copy."},
        "published_history": {PASSED: "It matches the record the log operator published.",
                              FAILED: "The history given as the operator's published record shows another root for "
                                      "the same log and size.",
                              INSUFFICIENT: "The history given as the operator's published record does not cover it."},
        "bundle": {FAILED: "Something in the bundle is wrong (see problems)."},
        "co_signers": {PASSED: "The co-signers were checked under the protocol's rules.",
                       UNSUPPORTED: "This verifier does not check co-signers."},
    }
    sig, time = checks.get("signature") or {}, checks.get("time") or {}
    if sig.get("status") == FAILED and sig.get("key_revoked"):
        say["signature"][FAILED] = ("The signature matches the issuer's key, but that key had been revoked before it."
                                    if sig.get("matches_key") else "The signature does not match the issuer's key.")
    if time.get("status") == PASSED:
        said = time.get("signature") or time
        say["time"][PASSED] = (f"A time proof from a source you trust shows the signature existed no later than "
                               f"{said['at']}. That is not the moment of signing." if said.get("at") else
                               f"The signature is included in Bitcoin block {said.get('block_height')}, by a header you "
                               "trust; no exact time follows from that." if said.get("block_height") is not None else
                               say["time"][PASSED])
    order = list(DECISIVE) + [k for k in checks if k not in DECISIVE]
    lines = [say[k][checks[k]["status"]] for k in order if k in checks and checks[k]["status"] in say.get(k, {})]
    if time.get("status") != PASSED and (time.get("content") or {}).get("status") == PASSED:
        # only the content is covered: it existed by then, which says nothing about when it was signed
        lines.insert(lines.index(say["time"][time["status"]]) + 1 if time.get("status") in say["time"] else len(lines),
                     "A time proof from a source you trust covers the content, not the signature.")
    return lines


def apply_published(report: dict[str, Any], comparison: dict[str, Any]) -> dict[str, Any]:
    """Fold a comparison with the operator's published checkpoint history (sdk.check_published) into the report.

    The published history is the operator's own word: a match is reported as ``published_history``, never as an
    independent comparison, and so is a conflict, which says what the file shows rather than that two logs are
    proven. Checkpoints the history does not cover, and a file that could not be read, conclude
    nothing."""
    checks = report.setdefault("checks", {})
    status = comparison.get("status") or ("matched" if comparison.get("ok") else "not_covered")
    if status == "matched":
        checks["published_history"] = _check(PASSED, "every checkpoint matches the history the log operator published",
                                             matched=comparison.get("matched", []))
    elif status == "conflict":
        checks["published_history"] = _check(FAILED, "; ".join(p for p in comparison.get("problems", [])
                                                                if "another root" in p),
                                             conflicts=comparison.get("conflicts", []))
    else:
        checks["published_history"] = _check(INSUFFICIENT, "; ".join(comparison.get("problems") or ["nothing to compare"]),
                                             **({"missing": "a published history that can be read",
                                                 "remedy": "give the operator's history as JSON lines, one checkpoint "
                                                           "per line"} if status == "input_error" else
                                                {"missing": "these checkpoints in the published history",
                                                 "remedy": "use a newer copy of the operator's published history"}))
    report["summary"] = summarize(checks)
    return report


def describe(r: Replay, ref: str, as_of: str | None) -> dict[str, Any]:
    """Type-specific derived state of an object, from whichever packages know its type."""
    out: dict[str, Any] = {}
    for describer in DESCRIBERS:
        out.update(describer(r, ref, as_of))
    return out


def _uninterpreted(r: Replay) -> list[str]:
    """Types in the bundle that no loaded schema defines: they were hashed and kept, and had no effect."""
    known = registry()
    kinds = {t for o in r.objects.values() if (t := o["object_type"]) not in known["object_types"]}
    kinds |= {t for rec in r.records.values() if (t := rec["record_type"]) not in known["record_types"]}
    kinds |= {t for p in r.proofs.values() if (t := p["proof_type"]) not in known["proof_types"]}
    return sorted(t for t in kinds if not is_extension_type(t))


def verify_bundle(bundle: dict[str, Any], *, attestation_checker: AttestationChecker | None = None,
                  as_of: str | None = None, trust: dict[str, Any] | None = None) -> dict[str, Any]:
    """Verify a bundle. ``as_of`` is the time at which time-dependent states (deadlines, challenge windows)
    are judged; by default the moment the newest item in the bundle was received. ``trust``: see the module."""
    subject = bundle.get("subject")
    report: dict[str, Any] = {"subject": subject, "ok": False, "integrity": False, "signed_by_issuer": False,
                              "problems": []}
    problems: list[str] = report["problems"]
    if bundle.get("bundle_version") != BUNDLE_VERSION:
        problems.append("unsupported bundle version")
        return _with_checks(report, None, subject, trust)
    if not is_ref(subject):
        problems.append("bundle has no valid subject reference")
        return _with_checks(report, None, subject, trust)

    r = Replay()
    # withheld content handed over by whoever holds it: not in the log, committed by a sealed registration that is
    for index, entry in enumerate(bundle.get("revealed", []) or []):
        try:
            item = make_item(entry.get("kind", "object"), entry.get("data"), strict=False)
        except (ValidationError, AttributeError, TypeError, KeyError) as exc:
            problems.append(f"revealed item {index} is invalid: {exc}")
            continue
        if entry.get("id") is not None and entry["id"] != item.id:
            problems.append(f"revealed item {index} claims id {entry['id']} but hashes to {item.id}")
            continue
        r.offer(item)
    for index, entry in enumerate(bundle.get("items", [])):
        try:
            item: Item = make_item(entry.get("kind"), entry.get("data"), strict=False)
        except (ValidationError, AttributeError, TypeError, KeyError) as exc:
            problems.append(f"item {index} is invalid: {exc}")
            continue
        claimed = entry.get("id")
        if claimed is not None and claimed != item.id:
            problems.append(f"item {index} claims id {claimed} but hashes to {item.id}")
            continue
        r.feed(item, entry.get("received_at"))
    as_of = as_of or max(r.received.values(), default=None)

    problems += r.problems
    if subject not in r.objects:
        if r.is_withheld(subject) and subject in r.verifiable and not problems:
            # Verifiable: the content stays hidden by design. What is proven is its registration:
            # who committed to this digest, who co-signed it, and when, against the log and the time stamps.
            sealed_ref = r.withheld[subject]["sealed_ref"]
            inner = verify_bundle({**bundle, "subject": sealed_ref, "revealed": []},
                                  attestation_checker=attestation_checker, as_of=as_of, trust=trust)
            inner.update(subject=subject, verifiable_only=True,
                         withheld={"sealed_ref": sealed_ref, "revealed": False},
                         visibility={"level": r.level(subject), "label": r.labels.get(subject),
                                     "signers": sorted(r.signers(subject)), "agreed": r.consents.get(subject, {}),
                                     "invited": sorted(r.invited(subject)),
                                     "unnamed_signers": sorted(r.unnamed_signers(subject)),
                                     "signed_before_named": sorted(r.signed_before_named(subject))})
            return inner
        if r.is_withheld(subject):
            problems.append("the content of the subject is withheld: only its sealed registration is in the bundle")
            report.update(withheld={"sealed_ref": r.withheld[subject]["sealed_ref"], "revealed": False})
        else:
            problems.append("subject object is missing from the bundle or its content does not match its id")
        return _with_checks(report, None, subject, trust)

    obj = r.objects[subject]
    issuer = r.issuer_of(subject)
    attestations: dict[str, dict[str, Any]] = bundle.get("timestamps", {}) or {}
    direct = _timestamps_for(r, subject, attestations, attestation_checker, problems)
    log, order_verified, via = _check_log(r, bundle, subject, attestations, attestation_checker, problems)
    timestamps = direct + via
    statuses = {t["proof_id"]: {"status": t["status"]} for t in direct}

    report.update(
        integrity=True,
        object_type=obj["object_type"],
        issuer_ref=issuer,
        issuer_name=r.name_of(issuer),
        issuer_registered=bool(issuer and r.issuer_signatures(issuer)),
        signatures=r.signatures.get(subject, []),
        signed_by_issuer=bool(r.issuer_signatures(subject)),
        timestamps=timestamps,
        anchored=any(t["status"] in ANCHORED for t in timestamps),
        log=log,
        log_consistency=_check_consistency(r, bundle, log, problems),
        order_verified=order_verified,
        state=r.state(subject, statuses, [t["status"] for t in via]),
        records=[vars(st) for st in r.record_status.values() if st.target_ref == subject],
        timeline=[e for e in r.timeline if e.get("ref") == subject or e.get("target_ref") == subject],
    )
    semantic = check_object(r, subject)
    report["unchecked"] = []
    if is_unchecked(semantic):
        # authentic, but something it refers to is not in the bundle (hidden from this viewer, for instance)
        report["unchecked"].append(semantic)
    elif semantic:
        problems.append(f"the object is not well-formed in its context: {semantic}")
    detail = describe(r, subject, as_of)
    report.update(detail, as_of=as_of)
    for rule in DETAIL_RULES:
        rule(report, r, subject, detail)
    uninterpreted = _uninterpreted(r)
    if uninterpreted:   # types of another package that is not loaded here: nothing they say was taken into account
        report["uninterpreted"] = uninterpreted
    if issuer and issuer not in r.objects:
        problems.append("issuer entity is missing from the bundle")
    elif issuer and not report["issuer_registered"]:
        problems.append("issuer entity carries no valid self-signature")
    if not report["signed_by_issuer"]:
        problems.append("no valid signature of the issuer")
    if subject in r.revealed:
        sealed_ref = r.revealed[subject]
        registered = bool(r.issuer_signatures(sealed_ref))
        report["withheld"] = {"sealed_ref": sealed_ref, "revealed": True, "registration_signed": registered}
        if not registered:
            problems.append("the sealed registration of this content carries no valid signature of its issuer")
    report["ok"] = report["integrity"] and report["signed_by_issuer"] and not problems
    _with_checks(report, r, subject, trust)
    for rule in REPORT_RULES:
        rule(report, r, subject, issuer)
    return report
