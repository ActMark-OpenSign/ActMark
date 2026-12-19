# Design: what is fixed, and why

The protocol fixes only what anyone needs in order to check evidence without trusting whoever runs the log. Choices
that depend on who uses a log, or under which law, are a log operator's policy (`src/actmark/core/policy.py`),
and policies that differ between deployments are expected.

This document covers the fixed part. For each rule it gives the core point, why it is there, what breaks if you
change it, and where the code is. You are free to change any of it in your own deployment; this is so you know what
you would be giving up. Evidence made under a changed rule will not verify the same way with an unchanged verifier.

## 1. Identifiers are hashes of canonical JSON

**Rule.** Every item is canonical JSON (RFC 8785 style, no floats in hashed content). Its identifier is
`sha256:` of those bytes.

**Why.** The same content gives the same identifier in every language and every log, so a reference means one
thing forever, and anyone can recompute it.

**If you change it.** Every identifier changes, and every signature, proof and reference with it. Existing evidence
no longer verifies. The cross-language test vectors (`conformance/`) fail by design.

**Where.** `core/canonical.py`, `core/ids.py`.

## 2. A signature covers the identifier, with a domain string

**Rule.** A signature is made over a fixed domain string plus the item's identifier, never over raw bytes alone.
Ed25519, ES256 and WebAuthn are supported.

**Why.** The domain string stops a signature made for something else (a login, another protocol) from being
replayed as an ActMark signature. Signing the identifier, not the content, lets a party sign content it keeps hidden
(withheld content) and lets anyone check the signature without seeing it.

**If you change it.** Signatures from other software become usable here, or yours there. Old signatures fail.

**Where.** `core/signing.py` (`signing_message`), `spec/protocol.md` §4.

## 3. The log only appends; order rests on signed checkpoints

**Rule.** The log is a Merkle tree that only grows. A checkpoint is the operator's signature on a tree size and root.
Inclusion and consistency proofs are checked against checkpoints. Only a checkpoint signed by its issuer establishes
the order of items.

**Why.** Anyone can build a tree with valid inclusion proofs; without the operator's signature, a proof of order
says nothing about this log. Consistency proofs show that a later checkpoint extends an earlier one, so history
can not be rewritten without the change being visible to anyone who kept an old checkpoint.

**If you change it.** A forged tree passes as the log, or a rewritten history goes unnoticed.

**Where.** `core/merkle.py`, `core/verify.py` (order), `node/service.py` (checkpoints).

## 4. Time comes from outside the log

**Rule.** Times are anchored by independent services: RFC 3161 time-stamping authorities and OpenTimestamps
(Bitcoin). Only the log operator adds time-stamp proofs and checkpoints to its log.

**Why.** A log's own clock is the operator's word. An outside anchor proves that an item existed by a time no
single party controls. The operator adds them because it is the one party that submits the log's state, so the
anchors cover what the log actually held.

**If you change it.** "Signed before this time" becomes the operator's claim only.

**Where.** `timestamp/`, `node/service.py` (`run_cycle`).

## 5. Entities hold keys only

**Rule.** An `entity` is a set of public keys and nothing personal. Names and other personal data live in a
`profile`, which can be erased.

**Why.** An entity is referenced by every signature it ever made, so it must never need to be erased. Keeping
personal data out of it is what makes erasing a name possible without breaking the evidence.

**If you change it.** Either personal data can never be erased, or erasing it breaks signatures.

**Where.** `schemas/entity_v2.json`, `schemas/profile.json`.

## 6. Entities and checkpoints are always public

**Rule.** No disclosure is needed, and none can hide them.

**Why.** Checking any signature needs the signer's keys; checking any proof needs the checkpoint. If either could be
hidden, a reader could be shown evidence it can not check.

**If you change it.** Evidence becomes checkable only for those the operator lets see the keys.

**Where.** `core/replay.py` (`ALWAYS_PUBLIC`).

## 7. Who may change an entity's keys

**Rule.** Only an entity changes its own keys (`key_added`, `key_revoked`, signed with a current key). The protocol
has no rule for replacing a lost key.

**Why.** Which key was valid when decides who signed what, so nobody but the entity may change its keys. Whether a
lost key can be replaced is not a condition for checking evidence: some applications must never allow it, some want
two parties, some six people. A rule fixed here would be wrong for most of them, and a careless one is dangerous: a
rule that lets two parties replace a key, without the entity having chosen them, lets any two
entities take over a third (found in review).

**If you change it.** Define replacement as record types of your own with their rule (§12); `actmark.recovery` is a
reference to start from. Keep its one condition: the parties that may replace a key are named beforehand by the
entity, with its own key. Other verifiers will not accept keys installed that way unless they load your rule.

**Where.** `core/replay.py` (`_rule_keys`); the optional reference is `recovery/__init__.py`.

## 8. Who co-signs

**Rule.** An object's signers are its owners and every named entity that has signed it. At the start the owner names
them; each joins by signing. Once anyone has joined, adding someone takes every current signer's signature on the
naming record. Names are only added; a signer is never removed. Anyone else's signature stays valid but makes no one
a signer.

**Why.** Who signs is part of what the signers agree to, so neither side decides alone: naming without signing gives
no say, signing without being named gives no say, and once agreed no single signer, the initiator included, changes
the list. This was found by test: before this rule anyone who knew a public identifier could sign an object, appear as
its signer and block it from being opened up.

**If you change it.** Strangers can attach themselves to your evidence, or one party can change who agreed.

**Where.** `core/replay.py` (`signers`, `_rule_signers_named`).

## 9. Opening up is irreversible, and needs every signer

**Rule.** A `disclosed` record can not be undone. Making a co-signed object verifiable or public takes effect when
every signer has disclosed at that level or higher. Verifiable needs withheld content.

**Why.** Once a reader holds a copy it can not be taken back, so the protocol does not pretend otherwise. Every
signer's agreement is needed because the disclosure reveals that they signed. Verifiable shows who signed and when
while the content stays hidden; that is only possible if the signatures cover a registration of the content, not the
content itself.

**If you change it.** Readers may rely on a "hidden" state that is not real, or one signer exposes the others.

**Where.** `core/replay.py` (`_open_up`, `_rule_disclosed_or_erased`).

## 10. Versions

**Rule.** A new version references the version it follows (`supersedes`). Only the issuer of that version may make
it, with its own signature. A verifier takes the first valid follower as the successor. What signed content stays is
in the log's policy.

**Why.** "The latest version of my document" must mean the issuer's latest, never someone else's addition.

**If you change it.** Anyone could append a "newer version" to your evidence.

**Where.** `core/replay.py` (`_own_predecessor`, `successors`), `node/service.py` (`_check_permanence`).

## 11. Bounds in the schemas

**Rule.** The schemas cap lengths and counts (for example 4,096 characters for a signature value, 1,024 entries in a
list, 20,000 characters for a note).

**Why.** A verifier, including one running in a browser, must never be asked to process unbounded input. These are
safety bounds, deliberately wide. The tighter limits a log operator wants (a 200-character title) are its log policy.

**If you change it.** Raising them is harmless for existing evidence but lets larger items in; lowering them makes
existing evidence fail schema checks.

**Where.** `schemas/*.json`; the log's own limits in `core/policy.py`.

## 12. What a verifier does not understand has no effect

**Rule.** Namespaced types (`acme:invoice`) are stored and never interpreted. Types registered by other software
are interpreted only where that software is loaded; elsewhere they are listed as `uninterpreted`. Keys change only
through the kernel's own records.

**Why.** Different deployments add their own types and rules; that is how an open protocol grows. Each verifier
must still say plainly which part of a bundle it did not judge, and must never let an unknown record change keys.

**If you change it.** A verifier would quietly accept, or quietly ignore, rules it does not know.

**Where.** `core/schema.py` (`register_schemas`), `core/replay.py` (`RECORD_RULES`), `core/verify.py` (`uninterpreted`).

## What is a policy instead

Set in `node.json`, section `policy`, and shown in `/v1/info`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `erasable_types` | `["profile"]` | object types an owner may erase (signed content stays by default) |
| `allow_version_branches` | `false` | accept a second follower of a version; the version list keeps to the first |
| `max_batch_items`, `max_item_bytes` | 64, 262144 | submission size |
| `max_label_chars`, `max_note_chars` | 200, 2000 | disclosure text |
| `max_checkable`, `max_audience`, `max_named_signers` | 16, 64, 64 | list lengths |
