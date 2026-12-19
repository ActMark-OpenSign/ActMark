# Protocol

Protocol name `actmark`, version `1.0`.

## 1. Canonical JSON

Everything that is hashed or signed is first serialised as canonical JSON: RFC 8785 (JCS), restricted to a
profile in which the result is identical to RFC 8785 and to ECMAScript `JSON.stringify` over key-sorted objects.

- No floating-point numbers anywhere. Decimals travel as strings (`"19.90"`).
- Integers must satisfy |n| ≤ 2^53 − 1.
- Strings must be valid Unicode (no lone surrogates) in NFC form.
- Object keys are unique strings, sorted by UTF-16 code units.
- Nesting depth at most 64.
- Output is UTF-8 with no insignificant whitespace; non-ASCII characters are not escaped.

Input that violates the profile is rejected, never repaired. A parser must also reject floats, `NaN`, `Infinity`
and duplicate keys in the incoming text.

## 2. Identifiers

The identifier of a JSON value is `sha256:` followed by the lowercase hex SHA-256 of its canonical bytes:

    ref = "sha256:" + hex(SHA-256(canonical(value)))

Every object, record and proof is identified this way. Identifiers are therefore content addresses: change one
byte and the identifier changes. To make the identifier of guessable private content unguessable, an item may
carry a random `nonce` (16–64 characters of base64 or base64url).

## 3. Items

There are three kinds of item. Each is a JSON object with `"protocol": "actmark"` and `"protocol_version": "1.0"`.

### 3.1 Objects

Things that are said: entities, profiles, claims, checkpoints, and so on.

```json
{"protocol": "actmark", "protocol_version": "1.0", "object_type": "claim", "schema_version": "1.0",
 "created_at": "2026-12-01T00:05:00Z", "content": { ... }, "references": [ ... ], "nonce": "..."}
```

- `created_at` is what the issuer claims; it is not evidence of time (see the log and time anchors).
- `references`: `{relation_type, target_ref, evidence_refs?}`, at most 256.
- `content` is validated by the schema of `object_type` at `schema_version` (`src/actmark/schemas/`).

Core object types (`registry.json`): `entity`, `profile`, `claim`, `sealed`, `checkpoint`. Anything else is an
extension (§7).

Who issued an object is `content.issuer_ref` (for an entity: the entity itself).

### 3.2 Records

Things that happen to an object later. A record never changes its target; it is appended beside it.

```json
{"protocol": "actmark", "protocol_version": "1.0", "record_type": "disclosed", "target_type": "claim",
 "target_ref": "sha256:…", "actor_ref": "sha256:…", "recorded_at": "…", "payload": { ... },
 "references": [], "previous_record_refs": []}
```

A record takes effect only if (a) its actor signed it and (b) the actor is allowed to make it. Unauthorised
records are kept and reported, never applied. The core records:

| Record | Who may make it | Effect |
|---|---|---|
| `disclosed` | the object's owner | readable by the named entities, or by everyone (`"audience": "public"`). Irreversible. |
| `signers_named` | at the start, the object's owner; once anyone has joined, any signer, with every current signer's signature on the record | names entities that sign the object; a named entity that signs it after being named is a co-signer (§6). Names are only added. |
| `erased` | the owner of the object | the object's content may be deleted by the log; identifier, signatures and history stay. Which object types a log lets its owners erase is the operator's policy: by default only a **profile** (a name) (§3.4). |
| `key_added` / `key_revoked` | the entity itself, with a current key | the entity's key set changes from this point of the stream |

The rules are in `src/actmark/core/replay.py` (`RECORD_RULES`). Payload schemas: `record_payloads.json`.

The protocol has no rule for replacing a lost key. Whether that is possible at all, and who may do it (nobody, two
parties, six people, a custodian, a hardware module), depends on the application, so it is defined by whoever runs or
uses a log, as record types of their own with their rule (§7). A verifier that has not loaded that rule lists the
types as uninterpreted and does not accept a key installed that way. `actmark.recovery` is an optional reference:
the entity names its guardians and how many of them it takes, with its own key, beforehand; that many of them then
sign the replacement. It is off unless enabled (`actmark verify --with actmark.recovery`).

### 3.3 Proofs

Evidence about another item. A proof is never part of what it proves.

- `signature`: `{algorithm, verification_method, signer_ref, proof_value}` over `target_ref`.
- `webauthn`: a passkey assertion over `target_ref` (§4.2).
- `timestamp`: a request that a time-stamping provider attest `target_ref`; the attestation itself travels
  outside the item (see log-and-bundles.md §3).

### 3.4 What is signed stays; changes are new versions

Nothing signed is withdrawn or overwritten: there is no record that withdraws anything, and an identifier, its
signatures and its history are never removed. Whether content can be erased is a log operator's policy
(`erasable_types`, shown at `/v1/info`). The default allows it for a profile only: privacy law can require that a
person's name be deletable, and what they signed stays.

A change is a **new version**: a new object that names the one it replaces with a reference
`{"relation_type": "supersedes", "target_ref": <earlier version>}` (withheld content uses its `sealed`
registration's `supersedes_ref`, pointing at the earlier registration). Versioned types: `claim`, `profile`.

A new version counts only if

- the earlier version is known and was issued by the **same issuer**;
- the new version carries that issuer's signature.

These two are protocol rules: every verifier applies them. Where one version has several valid followers, the first
in log order is the next version; the others stay verifiable items and are not part of the chain. By default a log
also refuses a second follower, so its chains never fork (the operator's policy, `allow_version_branches`).

Every version stays readable and verifiable as before. Offline, `actmark.core.replay` derives the same chains
(`versions`, `successor`, `predecessor`: the first valid follower in log order is the next version). A log lists a
chain at `GET /v1/objects/{ref}/versions`.

## 4. Signatures

### 4.1 Message

A signature never covers raw content. It covers a domain-separated message built from the target's identifier:

    message = "ACTMARK-SIG-V1\n" || target_ref        (ASCII bytes)

so a signature made for ActMark can not be replayed in another protocol, and a signature can be checked from the
identifier alone.

| Algorithm | Public key | Signature |
|---|---|---|
| `Ed25519` | base64 of the raw 32-byte key | base64 of the 64-byte signature |
| `ES256` | base64 of the SPKI DER encoding (P-256) | base64 of the DER `(r, s)` encoding |

### 4.2 WebAuthn

A passkey signs `authenticatorData || SHA-256(clientDataJSON)`. The challenge given to the browser is
`base64url(message)` (no padding) for the same message as §4.1, so a WebAuthn proof commits to exactly the same
thing. A verifier checks the challenge, `type = "webauthn.get"`, the user-present flag, and the signature; the
report shows the origin, the relying-party hash and whether the user was verified.

## 5. Entities and keys

An entity (schema 2.0) is its keys and nothing else: `entity_type` and one to sixteen `verification_methods`
(`key_id`, `algorithm`, `public_key`). It is public and permanent, so it carries no name or other personal data.
An entity is valid only with a signature by one of its own keys.

Names live in a `profile` (`issuer_ref`, `name`, optional identifiers and metadata): it can be kept private,
replaced and erased. The latest profile that is not erased is the one shown; erasing it shows no name rather than
an older one.

Keys change only through records in the stream: `key_added` and `key_revoked`, signed by a current key of the
entity. Replacing a lost key is not part of the protocol (§3.2, §7). A signature
is judged with the signer's keys **as they stood at that point of the stream**: a key revoked earlier does not
validate a later signature.

Entity schema 1.0 (with a name inside) is retired: still verifiable, refused for new submissions.

## 6. Visibility

Entities and checkpoints are always public: verification needs them. Everything else is
private to its owner until the owner discloses it (`disclosed`), to named entities or to the public. A log must make
hidden and unknown items indistinguishable to a reader. Disclosure can not be undone: the reader may already hold a
copy.

**Withheld content.** An owner may keep content away from the log entirely: the log receives a `sealed`
registration (the content's identifier, its type, the issuer's signature) and, optionally, ciphertext. Whoever holds
the content can later reveal it beside a bundle (`revealed`); a verifier accepts it if it hashes to the registered
identifier and matches the registered type and issuer.

**Co-signers.** An object's signers are its owners and every entity named in an effective `signers_named` record
that has signed the object since it was named, later in the stream (for withheld content: the object or its
registration).

- At the start the owner names the signers. Naming leads; it does not decide: each named entity joins only by
  signing the object itself, so who signs is agreed by everyone involved.
- Once anyone has joined, the signers have agreed on who they are. Adding someone then takes all of them: any signer
  may make the `signers_named` record, and it takes effect when every current signer has signed that record. The
  new entity still joins only by signing the object.
- Names are only added. A signer is never removed, so an object can not be opened up without its agreement. An entity
  named but not yet signed has no say.
- Anyone may sign any object it can refer to. Such a signature stays valid and provable, and a verifier reports it as
  an unnamed signature, but it makes no one a signer.
- A signature made before its signer was named is not agreement to the role, nor to any disclosure: the entity
  joins only by signing again after it was named, and a verifier reports it as `signed_before_named` until then.
  Its signature is on the object, though, so the object is not opened up without its agreement either.

A public disclosure of a co-signed object takes effect once every signer, and every entity in
`signed_before_named`, has disclosed at that level or higher. A signature never counts as a disclosure.

## 7. Extension types

Types of the form `namespace:name` (for example `acme:invoice`) are accepted, hashed, stored, signed and
referenced, but the core never interprets them. Extension records have no effect on core state. A namespace
should be a name its owner controls.

Software built on the kernel may also define un-namespaced types of its own, with schemas and rules it registers
into the kernel in its own process (`actmark.core.schema.register_schemas`; the rule tables of
`actmark.core.replay` and `actmark.core.verify`). A log that has not loaded them refuses them. A verifier that has
not loaded them still checks every identifier, signature, inclusion proof and time anchor in the bundle, gives
those items no effect, and names their types in the report under `uninterpreted`, so the reader knows that part of
the bundle was not judged. Keys change only through the core records: a key introduced by a record this verifier
does not interpret does not validate a signature here.

## 8. Time

`created_at` and `recorded_at` are claims of the author. Evidence of time comes only from the log (what came
before and after) and from time anchors (that something existed no later than an external event). Times are
UTC, `YYYY-MM-DDTHH:MM:SSZ`.
