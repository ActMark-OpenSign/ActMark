# The log and bundles

## 1. The log

A log accepts items and appends them, in the order it accepted them, to a single sequence that never changes:
nothing is removed, replaced or reordered. The only change ever made to an accepted item is deleting a profile's
content after a valid `erased` record; its identifier, and so its place in the log, stays. Signed content is never
withdrawn or erased; it is followed by new versions (protocol.md §3.4).

Each item is a leaf of a Merkle tree, in log order (RFC 6962 / RFC 9162 hashing, over identifiers):

    leaf(ref)       = SHA-256(0x00 || digest(ref))           digest(ref) = the 32 bytes after "sha256:"
    node(left, right) = SHA-256(0x01 || left || right)

A log accepts an item only if it is valid on its own (schema, canonical form) and in context: an object is signed by
its issuer (an entity by one of its own keys), a record by its actor, a signature is valid for its target. Item
size and batch size are the operator's choice (the reference node: 256 KiB, 64 items). Clients never submit
checkpoints or timestamp proofs; the operator makes those. A log always refuses a new version that does not come
from the issuer of the version it follows (protocol.md §3.4). What else it refuses is its operator's policy, shown
at `/v1/info`: by default, erasing anything but a profile, and a second follower of the same version
(`src/actmark/core/policy.py`).

## 2. Checkpoints

The log operator is an entity like any other (`entity_type: "service"`). From time to time it signs a commitment
to the whole log:

```json
{"object_type": "checkpoint", "schema_version": "1.0",
 "content": {"issuer_ref": "<operator>", "tree_size": 14, "root_hash": "sha256:<root of the first 14 leaves>",
             "previous_ref": "<previous checkpoint>"}}
```

The checkpoint and its signature are themselves appended to the log. A checkpoint lets anyone prove, without
trusting the operator:

- **inclusion**: an item sits at index *i* among the first *tree_size* leaves (RFC 9162 §2.1.3);
- **consistency**: a log of *m* leaves is a prefix of a log of *n* leaves (RFC 9162 §2.1.4); two checkpoints of the
  same size with different roots are proof of a fork.

A reader who keeps the last checkpoint it saw can later ask for a consistency proof to the current one and so detect
any rewriting of history. Operators should also publish their checkpoints somewhere they can not edit silently (an
append-only public repository, a witness), so that readers can compare notes.

## 3. Time anchors

For each checkpoint, the operator requests time attestations of the checkpoint's signature from one or more
providers, recorded as `timestamp` proofs (`provider`, `digest_algorithm: "sha256"`, `target_ref`). The attestation
bytes travel in the bundle's `timestamps` map, keyed by the proof's identifier, because they are completed after
the proof is logged (a Bitcoin confirmation takes hours).

| Provider | Attestation | Checked offline by |
|---|---|---|
| `opentimestamps` | an OpenTimestamps proof committing the digest into a Bitcoin block | parsing the proof down to a Bitcoin block header attestation |
| `rfc3161` | an RFC 3161 TimeStampToken (CMS SignedData) | the token's message imprint and its signature with the certificate it carries; the TSA's name and certificate fingerprint are reported, not judged |
| `local-dev` | the process's own signature | for development only; reported as not independent |

An anchor on a checkpoint dates every item proven to be under it: they existed no later than the anchor. That
holds whoever built the tree.

## 4. Bundles

A bundle is everything needed to verify one object offline.

```json
{
  "bundle_version": "1",
  "subject": "sha256:…",
  "items": [{"kind": "object|record|proof", "id": "sha256:…", "data": { ... }, "received_at": "…"}],
  "revealed": [{"kind": "object", "id": "sha256:…", "data": { ... }}],
  "timestamps": {"<timestamp proof id>": {"provider": "…", "status": "…", "data": "<base64>", "detail": {}}},
  "log": [{"checkpoint_ref": "sha256:…", "tree_size": 14, "root_hash": "sha256:…",
           "inclusion": {"<item id>": {"index": 9, "path": ["<hex>", "…"]}}}],
  "consistency": [{"first": 10, "second": 14, "path": ["<hex>", "…"]}]
}
```

- `items`: the subject, its issuer's entity and key history, records and proofs about the subject, whoever vouches
  for the issuer, and the checkpoints, **in log order**. Only what the requesting reader may see.
- `received_at`: when the log says it received each item. It is the log's word; order is proven by `log`.
- `revealed`: withheld content handed over by whoever holds it (not in the log; committed by a `sealed`
  registration that is).
- `log`: normally two checkpoints: the earliest one covering the subject's signature (tightest time bound) and the
  latest (widest proof of order).
- Unknown top-level fields are ignored by verifiers (a log may add hints such as `completeness`).

## 5. Verification

A verifier needs no network and trusts nothing in the bundle that it can recompute.

1. **Format.** `bundle_version` must be `"1"`.
2. **Integrity.** Each item is validated against its schema and re-hashed; an `id` that does not match the
   content is a problem.
3. **Replay.** Items are fed in bundle order. Keys change as `key_added` / `key_revoked` records say; each
   signature is checked with the signer's keys at that point; each record is applied only if signed and
   authorised.
4. **Subject.** It must be present (or revealed and committed by a signed registration), signed by its issuer, and
   its issuer must be a self-signed entity.
5. **Log.** For each log entry, the checkpoint must be in the bundle; each inclusion proof must lead from the
   item's leaf to the checkpoint's root, and must be about an item in the bundle. Wrong proofs are problems.
6. **Order.** Under the widest checkpoint **signed by its issuer**, the proven items must appear in the bundle in
   strictly increasing log index, with nothing unproven before a proven one. Then `order_verified` is true if the
   subject and its issuer signatures are among the proven items. An unsigned checkpoint never establishes order:
   anyone can build a tree.
7. **Consistency.** Two checkpoints of the same size with different roots: a fork (`failed`). Otherwise each pair of
   consecutive sizes needs a valid consistency proof: `verified`, `failed`, or `not_provided`; a single size is
   `single`.
8. **Time.** Every anchor reaching the subject (directly, or through a checkpoint covering it) is reported with its
   provider, status and detail; with a checker available, its status is re-derived from the attestation bytes.
9. **Derived state.** Disclosure and versions are computed by the reference implementation (`replay.py`). Types
   no loaded schema defines are listed under `uninterpreted` and have no effect.

### 5.1 Each question on its own

`checks` answers each question separately, each with a `status` and a `why`:

| Check | `passed` when |
|---|---|
| `integrity` | the subject hashes to its identifier |
| `signature` | a key registered for the issuer made the signature, and that key was in force at that point of the stream. When it fails, `matches_key` tells the two failures apart: `true` with `key_revoked` when the signature matches the issuer's key but that key had been revoked before it, `false` when it does not match at all |
| `key_authorization` | the key was valid by the records in the bundle, the signature's place in the log is proven (`order` passed), **and** the reader relies on that log operator to keep key histories complete (`trust.key_history_operators`). A checkpoint proves where the items shown sit, not that the key's history shown is complete: a bundle can leave out a `key_revoked` and every remaining inclusion proof still holds. So without such an operator the check is at most `insufficient` (with `by_bundle: "valid"`). `failed` when the records in the bundle show the key revoked before the signature. Proving completeness without relying on the operator needs a verifiable index of key state, which this version of the protocol does not have |
| `order` | a checkpoint signed by its issuer covers the subject and its signature, in order; with `trust.log_operators` given, that issuer must be one of them |
| `time` | a time proof covering the **signature** was checked here, against a source the reader trusts: an RFC 3161 authority listed by its certificate (`trust.time_authorities`), or a Bitcoin block whose header the reader supplies (`trust.bitcoin_block_headers`: height to merkle root, or to `{merkle_root, time}`). An RFC 3161 time-stamp gives a time (`at`, the earliest of the trusted ones). A Bitcoin proof shows inclusion in a block (`block_height`, the lowest matching one; others in `also_in_blocks`); the header's time (`block_time`), taken from the reader's header and never from the bundle, is given for reference only: a miner sets it, it only has to be later than the median of the 11 blocks before, and nodes refuse one too far ahead, which bounds it on neither side tightly enough to say when something was signed. So a Bitcoin proof alone gives no `at`. `time.content` says the same for the content alone (it existed), which is not when it was signed |
| `bundle` | nothing in the bundle is wrong (no problem) |
| `latest_version` | never: a newer version can exist outside the bundle. `failed` if the bundle shows one |
| `independent_comparison` | the checkpoints match a copy kept by someone other than the log operator (a witness); `failed` on a fork, or when the operator published another history |
| `published_history` | present after `actmark verify --published`: the checkpoints match the history the log operator published. That is the operator's own record, so it is reported here and not as an independent comparison |
| `co_signers` | present when the subject has named or unnamed co-signers: who signs and who agreed to open it up, under §3.2 of protocol.md |

Every `insufficient` answer also carries `missing` (what the bundle, or the reader's trust, lacks) and `remedy` (how a
reader could supply it). A time that passes on an RFC 3161 certificate the reader named says so, and that the
certificate's chain, revocation status and policy were not checked; that is left to a later version.

The other statuses are `failed`, `insufficient` (the bundle, or what the reader trusts, does not settle it) and
`unsupported` (this verifier does not check it; a conforming verifier never says `passed` where the reference does
not). `verdict` sums up the decisive checks (`integrity`, `signature`, `key_authorization`, `order`, `time`,
`bundle`): `failed` if any failed, `passed` only if all passed, `insufficient` otherwise. `summary` says the same in
sentences.

`ok` keeps its narrower meaning: the content is intact, signed by its issuer, and no problem was found. It says
nothing about the time, the order or the key's authorization, so a page should show `verdict` and `checks`, not
`ok`. A reference to something the bundle does not contain is reported as `unchecked`, not as a problem: missing is
not wrong. `conformance/vectors/checks.json` holds the reference's answers for a set of bundles.

Each conclusion rests on someone's word, and the report names them: integrity and signatures rest on mathematics;
order on the log operator that signed the checkpoint (`log[].issuer_ref`); time on the anchor providers
(`timestamps[]`); a key's authorization on the operator the reader relies on for key histories. Who the person or
company behind a key is, is outside this protocol.

A verifier trusts no time source and no operator by default: what a reader relies on is passed as `trust`
(`log_operators`, `key_history_operators`, `time_authorities`, `bitcoin_block_headers`), and the report says which
source each conclusion used. A page that offers a default list should publish it with a version and let the reader
replace it. `trust_given` lists what the reader named; `relied_on` lists what a passed check actually used, and each
time proof that counted names its source. A time proof is shown for what it covers: "this signature existed no later
than *T*" (an RFC 3161 time-stamp) or "the signature is included in Bitcoin block *H*" when it covers the signature,
the same for the content when it covers only the content; neither is the moment of signing.

`actmark verify` exits 0 when the verdict is `passed`, 1 when `failed`, 3 when `insufficient`, 2 on a command-line
error and 4 when an input file can not be read. Files are read as text and parsed strictly (§1 of protocol.md): a
duplicated key is refused as input, not merged. `--trust` and `--published` apply to a reference as to a file.
`--published` reads each file on its own and tells four outcomes apart: the history matches, does not cover a
checkpoint, names another root for the same log and size, or could not be read.
