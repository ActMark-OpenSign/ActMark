# Architecture

ActMark is a protocol kernel that does no I/O, three entry points around it, and an independent second
implementation. This page covers how the code is put together; the rules themselves are in [`spec/`](../spec/README.md).

<p align="center"><img src="images/technical-architecture.png" alt="Technical architecture: four layers, cross-cutting properties, and whose word each conclusion rests on" width="760"></p>

Read the picture bottom-up. The evidence itself rests on mathematics. Order and time exist only once it is in a
log. A proof bundle puts all of that in one file, and the verifier answers item by item and says what each answer
rests on. The three entry points run the same verification logic.

## Modules

<p align="center"><img src="images/modules.png" alt="Modules and dependency direction: three entry points, two middle modules, eight kernel parts, a second implementation" width="760"></p>

Dependencies point down only. `actmark.core` imports nothing else from the package. The reference node uses the
standard library only and never imports the SDK.

| Path | What it is |
|---|---|
| `src/actmark/core/` | Pure protocol code, no I/O: canonical JSON, identifiers, signatures, schemas, Merkle log, replay, verification |
| `src/actmark/schemas/` | JSON Schemas and the type registry |
| `src/actmark/timestamp/` | Time anchors: OpenTimestamps, RFC 3161, and a development-only provider |
| `src/actmark/sdk/` | Python SDK: a client for a log node, offline verification, file fingerprints |
| `src/actmark/node/` | The reference log node (`actmark-node`) |
| `src/actmark/recovery/` | Optional reference: replacing a lost key through guardians the entity named; off unless enabled |
| `sdk-ts/` | TypeScript SDK and verifier, sharing no code with the Python one |
| `verifier-web/` | The browser verification page and its build |
| `conformance/` | Test vectors and the scripts that check them |

## Data model

Everything is an item, and there are three kinds.

| Kind | What it is | Types the kernel defines |
|---|---|---|
| Object | something that is said | `entity`, `profile`, `claim`, `sealed`, `checkpoint` |
| Record | something that later happens to an object; appended beside it, never changing it | `disclosed`, `signers_named`, `erased`, `key_added`, `key_revoked` |
| Proof | evidence about another item; never part of what it proves | `signature`, `webauthn`, `timestamp` |

Three base rules decide the rest:

1. **The identifier is the hash.** An item is serialised as canonical JSON and its identifier is `sha256:` plus the
   hash of those bytes, the same in every language and every log.
2. **A signature covers the identifier only**, with a fixed domain string, so a signature made elsewhere can not be
   reused here, and a signature can be checked without the content.
3. **An entity is only keys.** Names live in an erasable `profile`, so erasing a name breaks no signature.

## Replay

State is not stored; it is derived. Items are fed to `Replay` in log order, which yields the keys, the force of
each signature and the state of each object at every point. A node accepting a submission, an offline verifier and
the browser page all run the same code (`core/replay.py`).

## Log, checkpoints and time

The log is an append-only Merkle tree (RFC 6962 hashing). A checkpoint is the operator's signature on the tree's
size and root. Inclusion proofs show that an item is under a checkpoint; consistency proofs (RFC 9162) show that a
later checkpoint extends an earlier one. Time comes from outside the log: each checkpoint is anchored by
independent services, and a time proof on a checkpoint holds for every item under it.

## Two implementations, one set of vectors

The Python and TypeScript implementations share no code and are aligned on the vectors in `conformance/vectors/`.
On each check the TypeScript verifier gives the reference's answer or says `unsupported`; it never says `passed`
where the reference does not. The browser page is not a third implementation: it runs the Python verifier through
Pyodide. [`spec/README.md`](../spec/README.md#implementations) lists what each one covers.
