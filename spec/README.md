# ActMark specification

ActMark is a protocol for verifiable statements: an entity signs a statement, a log fixes its place in time and
order, and anyone can later verify the result offline, without trusting whoever runs the log.

| Document | Covers |
|---|---|
| [protocol.md](protocol.md) | Canonical JSON, identifiers, signatures, the three kinds of item (objects, records, proofs), entities and keys, visibility, extension types |
| [log-and-bundles.md](log-and-bundles.md) | The append-only log, checkpoints, time anchors, the bundle format and the verification algorithm |
| [design.md](design.md) | Every rule the protocol fixes, why, and what breaks if it changes |
| [threat-model.md](threat-model.md) | What a passing verification proves and what it does not; whose word each conclusion rests on |
| [api.yaml](api.yaml) | The HTTP API of a log (OpenAPI 3.1), implemented by the reference node |

## Normative sources

1. **This specification** describes the format and the rules.
2. **The reference implementation** (`src/actmark/core`) is normative for everything this text does not spell
   out.
3. **The conformance vectors** (`conformance/vectors/`) are normative for bytes: canonical forms, identifiers,
   signatures, Merkle hashes, and the verifier's conclusions on each bundle. An implementation conforms when it
   reproduces them.

Where the three disagree, that is a bug; please report it (see `SECURITY.md` for anything that weakens a
guarantee).

## Stability

- **Anything that changes an identifier is a protocol change**: canonicalisation, the envelope fields, the
  signature domain, the schemas of existing types. It needs a new protocol or schema version; it never happens in
  place.
- **A format change adds a version; it does not replace one.** Old versions stay verifiable forever. They are
  marked `retired` in `registry.json` and refused for new submissions.
- **Published vectors are frozen** in everything that bears on hashing or signing (`conformance/check_vectors.py`).
  New vectors may be added; expected reports may gain fields.
- The protocol version (`protocol_version: "1.0"`) and the package version (`actmark` on PyPI, `@actmark/sdk` on
  npm) are independent. Packages follow semantic versioning.

## Implementations

| | Python (`actmark`) | TypeScript (`@actmark/sdk`) |
|---|---|---|
| Canonical JSON, identifiers, signatures (Ed25519, ES256, WebAuthn) | yes | yes |
| Bundle integrity, signatures, key history, disclosure by the owner, withheld content | yes | yes |
| Each question on its own (`checks`, `verdict`) | yes | yes; what it does not check is `unsupported` |
| Co-signers: who was named, who joined, and whether all of them agreed to open the content up | yes (reference) | no: `co_signers` is `unsupported`, and a subject with co-signers is never reported as opened up |
| Optional key replacement (`actmark.recovery`) | yes, when enabled | no |
| Log: inclusion, checkpoints, consistency, order | yes | yes |
| Versions (which object follows which) | yes (reference) | no: `latest_version` is `unsupported` |
| Time-anchor checks (OpenTimestamps, RFC 3161) | yes | no: `time` is `unsupported` |
| Reference log node | yes (`actmark-node`) | — |

Both run `conformance/vectors/step1.json`, `log.json` and `checks.json` and agree on every vector: on each check,
the TypeScript verifier gives the reference's answer or says `unsupported`, and never says `passed` where the
reference does not.
