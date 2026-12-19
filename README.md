# ActMark

Sign a statement, fix its place in an append-only log, anchor it in time, and let anyone verify it later, offline.
Each conclusion says whose word it rests on: content and signatures on mathematics alone; order, and whether a key
had been revoked, on the log operators you choose to rely on.

This repository is the ActMark infrastructure: everything needed to produce such evidence and to check it, and
nothing else.

- **the protocol** and its specification (`spec/`);
- **the verifier**, in Python (reference) and TypeScript, with language-neutral conformance vectors;
- **SDKs** for Python and TypeScript and the `actmark` command line;
- **a reference log node** (`actmark-node`): one operator, one SQLite file, the HTTP API;
- **a verification page** that runs the same Python verifier in the browser (`verifier-web/`).

## In five minutes

```bash
pip install -e ".[client,timestamps]"

actmark-node init --dir ~/actmark-log --name "My log"   # outside any repository: it holds the operator key and token
actmark-node serve --dir ~/actmark-log --rfc3161 http://timestamp.digicert.com   # add --ots to anchor in Bitcoin too

export ACTMARK_URL=http://127.0.0.1:8700 ACTMARK_API_KEY=amn_...           # the node token
actmark register "Merchant A"                       # creates identity.json: a private key, keep it safe
actmark attest "SKU X is priced at 19.90 USD" --public
actmark bundle sha256:... --out proof.json          # after the next checkpoint (every 60 s by default)
actmark verify --bundle proof.json                  # needs no network; exit 0 passed, 1 failed, 3 insufficient
```

In Python:

```python
from actmark.sdk import Client
client = Client.http("http://127.0.0.1:8700", api_key="amn_...")
me = client.register("Merchant A")                  # the key pair is made here; only the public key is sent
ref = client.attest(me, "SKU X is priced at 19.90 USD", audience="public")["id"]

import time
deadline = time.monotonic() + 180                    # the next checkpoint comes within the node's interval (60 s)
while (report := client.verify(ref))["checks"]["order"]["status"] != "passed":   # downloads and verifies locally
    if time.monotonic() > deadline:
        raise TimeoutError("no checkpoint covers it yet: is the node running its cycle?")
    time.sleep(5)                                     # until then the order is "insufficient", not wrong
print(report["verdict"], {name: check["status"] for name, check in report["checks"].items()})
```

## Reading a verification result

Start with one word, the `verdict`. The command line returns it as its exit code, so a script never has to parse
the report.

| Verdict | In plain words | Exit code |
|---|---|---|
| `passed` | Everything that decides the result was proven. | 0 |
| `failed` | Something is wrong: the content was changed, the signature is not the issuer's, the key had been revoked, or the bundle contradicts itself. | 1 |
| `insufficient` | Nothing is wrong, but something is not proven yet. The report says what is missing and how to supply it. | 3 |

`insufficient` is not a soft `failed`. It is the usual answer for a fresh record (no checkpoint covers it yet) and
for a reader who has not said whom they trust.

Then read `summary`: one sentence per question, each speaking only of its own question.

```
The content is exactly what was signed.
The issuer's key made the signature.
The bundle shows the signing key valid when it signed, but can not show that no revocation was left out.
Its place in the log is proven by a signed checkpoint.
No time proof from a source you trust covers the signature.
```

Behind each sentence is an entry in `checks`, with a `status` (`passed`, `failed`, `insufficient`, or `unsupported`
when this verifier does not check it), a `why`, and, when something is missing, `missing` and `remedy`. The first
six decide the verdict.

| Check | The question it answers | It passes on |
|---|---|---|
| `integrity` | Is the content exactly what was signed? | mathematics alone |
| `signature` | Did a key registered for the issuer sign it? | mathematics alone |
| `key_authorization` | Was that key still valid when it signed? | a log operator you rely on to keep key histories complete |
| `order` | Where does it sit in the log? | a checkpoint signed by the log operator |
| `time` | No later than when did it exist? | a time authority or Bitcoin block header you name |
| `bundle` | Does anything in the bundle contradict itself? | mathematics alone |
| `latest_version` | Is there a newer version? | the log's list of versions |
| `independent_comparison` | Does the log agree with a copy kept by someone else? | that other copy |

Nothing is trusted by default: you name whom you rely on with `--trust FILE`, and the report keeps apart what you
named (`trust_given`) and what the passed answers actually used (`relied_on`). The same bundle, read twice:

| Check | Nothing trusted | Relying on the log operator for key histories |
|---|---|---|
| `integrity`, `signature`, `bundle`, `order` | passed | passed |
| `key_authorization` | insufficient: a revocation could have been left out | passed |
| `time` | insufficient: no time proof from a source you trust | insufficient until you name a time source |

A `passed` verdict never means that the statement is true, or says who is behind a key. See
`spec/log-and-bundles.md` §5.1 and `spec/threat-model.md`.

## Layout

```
spec/                    the specification, the HTTP API contract (OpenAPI), the fixed rules and why, threat model
src/actmark/core/        pure protocol code, no IO: canonical JSON, identifiers, signatures, schemas, Merkle log, replay, verification
src/actmark/schemas/     JSON Schemas and the type registry
src/actmark/timestamp/   time anchors: OpenTimestamps, RFC 3161, and a development-only provider
src/actmark/sdk/         Python SDK: a client for a log node, offline verification, file fingerprints
src/actmark/node/        the reference log node (actmark-node)
src/actmark/recovery/    optional reference: replacing a lost key through guardians the entity named; off unless enabled
sdk-ts/                  TypeScript SDK and verifier
verifier-web/            the browser verification page and its build
conformance/             test vectors and the scripts that check them
tests/                   unit, property, contract and end-to-end tests; none needs network access
```

## The reference log node

`actmark-node` is a complete, small log: it accepts signed items, appends them to a Merkle tree, signs checkpoints,
anchors them in time, and hands out bundles. It serves the API in `spec/api.yaml`, so the SDKs work against it
unchanged. It has one operator and no accounts: whoever holds the node token writes; everyone else reads what the
protocol makes public.

Back up the log with `actmark-node backup --dir DATA --out FILE` while it runs: it makes a consistent copy and checks
it (item count, operator, latest checkpoint, the oldest entry verifying from the copy). Do not copy `node.db` alone
from a running node: what is still in its write-ahead log would be missing. Back up `node.json` (the operator key and
node token) separately and encrypted. To restore, put both in a data directory and run `actmark-node status` to
compare the item count, operator and latest checkpoint with the backup's report. `--read-only` serves an archive:
the database is opened read-only and no checkpoint cycle runs. An archive written by an earlier version may need a
one-time update that a read-only node can not make; it then refuses to start and says so. Open a writable copy once
(`actmark-node status --dir COPY`) and serve the copy. Publish your checkpoints somewhere you can not edit
silently, so that readers can detect a rewritten history (`spec/log-and-bundles.md` §2).

## Building on it

The kernel defines a small set of types (`entity`, `profile`, `claim`, `sealed`, `checkpoint`; records `disclosed`,
`signers_named` (who co-signs with the owner), `erased`, `key_added`, `key_revoked`) and interprets only those. An
entity changes its own keys; whether a lost key can be replaced, and by whom, is for each application to decide
(`actmark.recovery` is an optional reference, off unless enabled). There are two ways to add your own:

- **Extension types** (`yourname:invoice`): accepted, hashed, signed, logged and referenced by any node and any
  verifier, never interpreted. Use them for data whose meaning your own software supplies.
- **A package of types and rules** registered into the kernel (`actmark.core.schema.register_schemas`, and the
  rule tables in `actmark.core.replay` and `actmark.core.verify`). A verifier that has not loaded your package still
  checks integrity, signatures, order and time, lists your types under `uninterpreted`, and gives them no effect.
  Different deployments with different packages are expected: the kernel keeps the shared part checkable by everyone
  and makes every difference visible, rather than deciding policy for all.

## Running a log

`actmark-node` takes its policy from `node.json` (section `policy`; see `src/actmark/core/policy.py`): which object
types an owner may erase, whether versions may branch, and size limits. The defaults keep signed content, one line
of versions and modest sizes. A verifier does not read a log's policy, so evidence verifies the same everywhere.
`spec/design.md` explains what is fixed by design, and why.

## Tests

```bash
pip install -e ".[client,timestamps,dev]"
pytest
python conformance/check_vectors.py                   # frozen vectors still hold
python conformance/generate_log_vectors.py --check    # log vectors reproducible
node sdk-ts/verify-vectors.ts                         # TypeScript agrees with every vector
```

## Contributing, security, name

See `CONTRIBUTING.md`, `SECURITY.md` and `TRADEMARKS.md`.

## License

Apache License 2.0: see `LICENSE` and `NOTICE`.
