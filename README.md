<p align="center">
  <img src="docs/images/hero.png" width="880" alt="ActMark. Self-Proving Agreements and Claims. Independently verifiable by anyone, anywhere.">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-4F46E5" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/protocol-1.0-0EA5E9" alt="Protocol 1.0">
  <img src="https://img.shields.io/badge/python-3.10%2B-10B981" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/node-22.18%2B-10B981" alt="Node 22.18+">
  <img src="https://img.shields.io/badge/verification-offline-0F172A" alt="Verification works offline">
</p>

<p align="center">
  <a href="#in-five-minutes"><b>Quick start</b></a> ·
  <a href="docs/overview.md"><b>Overview</b></a> ·
  <a href="docs/verification.md"><b>Reading a result</b></a> ·
  <a href="docs/running-a-log.md"><b>Run a log</b></a> ·
  <a href="docs/architecture.md"><b>Architecture</b></a> ·
  <a href="spec/README.md"><b>Specification</b></a> ·
  <a href="docs/faq.md"><b>FAQ</b></a> ·
  <a href="https://www.actmark.co"><b>Website</b></a>
</p>

# ActMark

A price you quoted, a forecast you published, a delivery you confirmed, a term two parties agreed to: each is a
claim someone made at some moment. Today the proof of that usually lives inside someone's service: you ask the
service, and you believe the answer.

ActMark turns a claim into evidence you hold. One file proves who made the claim, when, and that not a word has
changed since. Anyone who receives it can check it on their own machine, and the answer does not depend on the
party that produced it. It proves that the claim was made, not that the claim is true.

Verifying takes three things less:

- **No network.** One file carries everything the check needs.
- **No trust in the operator.** Content, signatures and time rest on mathematics and on outside time authorities,
  not on the word of whoever runs the log.
- **No operator still running.** If the operator shuts down, the evidence verifies just the same.

## Why ActMark

| | |
|---|---|
| **An operator's lie changes nothing** | Whether content was changed, which key signed it, and that it existed by a given time all hold even if the operator lies. A rewritten history is exposed by proofs between checkpoints. |
| **Signed means signed** | Nothing is retracted or overwritten. A change is a new version appended after the old one, and every version stays verifiable. |
| **Time is not self-declared** | Time proofs come from Bitcoin blocks and RFC 3161 time-stamping authorities, never from the log's own clock. |
| **Provable without being public** | Content can stay off the log with only its fingerprint registered. An identity is only public keys; names are kept apart and can be erased. |
| **Several signers, none in charge** | Who the signers are, and whether to make something public, take the agreement of everyone concerned. |
| **Honest about its limits** | Every answer says whose word it rests on. What is not proven is reported as `insufficient`, never quietly passed. |
| **Open, and it does not decide for you** | Apache-2.0. Two independent implementations checked against one set of test vectors. Operating choices are left to each operator; types and rules can be extended. |

## How it works

<p align="center"><img src="docs/images/lifecycle.png" alt="From signing to verification in six steps: signer, log node, checkpoint, time anchors, proof bundle, verifier" width="760"></p>

1. A **signer** makes keys on its own device and signs a statement.
2. A **log node** checks it and appends it to a Merkle tree that only grows.
3. The operator signs a **checkpoint**: the tree's size and root.
4. Independent services **anchor** that checkpoint in time.
5. Everything needed is packed into one **proof bundle**.
6. A **verifier** recomputes all of it offline and says what each conclusion rests on.

<p align="center"><img src="docs/images/product-architecture.png" alt="Product architecture: the goal, three roles, scope, fixed rules, operator policy, and the limits of what is proven" width="760"></p>

Three roles, a small set of rules fixed in the protocol, and everything else left to each operator.
[`docs/overview.md`](docs/overview.md) walks through the picture; [`docs/architecture.md`](docs/architecture.md)
shows how the code is put together.

## What is in this repository

The ActMark infrastructure, and nothing else:

- **the protocol** and its specification ([`spec/`](spec/README.md));
- **the verifier**, in Python (reference) and TypeScript, with language-neutral conformance vectors;
- **SDKs** for Python and TypeScript and the `actmark` command line;
- **a reference log node** (`actmark-node`): one operator, one SQLite file, the HTTP API;
- **a verification page** that runs the same Python verifier in the browser ([`verifier-web/`](verifier-web/README.md)).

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

The same in Python and TypeScript: see [`docs/overview.md`](docs/overview.md#using-it-from-code).

## Reading a result

Start with one word, the `verdict`. The command line returns it as its exit code.

| Verdict | In plain words | Exit code |
|---|---|---|
| `passed` | Everything that decides the result was proven. | 0 |
| `failed` | Something is wrong: the content was changed, the signature is not the issuer's, the key had been revoked, or the bundle contradicts itself. | 1 |
| `insufficient` | Nothing is wrong, but something is not proven yet. The report says what is missing and how to supply it. | 3 |

`insufficient` is not a soft `failed`. It is the usual answer for a fresh record, and for a reader who has not yet
said whom they trust. [`docs/verification.md`](docs/verification.md) explains every answer in the report.

## What it proves, and what it does not

| A passing verification proves | It never proves |
|---|---|
| The content is exactly what was signed. | That the statement is true. |
| Which key signed it. | Who is behind a key. |
| That it existed no later than a given time. | That the key is still with its owner. |
| That the log was not rewritten, and where the record sits in it. | Any legal effect. |

The full account, with the attacks considered, is in [`spec/threat-model.md`](spec/threat-model.md).

## Documentation

| If you want to | Read |
|---|---|
| Understand what ActMark is and who does what | [`docs/overview.md`](docs/overview.md) |
| Read a verification report and decide whom to trust | [`docs/verification.md`](docs/verification.md) |
| Run your own log | [`docs/running-a-log.md`](docs/running-a-log.md) |
| Add your own types and rules | [`docs/extending.md`](docs/extending.md) |
| See how the code is put together | [`docs/architecture.md`](docs/architecture.md) |
| Implement the protocol in another language | [`spec/`](spec/README.md) and [`conformance/`](conformance/) |
| Compare it with e-signature services, blockchains and transparency logs | [`docs/faq.md`](docs/faq.md) |

## Tests

```bash
pip install -e ".[client,timestamps,dev]"
pytest
python conformance/check_vectors.py                   # frozen vectors still hold
python conformance/generate_log_vectors.py --check    # log vectors reproducible
node sdk-ts/verify-vectors.ts                         # TypeScript agrees with every vector
```

## Status

Protocol version 1.0. The packages (`actmark` for Python, `@actmark/sdk` for TypeScript) are at 0.1.0 and versioned
independently of the protocol. Anything that would change an identifier is a protocol change and never happens in
place; evidence made today stays verifiable.

## Contributing, security, name

See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md) and [`TRADEMARKS.md`](TRADEMARKS.md).

## License

Apache License 2.0: see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
