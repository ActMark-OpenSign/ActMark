# ActMark

**Who signed what, and when: evidence anyone can verify offline, without trusting whoever runs the log.**

Sign a statement, fix its place in an append-only log, anchor it in time, and hand over one file. Whoever holds that
file can check it years later with no network, no account, and no operator still in business. Every conclusion says
whose word it rests on: content and signatures on mathematics alone; order and time on parties you choose to rely on.

<p align="center"><img src="docs/images/lifecycle.png" alt="From signing to verification in six steps: signer, log node, checkpoint, time anchors, proof bundle, verifier" width="760"></p>

This repository is the ActMark infrastructure, and nothing else:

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
