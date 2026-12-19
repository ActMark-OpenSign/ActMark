# Overview

ActMark answers one question about a statement: **who signed what, and when**, in a way that anyone can check for
themselves. Checking needs no network, no trust in whoever ran the log, and no operator still running.

<p align="center"><img src="images/product-architecture.png" alt="Product architecture: the goal, three roles, scope, fixed rules, operator policy, and the limits of what is proven" width="760"></p>

## Three roles

| Role | Does | Keeps |
|---|---|---|
| **Signer** | Makes keys on its own device, signs statements, revises them as new versions, co-signs, and chooses who may read them. | Its private keys. They never leave the device. |
| **Log operator** | Runs an append-only log, signs checkpoints, obtains time proofs from outside services, and sets and publishes its policy. | The operator key and the log. |
| **Verifier** | Checks one file offline, chooses whom to trust, and gets one answer per question. | Nothing. A verifier needs no account and no key. |

One party can hold more than one role. The reference node in this repository is a log operator in a single process.

## What is in scope

Six things, because that is what the goal takes: the **protocol**, the **append-only log**, **time proofs**, the
**verifier**, a **reference node**, and the **SDKs and command line**. Accounts, user interfaces, identity checks
and hosting are left to whoever builds on it.

## What the protocol fixes

Four rules hold everywhere, because evidence is only checkable by everyone if they do.

- **Append-only.** What is signed stays signed. A change is a new version that names the one it follows; old
  versions still verify.
- **Signers decide together.** A co-signer joins by being named and then signing. Once anyone has joined, adding
  another takes every current signer. No one is ever removed.
- **Private by default.** Content is visible to its owner until disclosed to named entities or to everyone. Opening
  a co-signed item takes every signer's agreement, and disclosure can not be undone.
- **Only the owner changes its keys.** Adding and revoking keys takes one of the entity's own current keys.
  Replacing a lost key is not part of the protocol.

[`spec/design.md`](../spec/design.md) gives each fixed rule, the reason for it, and what breaks if it changes.

## What each operator decides

These depend on who uses a log and under which law, so they are settings, not rules: whether and how a lost key can
be replaced, what the log accepts (which content may be erased, whether versions may branch, size limits), how
often it checkpoints and which time services it uses, how the node is run and backed up, and whether it checks who
is behind a key. A verifier never reads an operator's policy, so evidence verifies the same way everywhere.

## Using it from code

Python:

```python
from actmark.sdk import Client
client = Client.http("http://127.0.0.1:8700", api_key="amn_...")
me = client.register("Merchant A")                  # the key pair is made here; only the public key is sent
ref = client.attest(me, "SKU X is priced at 19.90 USD", audience="public")["id"]
report = client.verify(ref)                          # downloads the bundle and verifies it locally
print(report["verdict"], {name: check["status"] for name, check in report["checks"].items()})
```

Until the next checkpoint covers the record (every 60 seconds by default), `order` is `insufficient`, not wrong.

TypeScript: see [`sdk-ts/README.md`](../sdk-ts/README.md).

## Next

- [Reading a verification report](verification.md)
- [Running a log](running-a-log.md)
- [Architecture](architecture.md)
