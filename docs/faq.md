# Questions

## How is this different from an e-signature service?

An e-signature service keeps the record, and you ask the service whether a document was signed. With ActMark the
evidence is a file you hold, and you check it yourself. It keeps verifying if the operator changes its mind, loses
its database or closes.

## Is this a blockchain?

No. A log has one operator, no token and no consensus. Bitcoin appears only as one optional, independent clock: a
checkpoint's digest can be anchored in a block through OpenTimestamps.

## How is it different from a transparency log such as Certificate Transparency?

It uses the same building blocks: an append-only Merkle tree with signed checkpoints, inclusion proofs and
consistency proofs. On top of them ActMark defines what is logged (signed statements, their versions, co-signers
and disclosure), keeps content private by default, and packs everything a reader needs into one file for offline
verification.

## Do I have to trust the log operator?

Not for content or signatures: those are checked by mathematics. For order, and for whether a key had been revoked,
a conclusion rests on a log operator, and the report says so. You decide which operators you rely on; nothing is
trusted by default.

## Can content stay private?

Yes. Content is visible only to its owner until disclosed. An owner can also keep content away from the log
altogether and register only a signed commitment to it; the content is shown later beside the bundle and accepted
if it matches.

## Can a signed statement be withdrawn or changed?

No. A change is a new version that names the one it follows, and every version stays verifiable. An operator's
policy may let an owner erase a profile (a name), because privacy law can require that; identifiers, signatures and
history remain.

## What if I lose my key?

The protocol lets only an entity change its own keys, so register a second key while you still hold the first.
Whether a lost key can be replaced, and by whom, is for each application to decide; see
[`extending.md`](extending.md#a-worked-example-actmarkrecovery).

## Does a passing verification have legal effect?

That depends on the law that applies and is outside what software can prove. A verification proves facts: the
content is unchanged, which key signed it, and that it existed by a given time. It does not prove who is behind a
key or that a statement is true. Ask a lawyer how those facts count where you are.

## Which signature algorithms are supported?

Ed25519, ES256 (ECDSA over P-256) and WebAuthn passkeys, which sign on the signer's own device.

## How do I implement the protocol in another language?

Read [`spec/`](../spec/README.md) and make your implementation reproduce the vectors in `conformance/vectors/`.
An implementation conforms when it does. Tell us; we will link to it.
