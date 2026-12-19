# Threat model

## What a passing verification proves

| Conclusion | Rests on | Holds even if the log operator lies? |
|---|---|---|
| The content is exactly what was signed | SHA-256 | yes |
| The issuer's key signed it | Ed25519 / ECDSA | yes |
| That key had not been revoked when it signed | the key history in the bundle, and that nothing was left out of it | no: a checkpoint proves where the items shown sit, not that the key's history is complete. `key_authorization` is `passed` only when the reader names an operator it relies on for this (`trust.key_history_operators`), and otherwise at most `insufficient` |
| It existed no later than time *T* | the time-anchor provider (Bitcoin via OpenTimestamps; an RFC 3161 authority) that the reader trusts | yes, for a source the reader checked; what the proof covers (the signature, or only the content) decides what existed |
| It sits at position *i* in the log, after and before the items shown | the log operator's signature on the checkpoint | only if the operator's checkpoints are consistent with what others saw |
| The log was not rewritten between two checkpoints | the consistency proof | yes, for the two checkpoints compared |

## What it does not prove

- **That the statement is true.** A signature shows who said it, not that it is right.
- **Who is behind a key.** An entity is a set of keys. Binding it to a person or a company is done outside this
  protocol (a published key, a contract, a service that checks identities), and is that party's word.
- **That `created_at` is accurate.** It is the author's claim. Time comes from anchors and the log.
- **That the log accepted everything it was sent.** A log can refuse or delay a submission. It can not later pretend
  an accepted item is absent without contradicting a checkpoint it signed.
- **That nothing else was said.** A bundle shows what the reader may see; an issuer can also say things elsewhere.
- **Who controls a key today.** A key may have been stolen. Revocation is visible from the point it was logged.
- **That a time-stamping authority's certificate is still good.** A reader names the certificate it trusts; its chain,
  revocation status and policy are not checked, and the report says so. A certificate revoked later is the reader's
  to notice.
- **That others saw the same log.** There is no witness network in this repository: a fork is provable once someone
  compares checkpoints, and until then `independent_comparison` stays `insufficient`.

## Attacks and what stops them

| Attack | Defence |
|---|---|
| Change content after signing | the identifier changes; the signature no longer matches |
| Quietly replace a signed statement with another, or withdraw it | no record withdraws a signed item, and its identifier, signatures and history are never removed (a log erases content only where its policy allows: by default a profile's name); a change is a new version that names the one it follows and comes from the same issuer; every version stays verifiable and a reader of an old version can learn that a newer one exists |
| Two competing "next versions" | only the issuer of a version can follow it, and a verifier takes the first valid follower in log order as the next version, whatever else was logged; by default a log also refuses a second follower (its operator's policy, `allow_version_branches`) |
| Replay a signature in another context | domain-separated message (`ACTMARK-SIG-V1`) over the identifier |
| Sign with a revoked key | keys are judged as they stood at that point of the stream |
| Backdate a statement | `created_at` is not evidence; anchors and log position are |
| Operator rewrites or reorders history | consistency proofs between checkpoints; published checkpoints; a fork (two roots for one size) is detected |
| Operator shows different histories to different readers | readers (or witnesses) compare checkpoints; any two that disagree at one size are proof |
| Fabricated checkpoint in a bundle | order counts only under a checkpoint signed by its issuer; readers decide which operators they accept and can compare with the operator's published checkpoints |
| Guessing private content from its identifier | random nonces in private items; withheld content never reaches the log |
| Swapping withheld ciphertext | revealed content must hash to the registered identifier and match its type and issuer |
| Someone else changes an entity's keys | only a record signed by one of the entity's current keys adds or revokes a key; a lost key can not be replaced by anyone else, unless the verifier has enabled a recovery rule, and then only as that rule says (`actmark.recovery`: by guardians the entity named beforehand) |
| A bundle that leaves out a record (a key revocation, a change of signers) | nobody can show from a bundle alone that nothing was left out, even under a signed checkpoint: the remaining inclusion proofs still hold. An honest log judges every signature with the keys as they stood in its whole stream and refuses one made with a revoked key, but that is the operator's conduct, not something the bundle proves. So `key_authorization` is `insufficient` unless the reader relies on the operator for key histories, and says so (`trust.key_history_operators`). A verifiable index of key state, which would remove that reliance, is left to a later version of the protocol |
| Learning that a private item exists | hidden and unknown are indistinguishable to readers; the item stream is not public |

## Trust you still choose

- **Which log operators you accept.** A bundle names its operator. Pin the operator's entity, or compare its
  checkpoints with a copy it published (`actmark verify --bundle … --published checkpoints.jsonl`).
- **Which time-stamping authorities you accept.** The report names the TSA and its certificate; it does not judge
  them.
- **Whose key it is.** Check the entity's identifier against one you obtained from the party itself.

## Out of scope

Availability of the log; confidentiality of content the owner chose to store in the clear; key management on the
signer's devices; legal effect, which depends on jurisdiction.
