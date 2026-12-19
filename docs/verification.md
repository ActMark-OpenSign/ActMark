# Reading a verification report

A verifier reads one file, a **proof bundle**, and whatever you tell it you trust. It never contacts the log.

```bash
actmark verify --bundle proof.json                      # nothing trusted
actmark verify --bundle proof.json --trust trust.json   # relying on the parties you name
```

## 1. The verdict

| Verdict | In plain words | Exit code |
|---|---|---|
| `passed` | Everything that decides the result was proven. | 0 |
| `failed` | Something is wrong. | 1 |
| `insufficient` | Nothing is wrong, but something is not proven yet. | 3 |

Exit code 4 means the input could not be read. `insufficient` is not a soft `failed`: it tells you that evidence or
trust is missing, and the report says which.

## 2. The summary

`summary` holds one sentence per question. Each sentence speaks only of its own question, so no two can contradict
each other.

```
The content is exactly what was signed.
The issuer's key made the signature.
The bundle shows the signing key valid when it signed, but can not show that no revocation was left out.
Its place in the log is proven by a signed checkpoint.
No time proof from a source you trust covers the signature.
```

## 3. The checks

Behind each sentence is an entry in `checks` with a `status` (`passed`, `failed`, `insufficient`, or `unsupported`
when this verifier does not check it), a `why`, and, when something is missing, `missing` and `remedy`.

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

The first six decide the verdict: `failed` if any of them failed, `passed` only if all six passed, `insufficient`
otherwise. Where an object has co-signers, `co_signers` reports who was named, who joined, and whether all agreed.

## 4. Trust is yours to give

Nothing is trusted by default. A trust file names the parties you rely on:

```json
{
  "log_operators": ["sha256:..."],
  "key_history_operators": ["sha256:..."],
  "time_authorities": ["<SHA-256 of the time-stamping authority's certificate>"],
  "bitcoin_block_headers": {"<height>": "<merkle root>"}
}
```

| Entry | What you are saying |
|---|---|
| `log_operators` | Checkpoints signed by these operators count for order. |
| `key_history_operators` | I rely on these operators to show every key change, so a missing revocation is their failure. |
| `time_authorities` | Time stamps signed with these certificates count. |
| `bitcoin_block_headers` | These block headers are real; I looked them up myself. |

The report keeps apart what you named (`trust_given`) and what the passed answers actually used (`relied_on`).

The same bundle, read twice:

| Check | Nothing trusted | Relying on the log operator for key histories |
|---|---|---|
| `integrity`, `signature`, `bundle`, `order` | passed | passed |
| `key_authorization` | insufficient: a revocation could have been left out | passed |
| `time` | insufficient: no time proof from a source you trust | insufficient until you name a time source |

## 5. Common `insufficient` answers

| You see | Why | What to do |
|---|---|---|
| `order` insufficient | No checkpoint covers the record yet. | Fetch the bundle again after the log's next checkpoint. |
| `key_authorization` insufficient | A bundle can leave out a revocation, even under a signed checkpoint. | Name the operator in `key_history_operators`, if you rely on it. |
| `time` insufficient | No time proof covers the signature, or its source is not one you named. | Wait for the anchor to complete, or name the authority or block header. |
| `latest_version` insufficient | A bundle can not show that nothing newer exists. | Ask the log for the record's versions. |
| `independent_comparison` insufficient | The checkpoints were not compared with anyone else's copy. | Compare with checkpoints kept by someone other than the operator (`--published FILE`). |

## What the older `ok` field means

`ok` keeps a narrower meaning: the content is intact, the issuer's key signed it, and nothing in the bundle is
wrong. It does not say that the time, the order or the key's authorization were proven. Use `verdict`.

## What no answer means

No answer means the statement is true, says who is behind a key, or carries legal effect. See
[`spec/threat-model.md`](../spec/threat-model.md); the algorithm is in
[`spec/log-and-bundles.md`](../spec/log-and-bundles.md) §5.
