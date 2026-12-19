# Building on ActMark

The kernel interprets a small set of types and nothing else. There are two ways to add your own.

## Extension types

Give a type a namespace: `yourname:invoice`. Any node and any verifier accepts, hashes, signs, logs and references
it, and never interprets it. Use this for data whose meaning your own software supplies. Nothing needs to be
installed anywhere.

## A package of types and rules

When your types need rules (who may make a record, what state it leads to), register them into the kernel's
tables in your own process.

| Table | Where | Purpose |
|---|---|---|
| `register_schemas` | `actmark.core.schema` | adds a type registry and JSON Schemas |
| `RECORD_RULES`, `REAPPLY_WHEN_SIGNED` | `actmark.core.replay` | the rule of each record type; which records may wait for a further signature |
| `STATE_RULES`, `CAN_VIEW_RULES` | `actmark.core.replay` | derived state of an object; further ways to be allowed to read |
| `DESCRIBERS`, `DETAIL_RULES`, `REPORT_RULES` | `actmark.core.verify` | additions to the verification report |
| `CHECKERS` | `actmark.core.semantics` | semantic checks on objects |

## What happens where your package is not loaded

- **A node** refuses your types.
- **A verifier** still checks identifiers, signatures, log position and time. It gives your records no effect and
  lists their types under `uninterpreted`, so the reader knows which part was not judged.
- **Keys** change only through the kernel's own records. A key installed by a record the verifier does not
  interpret is not accepted.

Different deployments with different packages are expected. The kernel keeps the shared part checkable by everyone
and makes every difference visible, rather than deciding policy for all.

## A worked example: `actmark.recovery`

Replacing a lost key is not part of the protocol, because applications differ: some must never allow it, some want
two parties, some six. `actmark.recovery` shows one way to define it as a package, and is off unless enabled:

- the entity names its guardians and a threshold with its own key (`recovery_set`);
- that many guardians sign the replacement (`key_replaced`).

```bash
actmark verify --bundle proof.json --with actmark.recovery
```

If you write your own rule, keep its one condition: the parties that may replace a key are named beforehand by the
entity, with its own key. A rule without it lets any two entities take over a third.
