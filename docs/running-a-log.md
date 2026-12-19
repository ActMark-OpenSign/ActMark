# Running a log

`actmark-node` is a complete, small log: it accepts signed items, appends them to a Merkle tree, signs checkpoints,
anchors them in time, and hands out bundles. It has one operator and no accounts: whoever holds the node token
writes; everyone else reads what the protocol makes public. It serves the API in
[`spec/api.yaml`](../spec/api.yaml), so the SDKs work against it unchanged.

## Start

```bash
actmark-node init  --dir ~/actmark-log --name "My log"
actmark-node serve --dir ~/actmark-log --rfc3161 http://timestamp.digicert.com --ots
actmark-node status --dir ~/actmark-log
```

| Command | Does |
|---|---|
| `init` | Creates the operator key, the node token and an empty log. |
| `serve` | Serves the HTTP API and runs the checkpoint cycle (`--interval`, 60 seconds by default; `--host`, `--port`). |
| `cycle` | Makes a checkpoint now and drives the time anchors once. |
| `status` | Shows the log size, the latest checkpoint and the anchors. |
| `backup` | Writes a consistent, checked copy of the log while the node runs. |

The data directory holds `node.db` (the log) and `node.json` (the operator's private key and the node token).
**Keep it outside any source repository.**

## Time anchors

| Option | Source | Notes |
|---|---|---|
| `--rfc3161 URL` | An RFC 3161 time-stamping authority | Available at once. A reader decides whether to trust that authority. |
| `--ots` | Bitcoin, through OpenTimestamps | Completes after a block confirms it, which takes hours. |
| `--local-dev-timestamps` | The node's own signature | For development only; reported as not independent. |

Use at least one independent source. A log's own clock is only the operator's word.

## Back up and restore

- **The log.** Run `actmark-node backup --dir DATA --out FILE` while the node runs. It makes a consistent copy and
  checks it: item count, operator, latest checkpoint, and the oldest entry verifying from the copy. Do not copy
  `node.db` alone from a running node: what is still in its write-ahead log would be missing.
- **The key.** Back up `node.json` separately and encrypted. Losing the key does not invalidate anything already
  signed, but the node can not sign new checkpoints with it.
- **Restore.** Put both files in a data directory and run `actmark-node status` to compare the item count, operator
  and latest checkpoint with the backup's report.

## Serve an archive

`--read-only` opens the database read-only and runs no checkpoint cycle. An archive written by an earlier version
may need a one-time update that a read-only node can not make; it then refuses to start and says so. Open a
writable copy once (`actmark-node status --dir COPY`) and serve the copy.

## Publish your checkpoints

Publish every checkpoint somewhere you can not edit silently, such as an append-only public repository. Readers
who keep or fetch those checkpoints can detect a rewritten history
([`spec/log-and-bundles.md`](../spec/log-and-bundles.md) §2).

## Policy

What a log accepts is the operator's choice. Set it in `node.json`, section `policy`; the node shows it at
`/v1/info`.

| Setting | Default | Meaning |
|---|---|---|
| `erasable_types` | `["profile"]` | Object types an owner may erase. Signed content stays by default. |
| `allow_version_branches` | `false` | Accept a second follower of a version; the version list keeps to the first. |
| `max_batch_items`, `max_item_bytes` | 64, 262144 | Size of one submission. |
| `max_label_chars`, `max_note_chars` | 200, 2000 | Text a disclosure may carry. |
| `max_checkable`, `max_audience`, `max_named_signers` | 16, 64, 64 | List lengths. |

A verifier does not read a log's policy, so evidence accepted under any policy verifies the same everywhere.
