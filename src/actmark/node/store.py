"""Storage of the reference log node: one SQLite file.

The log is append-only and gapless: ``seq`` is assigned under a lock and ``seq - 1`` is the Merkle leaf index.
Rows are never deleted. The only change ever made to an item is erasing its content (``body`` set to NULL,
``erased_at`` set); its identifier, and so its leaf, stays.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Sequence

from ..core.canonical import parse_strict
from ..core.merkle import TreeReader, consistency_path, leaf_hash, new_nodes
from ..core.replay import Item, make_item
from ..core.timeutil import now_utc

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
  seq         INTEGER PRIMARY KEY,
  id          TEXT NOT NULL UNIQUE,
  kind        TEXT NOT NULL,
  type        TEXT NOT NULL,
  target_ref  TEXT,
  actor_ref   TEXT,
  body        TEXT,
  received_at TEXT NOT NULL,
  erased_at   TEXT
);
CREATE INDEX IF NOT EXISTS items_target ON items (target_ref);
CREATE TABLE IF NOT EXISTS nodes (
  level INTEGER NOT NULL,
  idx   INTEGER NOT NULL,
  hash  BLOB NOT NULL,
  PRIMARY KEY (level, idx)
);
CREATE TABLE IF NOT EXISTS checkpoints (
  tree_size INTEGER PRIMARY KEY,
  ref       TEXT NOT NULL UNIQUE,
  root      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS timestamps (
  proof_id   TEXT PRIMARY KEY,
  provider   TEXT NOT NULL,
  status     TEXT NOT NULL,
  data       BLOB,
  detail     TEXT NOT NULL DEFAULT '{}',
  attempts   INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
-- Versions are only appended: each version has at most one next version (prev is the key) and follows at most one
-- (next is unique), so a chain never forks.
CREATE TABLE IF NOT EXISTS version_links (
  prev     TEXT PRIMARY KEY,
  next     TEXT NOT NULL UNIQUE,
  added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


class VersionConflict(Exception):
    """An earlier version already has a next version."""


@dataclass
class Stored:
    seq: int
    id: str
    kind: str
    type: str
    target_ref: str | None
    actor_ref: str | None
    item: Item | None          # None once the content was erased
    received_at: str
    erased_at: str | None

    @property
    def index(self) -> int:
        return self.seq - 1


@dataclass
class Stamp:
    proof_id: str
    provider: str
    status: str
    data: bytes | None
    detail: dict[str, Any]
    attempts: int
    updated_at: str


class Store:
    def __init__(self, path: str, *, read_only: bool = False) -> None:
        """``read_only``: the database is opened read-only, so nothing (no checkpoint, no anchor) can change it;
        it must exist already."""
        self.read_only = read_only
        if read_only:
            self._db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False, isolation_level=None)
        else:
            self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript(SCHEMA)
        self._lock = threading.RLock()

    def backup(self, path: str) -> None:
        """A consistent copy of the whole log at this moment, while it runs: SQLite's online backup, which includes
        what is still in the write-ahead log. Copying ``node.db`` alone can miss it."""
        target = sqlite3.connect(path)
        try:
            with self._lock:
                self._db.backup(target)
        finally:
            target.close()

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cur = self._db.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                yield cur
            except BaseException:
                cur.execute("ROLLBACK")
                raise
            cur.execute("COMMIT")

    def _read(self, sql: str, args: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # ---- meta ----------------------------------------------------------------------
    def get_meta(self, key: str) -> str | None:
        rows = self._read("SELECT value FROM meta WHERE key = ?", (key,))
        return rows[0][0] if rows else None

    def up_to_date(self) -> bool:
        """Whether every one-time change to stored data has been made (at present: version links of withheld
        content by registration). A writable store makes them when a node opens it; a read-only one can not, and
        is refused until a writable copy has been opened once."""
        try:
            return self.get_meta("sealed_versions_by_registration") == "1"
        except sqlite3.OperationalError:             # a log so old it has no meta table
            return False

    def set_meta(self, key: str, value: str) -> None:
        with self._tx() as cur:
            cur.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                        (key, value))

    # ---- the log -------------------------------------------------------------------
    def append(self, items: Sequence[Item], *, erase: Sequence[str] = (),
               timestamps: Sequence[tuple[str, str]] = (), checkpoint: tuple[str, int, str] | None = None,
               versions: Sequence[tuple[str, str]] = ()) -> None:
        """Append ``items`` in order, in one transaction, with what goes with them.

        ``erase``: references whose content is removed. ``timestamps``: (proof id, provider) to queue.
        ``checkpoint``: (ref, tree_size, root) of a checkpoint among ``items``. ``versions``: (earlier, next) links;
        raises ``VersionConflict`` (and appends nothing) if an earlier version already has a next one."""
        now = now_utc()
        with self._tx() as cur:
            for prev, nxt in versions:
                try:
                    cur.execute("INSERT INTO version_links (prev, next, added_at) VALUES (?, ?, ?)", (prev, nxt, now))
                except sqlite3.IntegrityError:
                    raise VersionConflict(prev) from None
            (count,) = cur.execute("SELECT COUNT(*) FROM items").fetchone()

            def node(level: int, idx: int) -> bytes:
                return cur.execute("SELECT hash FROM nodes WHERE level = ? AND idx = ?", (level, idx)).fetchone()[0]

            for item in items:
                seq = count + 1
                cur.execute("INSERT INTO items (seq, id, kind, type, target_ref, actor_ref, body, received_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (seq, item.id, item.kind, item.type, item.target_ref, item.actor_ref,
                             item.canonical.decode("utf-8"), now))
                for level, idx, h in new_nodes(count, leaf_hash(item.id), node):
                    cur.execute("INSERT INTO nodes (level, idx, hash) VALUES (?, ?, ?)", (level, idx, h))
                count = seq
            for ref in erase:
                cur.execute("UPDATE items SET body = NULL, erased_at = ? WHERE id = ? AND erased_at IS NULL", (now, ref))
            for proof_id, provider in timestamps:
                cur.execute("INSERT INTO timestamps (proof_id, provider, status, updated_at) VALUES (?, ?, 'queued', ?)",
                            (proof_id, provider, now))
            if checkpoint is not None:
                cur.execute("INSERT INTO checkpoints (tree_size, ref, root) VALUES (?, ?, ?)",
                            (checkpoint[1], checkpoint[0], checkpoint[2]))

    @staticmethod
    def _row(row: Sequence[Any]) -> Stored:
        seq, id_, kind, type_, target, actor, body, received, erased = row
        item = make_item(kind, parse_strict(body)) if body is not None else None
        return Stored(seq, id_, kind, type_, target, actor, item, received, erased)

    _COLS = "seq, id, kind, type, target_ref, actor_ref, body, received_at, erased_at"

    def get(self, ref: str) -> Stored | None:
        rows = self._read(f"SELECT {self._COLS} FROM items WHERE id = ?", (ref,))
        return self._row(rows[0]) if rows else None

    def get_many(self, refs: Sequence[str]) -> list[Stored]:
        return self._select_in("id", refs)

    def by_target(self, refs: Sequence[str]) -> list[Stored]:
        return self._select_in("target_ref", refs)

    def _select_in(self, column: str, refs: Sequence[str]) -> list[Stored]:
        refs = list(dict.fromkeys(r for r in refs if r))
        out: list[Stored] = []
        for i in range(0, len(refs), 500):
            chunk = refs[i:i + 500]
            marks = ",".join("?" * len(chunk))
            out += [self._row(r) for r in self._read(f"SELECT {self._COLS} FROM items WHERE {column} IN ({marks}) ORDER BY seq", chunk)]
        return sorted({s.id: s for s in out}.values(), key=lambda s: s.seq)

    def latest_by_actor(self, kind: str, type_: str, actor_ref: str) -> Stored | None:
        rows = self._read(f"SELECT {self._COLS} FROM items WHERE kind = ? AND type = ? AND actor_ref = ? ORDER BY seq DESC LIMIT 1",
                          (kind, type_, actor_ref))
        return self._row(rows[0]) if rows else None

    # ---- versions -------------------------------------------------------------------
    def relink_sealed_versions(self) -> int:
        """Rewrite version links of withheld content from content digests to registration identifiers, as they are
        made now; for a log made by an earlier version. Runs once (marked in meta); returns the links rewritten."""
        if self.get_meta("sealed_versions_by_registration") == "1":
            return 0
        sealed = {}
        for seq, ident, body in self._read("SELECT seq, id, body FROM items WHERE kind = 'object' AND type = 'sealed' "
                                           "AND body IS NOT NULL"):
            content = json.loads(body).get("content") or {}
            sealed[ident] = content
        digest_of_reg = {reg: c.get("digest") for reg, c in sealed.items()}
        moved = 0
        with self._tx() as cur:
            for reg, content in sealed.items():
                old_next = content.get("digest")
                prev_reg = content.get("supersedes_ref")
                if not old_next or not prev_reg:
                    continue
                old_prev = digest_of_reg.get(prev_reg, prev_reg)
                cur.execute("UPDATE version_links SET prev = ?, next = ? WHERE prev = ? AND next = ?",
                            (prev_reg, reg, old_prev, old_next))
                moved += cur.rowcount
            cur.execute("INSERT INTO meta (key, value) VALUES ('sealed_versions_by_registration', '1') "
                        "ON CONFLICT (key) DO UPDATE SET value = excluded.value")
        return moved

    def next_version(self, ref: str) -> str | None:
        rows = self._read("SELECT next FROM version_links WHERE prev = ?", (ref,))
        return rows[0][0] if rows else None

    def version_chain(self, ref: str) -> list[dict[str, Any]]:
        """Every version of the chain ``ref`` belongs to, oldest first: {"ref", "added_at"} (the first's added_at is
        when it was received)."""
        first, seen = ref, {ref}
        while True:
            rows = self._read("SELECT prev FROM version_links WHERE next = ?", (first,))
            if not rows or rows[0][0] in seen:
                break
            first = rows[0][0]
            seen.add(first)
        stored = self.get(first)
        chain = [{"ref": first, "added_at": stored.received_at if stored else None}]
        while True:
            rows = self._read("SELECT next, added_at FROM version_links WHERE prev = ?", (chain[-1]["ref"],))
            if not rows or any(v["ref"] == rows[0][0] for v in chain):
                break
            chain.append({"ref": rows[0][0], "added_at": rows[0][1]})
        return chain

    def after(self, seq: int, limit: int) -> list[Stored]:
        return [self._row(r) for r in self._read(f"SELECT {self._COLS} FROM items WHERE seq > ? ORDER BY seq LIMIT ?", (seq, limit))]

    def count(self) -> int:
        return self._read("SELECT COUNT(*) FROM items")[0][0]

    # ---- Merkle tree ---------------------------------------------------------------
    def _reader(self) -> TreeReader:
        def node(level: int, idx: int) -> bytes:
            rows = self._read("SELECT hash FROM nodes WHERE level = ? AND idx = ?", (level, idx))
            if not rows:
                raise LookupError(f"missing tree node {level}/{idx}")
            return rows[0][0]
        return TreeReader(node)

    def log_root(self, tree_size: int) -> bytes:
        return self._reader().root(tree_size)

    def log_paths(self, indexes: Sequence[int], tree_size: int) -> dict[int, list[bytes]]:
        reader = self._reader()
        return {i: reader.path(i, tree_size) for i in indexes}

    def log_consistency(self, first: int, second: int) -> list[bytes]:
        return consistency_path(self._reader(), first, second)

    # ---- checkpoints ---------------------------------------------------------------
    def latest_checkpoint(self) -> tuple[str, int, str] | None:
        rows = self._read("SELECT ref, tree_size, root FROM checkpoints ORDER BY tree_size DESC LIMIT 1")
        return tuple(rows[0]) if rows else None  # type: ignore[return-value]

    def first_checkpoint_covering(self, index: int) -> tuple[str, int, str] | None:
        rows = self._read("SELECT ref, tree_size, root FROM checkpoints WHERE tree_size > ? ORDER BY tree_size LIMIT 1", (index,))
        return tuple(rows[0]) if rows else None  # type: ignore[return-value]

    # ---- time anchors --------------------------------------------------------------
    @staticmethod
    def _stamp(row: Sequence[Any]) -> Stamp:
        return Stamp(row[0], row[1], row[2], row[3], json.loads(row[4]), row[5], row[6])

    def stamps_for(self, proof_ids: Sequence[str]) -> dict[str, Stamp]:
        ids = list(dict.fromkeys(proof_ids))
        out: dict[str, Stamp] = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            rows = self._read("SELECT proof_id, provider, status, data, detail, attempts, updated_at FROM timestamps "
                              f"WHERE proof_id IN ({','.join('?' * len(chunk))})", chunk)
            out.update((r[0], self._stamp(r)) for r in rows)
        return out

    def stamps_in(self, statuses: Sequence[str], limit: int, providers: Sequence[str] | None = None) -> list[Stamp]:
        """Stamps in these statuses, oldest update first; with ``providers``, only those a provider can still serve,
        so stamps of a provider no longer configured never fill the batch and starve the rest."""
        where = f"status IN ({','.join('?' * len(statuses))})"
        params: list[Any] = list(statuses)
        if providers is not None:
            where += f" AND provider IN ({','.join('?' * len(providers)) or 'NULL'})"
            params += list(providers)
        rows = self._read("SELECT proof_id, provider, status, data, detail, attempts, updated_at FROM timestamps "
                          f"WHERE {where} ORDER BY updated_at LIMIT ?", (*params, limit))
        return [self._stamp(r) for r in rows]

    def stamps_without_provider(self, statuses: Sequence[str], providers: Sequence[str]) -> dict[str, int]:
        """Waiting stamps whose provider is not configured: {provider: count}, to be reported, not silently kept."""
        rows = self._read("SELECT provider, count(*) FROM timestamps "
                          f"WHERE status IN ({','.join('?' * len(statuses))}) "
                          f"AND provider NOT IN ({','.join('?' * len(providers)) or 'NULL'}) GROUP BY provider",
                          (*statuses, *providers))
        return {r[0]: r[1] for r in rows}

    def update_stamp(self, proof_id: str, status: str, data: bytes | None, detail: dict[str, Any], *, attempt: bool) -> None:
        with self._tx() as cur:
            cur.execute("UPDATE timestamps SET status = ?, data = ?, detail = ?, attempts = attempts + ?, updated_at = ? "
                        "WHERE proof_id = ?", (status, data, json.dumps(detail, sort_keys=True), 1 if attempt else 0,
                                               now_utc(), proof_id))

    def stamp_counts(self) -> dict[str, int]:
        return {status: n for status, n in self._read("SELECT status, COUNT(*) FROM timestamps GROUP BY status")}
