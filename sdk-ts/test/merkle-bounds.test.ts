// Merkle proofs past 2^31 and 2^32 items: the same roots as the reference, with exact integers.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { rootFromPath, verifyConsistency } from "../src/index.ts";

const v = JSON.parse(readFileSync(new URL("../../conformance/vectors/merkle_bounds.json", import.meta.url), "utf8"));

test("inclusion proofs give the reference's root at every size", () => {
  for (const c of v.inclusion) {
    const got = rootFromPath(Buffer.from(c.leaf_hash, "hex"), c.index, c.tree_size, c.path.map((p: string) => Buffer.from(p, "hex")));
    assert.equal(got?.toString("hex"), c.root_hash, `size ${c.tree_size}, index ${c.index}`);
  }
});

test("consistency proofs hold at every size, and fail when a root is changed", () => {
  for (const c of v.consistency) {
    assert.ok(verifyConsistency(c.first, c.second, c.first_root, c.second_root, c.path), `${c.first} -> ${c.second}`);
    assert.ok(!verifyConsistency(c.first, c.second, c.first_root, "00".repeat(32), c.path));
  }
});

test("a size beyond the protocol's safe integers is refused", () => {
  assert.equal(rootFromPath(Buffer.alloc(32), 0, 2 ** 53, []), null);
});
