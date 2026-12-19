// Against a running log node (actmark-node serve): set ACTMARK_URL, and ACTMARK_API_KEY if the node asks for one. Skipped otherwise.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ActMarkError, Client, checkBundle, refOf } from "../src/index.ts";

const url = process.env.ACTMARK_URL, key = process.env.ACTMARK_API_KEY;
const skip = !url ? "set ACTMARK_URL" : false;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const ready = (client: Client, name: string, opts: { profileAudience?: "public" | null } = {}) => client.register(name, opts);

test("register, attest, disclose, fetch a bundle and check it here", { skip }, async () => {
  const client = new Client(url!, { apiKey: key });
  const me = await ready(client, "TypeScript SDK test");
  const claim = await client.attest(me, "parcel 7 delivered", true, { audience: "public" });
  const anyone = new Client(url!);
  const bundle = await anyone.bundle(claim.id);
  const report = checkBundle(bundle);
  assert.equal(report.ok, true, report.problems.join("; "));
  assert.equal(report.state?.disclosure, "public");
  const served = await anyone.verify(claim.id);
  assert.equal(served.ok, true);
});

test("private by default; errors come back with their status", { skip }, async () => {
  const client = new Client(url!, { apiKey: key });
  const me = await ready(client, "private writer", { profileAudience: null });
  const claim = await client.attest(me, "internal note");
  await assert.rejects(new Client(url!).get(claim.id), (e: any) => e instanceof ActMarkError && e.status === 404);
  assert.equal((await client.get(claim.id)).id, claim.id);
  const v2 = await client.revise(me, claim.id, "internal note, corrected");
  assert.deepEqual((await client.versions(claim.id)).map((v: any) => v.ref), [claim.id, v2.id]);
});

test("the item is in the log, and the log only grows", { skip }, async () => {
  const client = new Client(url!, { apiKey: key });
  const me = await ready(client, "log watcher");
  const first = await client.attest(me, "first", true);
  let logged = false;
  for (let i = 0; i < 40 && !logged; i++) { logged = await client.isLogged(first.id).catch(() => false); if (!logged) await sleep(250); }
  assert.ok(logged, "a checkpoint covered the item");
  const earlier = await client.checkpoint();
  await client.attest(me, "second", true);
  let grown = earlier;
  for (let i = 0; i < 40 && grown.tree_size === earlier.tree_size; i++) { await sleep(250); grown = await client.checkpoint(); }
  const result = await client.logExtends(earlier);
  assert.equal(result.extends, true, result.reason);
  assert.ok(refOf({ ok: true }).startsWith("sha256:"));
});

test("a node that can not be reached says so", async () => {
  const client = new Client("http://127.0.0.1:9", { timeoutMs: 2000 });
  await assert.rejects(client.info(), (e: any) => e instanceof ActMarkError && e.code === "unreachable");
});
