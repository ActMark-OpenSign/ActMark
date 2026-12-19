// Checks the TypeScript SDK against the conformance vectors produced by the Python reference implementation.
// The two share no code: if both agree on every vector, canonicalisation, hashing, signatures and the log proofs
// are portable.
//
// Run with Node 22.18+ (built-in type stripping):  node sdk-ts/verify-vectors.ts
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { canonicalize, refOf, verifyRef, checkWebauthn, checkBundle, leafHash, rootFromPath, verifyConsistency as consistency, type Json } from "./src/index.ts";

// these expectations leave out the log fields; the log vectors (log.json) check those
const verifyBundle = (bundle: any) => {
  const { problems: _p, log: _l, order_verified: _o, log_consistency: _c, verdict: _v, checks: _k, ...rest } = checkBundle(bundle);
  return rest;
};
const path = process.argv[2] ?? new URL("../conformance/vectors/step1.json", import.meta.url).pathname;
const vectors = JSON.parse(readFileSync(path, "utf8"));
let passed = 0;
const failures: string[] = [];
const check = (name: string, ok: boolean) => { ok ? passed++ : failures.push(name); };

for (const c of vectors.canonical) {
  check(`canonical: ${c.name}`, canonicalize(c.value) === c.canonical);
  check(`id: ${c.name}`, refOf(c.value) === c.id);
}
for (const r of vectors.rejected_values) {
  if (r.text_level_only) continue; // needs a strict text parser; covered by the Python implementation for now
  let rejected = false;
  try { canonicalize(JSON.parse(r.json)); } catch { rejected = true; }
  check(`rejected: ${r.name}`, rejected);
}
for (const s of vectors.signatures) check(`signature: ${s.name}`, verifyRef(s.public_key, s.target_ref, s.signature) === s.valid);
for (const o of vectors.objects) check(`object id: ${o.name}`, refOf(o.data) === o.id);
// Device signatures: ES256 and WebAuthn assertions.
for (const s of vectors.device?.es256_signatures ?? []) check(`ES256 signature: ${s.name}`, verifyRef(s.public_key, s.target_ref, s.signature, "ES256") === s.valid);
for (const w of vectors.device?.webauthn ?? []) check(`webauthn: ${w.name}`, checkWebauthn(w.public_key, "ES256", w.target_ref, w.proof).valid === w.valid);
for (const b of vectors.bundles) {
  const got = verifyBundle(b.bundle);
  const { issuer_name: _name, ...expected } = b.expect; // names are display data; this minimal replay does not derive them
  check(`bundle: ${b.name}`, canonicalize(got as Json) === canonicalize(expected));
}

// Merkle log: RFC 6962 hashing over item identifiers.
const sha = (...parts: Buffer[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
const nodeHash = (l: Buffer, r: Buffer) => sha(Buffer.from([1]), l, r);
function naiveRoot(leaves: Buffer[]): Buffer {
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return nodeHash(naiveRoot(leaves.slice(0, k)), naiveRoot(leaves.slice(k)));
}
if (vectors.merkle) {
  const leaves: Buffer[] = vectors.merkle.leaves.map(leafHash);
  for (const [n, root] of Object.entries(vectors.merkle.roots)) {
    check(`merkle root of ${n} leaves`, naiveRoot(leaves.slice(0, Number(n))).toString("hex") === root);
  }
  for (const p of vectors.merkle.proofs) {
    const got = rootFromPath(leaves[p.index], p.index, p.tree_size, p.path.map((h: string) => Buffer.from(h, "hex")));
    check(`merkle proof ${p.index}/${p.tree_size}`, got?.toString("hex") === vectors.merkle.roots[String(p.tree_size)]);
  }
}

// The log only grows: consistency proofs between two tree sizes (RFC 9162 section 2.1.4.2).
const verifyConsistency = (f: number, s2: number, a: Buffer, b2: Buffer, p: Buffer[]) => consistency(f, s2, a, b2, p);
for (const p of vectors.merkle_consistency?.proofs ?? []) {
  const root = (n: number) => Buffer.from(vectors.merkle.roots[String(n)], "hex");
  const got = verifyConsistency(p.first, p.second, root(p.first), root(p.second), p.path.map((h: string) => Buffer.from(h, "hex")));
  check(`consistency ${p.first} -> ${p.second} (${p.valid ? "valid" : "must fail"})`, got === p.valid);
}

// The log: inclusion under checkpoints, forks, consistency and order (conformance/vectors/log.json).
const logPath = new URL("../conformance/vectors/log.json", import.meta.url).pathname;
if (!process.argv[2]) {
  const logVectors = JSON.parse(readFileSync(logPath, "utf8"));
  for (const c of logVectors.cases) {
    const got = checkBundle(c.bundle);
    const want = c.expect;
    const facts = (l: any[] | undefined) => (l ?? []).map((e) => [e.checkpoint_ref, e.tree_size, e.signed_by_issuer, e.items_proven, e.covers_subject]);
    const same = got.ok === want.ok && (got.order_verified ?? null) === want.order_verified
      && (got.log_consistency ?? null) === want.log_consistency
      && JSON.stringify(facts(got.log)) === JSON.stringify(facts(want.log))
      && (got.problems.length === 0) === (want.problems === 0);
    check(`log: ${c.name}`, same);
  }
}

// Each question on its own (conformance/vectors/checks.json): the decisive answers must be the same in both
// implementations. Where this one does not check something (time, versions, co-signers) it says "unsupported";
// it may never say "passed" where the reference does not.
const checksPath = new URL("../conformance/vectors/checks.json", import.meta.url).pathname;
if (!process.argv[2]) {
  const cv = JSON.parse(readFileSync(checksPath, "utf8"));
  for (const c of cv.cases) {
    const got = checkBundle(c.bundle, {}, c.trust ?? {});
    const want = c.expect;
    let same = true;
    for (const [name, status] of Object.entries<string>(want.checks)) {
      const mine = got.checks[name]?.status;
      if (mine === status) continue;
      if (mine === "unsupported" && status !== "failed") continue;     // not checked here: never claims more
      same = false;
    }
    if (want.verdict === "failed" && got.verdict !== "failed") same = false;
    if (got.verdict === "passed" && want.verdict !== "passed") same = false;
    if (want.public === false && got.state?.disclosure === "public") same = false;
    check(`checks: ${c.name}`, same);
  }
}

console.log(JSON.stringify({ passed, failed: failures.length, failures }));
process.exit(failures.length ? 1 : 0);
