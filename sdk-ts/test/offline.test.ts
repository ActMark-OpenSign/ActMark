// The SDK without a log: it must agree with the Python reference implementation byte for byte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildEntity, buildFact, buildSignature, canonicalize, checkBundle, checkRevealed, generateKeypair, publicKeyOf,
         refOf, signRef, verifyConsistency, verifyRef, buildSealed, digestOf } from "../src/index.ts";

const vectors = JSON.parse(readFileSync(new URL("../../conformance/vectors/step1.json", import.meta.url), "utf8"));

test("builders reproduce the reference implementation's entities exactly", () => {
  const entities = [...vectors.objects, ...(vectors.forecasting?.objects ?? [])].map((o: any) => o.data)
    .filter((d: any) => d.object_type === "entity" && d.schema_version === "2.0");
  assert.ok(entities.length > 0);
  for (const e of entities) {
    const vm = e.content.verification_methods[0];
    const rebuilt = buildEntity(vm.public_key, { entityType: e.content.entity_type, keyId: vm.key_id, createdAt: e.created_at });
    assert.equal(refOf(rebuilt), refOf(e));
  }
});

test("facts built here match facts built in Python when given the same inputs", () => {
  const facts = vectors.objects.map((o: any) => o.data).filter((d: any) => d.object_type === "claim" && d.content.claim_type === "fact"
    && d.content.evidence.length === 0 && Object.keys(d.content.metadata).length === 0 && d.references.length === 0
    && Object.keys(d.content.statement).length === 1);
  assert.ok(facts.length > 0, "the vectors contain plain facts");
  for (const f of facts) {
    const rebuilt = buildFact(f.content.issuer_ref, f.content.statement.text, f.content.assertion.value,
                              { createdAt: f.created_at, issuedAt: f.content.temporal.issued_at, nonce: f.nonce });
    assert.equal(canonicalize(rebuilt), canonicalize(f));
  }
});

test("keys made here sign what Python verifies, and the other way round", () => {
  const { privateKey, publicKey } = generateKeypair();
  assert.equal(publicKeyOf(privateKey), publicKey);
  const target = refOf({ hello: "world" });
  assert.ok(verifyRef(publicKey, target, signRef(privateKey, target)));
  assert.ok(!verifyRef(publicKey, refOf({ hello: "there" }), signRef(privateKey, target)));
  for (const s of vectors.signatures) assert.equal(verifyRef(s.public_key, s.target_ref, s.signature), s.valid, s.name);
});

test("a bundle made here checks out, and tampering is caught", () => {
  const { privateKey, publicKey } = generateKeypair();
  const entity = buildEntity(publicKey);
  const me = refOf(entity);
  const fact = buildFact(me, "the shipment left the depot", true, { nonce: true });
  const items = [entity, buildSignature(entity, me, privateKey), fact, buildSignature(fact, me, privateKey)]
    .map((d: any, i) => ({ kind: i % 2 ? "proof" : "object", id: refOf(d), data: d, received_at: "2026-12-05T00:00:00Z" }));
  const bundle = { bundle_version: "1", subject: refOf(fact), items, timestamps: {} };
  assert.equal(checkBundle(bundle).ok, true);
  const tampered = structuredClone(bundle);
  tampered.items[2].data.content.statement.text = "the shipment never left";
  const report = checkBundle(tampered);
  assert.equal(report.ok, false);
  assert.equal(report.integrity, false);
});

test("sealed content is checked when it is shown", () => {
  const sealed = buildSealed(refOf({ a: 1 }), digestOf({ price: "12.50" }), "quote", { nonce: true });
  assert.deepEqual(checkRevealed(sealed, { price: "12.50" }), []);
  assert.equal(checkRevealed(sealed, { price: "11.00" }).length, 1);
});

test("consistency proofs from the vectors", () => {
  for (const p of vectors.merkle_consistency.proofs) {
    const root = (n: number) => vectors.merkle.roots[String(n)];
    assert.equal(verifyConsistency(p.first, p.second, root(p.first), root(p.second), p.path), p.valid);
  }
});

test("floats are refused, as in the reference implementation", () => {
  assert.throws(() => canonicalize({ price: 12.5 } as any));
});
