// Builders that produce exactly the same objects, records and proofs as the Python implementation.
import { randomBytes } from "node:crypto";
import { type Json, refOf } from "./canonical.ts";
import { signRef } from "./keys.ts";

const HEAD = { protocol: "actmark", protocol_version: "1.0" } as const;
type Obj = { [key: string]: Json };

/** Current time in the one form ActMark uses: UTC, whole seconds, Z. */
export const nowUtc = (): string => new Date().toISOString().slice(0, 19) + "Z";
export const newNonce = (): string => randomBytes(18).toString("base64");

function withNonce<T extends Obj>(obj: T, nonce?: string | boolean): T {
  if (nonce) (obj as Obj).nonce = nonce === true ? newNonce() : nonce;
  return obj;
}

export function buildObject(objectType: string, content: Obj, opts: { references?: Json[]; createdAt?: string; schemaVersion?: string; nonce?: string | boolean } = {}): Obj {
  return withNonce({ ...HEAD, object_type: objectType, schema_version: opts.schemaVersion ?? "1.0",
                     created_at: opts.createdAt ?? nowUtc(), content, references: opts.references ?? [] }, opts.nonce);
}

/** An entity is its keys and nothing else; names go in a profile. */
export function buildEntity(publicKey: string, opts: { entityType?: string; keyId?: string; createdAt?: string } = {}): Obj {
  return buildObject("entity", { entity_type: opts.entityType ?? "organization",
    verification_methods: [{ key_id: opts.keyId ?? "key-1", algorithm: "Ed25519", public_key: publicKey }] },
    { createdAt: opts.createdAt, schemaVersion: "2.0" });
}

export function buildProfile(issuerRef: string, name: string, opts: { createdAt?: string; nonce?: string | boolean; metadata?: Obj } = {}): Obj {
  const content: Obj = { issuer_ref: issuerRef, name };
  if (opts.metadata) content.metadata = opts.metadata;
  return buildObject("profile", content, { createdAt: opts.createdAt, nonce: opts.nonce });
}

export function buildFact(issuerRef: string, text: string, value: Json = true,
                          opts: { createdAt?: string; issuedAt?: string; nonce?: string | boolean; metadata?: Obj; statement?: Obj; extra?: Obj;
                                  references?: Obj[] } = {}): Obj {
  const now = opts.createdAt ?? nowUtc();
  const content: Obj = { claim_type: "fact", issuer_ref: issuerRef, statement: { text, ...(opts.statement ?? {}) },
    assertion: { mode: "exact", value }, temporal: { issued_at: opts.issuedAt ?? now }, evidence: [], metadata: opts.metadata ?? {} };
  Object.assign(content, opts.extra ?? {});   // fields of content types this package does not define
  return buildObject("claim", content, { createdAt: now, nonce: opts.nonce, references: opts.references });
}

export function buildSealed(issuerRef: string, digest: string, sealedType: string, opts: { about?: Obj; supersedes?: string; createdAt?: string; nonce?: string | boolean } = {}): Obj {
  const content: Obj = { issuer_ref: issuerRef, digest, sealed_type: sealedType };
  if (opts.about) content.about = opts.about;
  if (opts.supersedes) content.supersedes_ref = opts.supersedes;
  return buildObject("sealed", content, { createdAt: opts.createdAt, nonce: opts.nonce });
}

export function buildRecord(recordType: string, targetType: string, targetRef: string, actorRef: string,
                            opts: { payload?: Obj; recordedAt?: string; nonce?: string | boolean } = {}): Obj {
  return withNonce({ ...HEAD, record_type: recordType, target_type: targetType, target_ref: targetRef, actor_ref: actorRef,
                     recorded_at: opts.recordedAt ?? nowUtc(), payload: opts.payload ?? {}, references: [], previous_record_refs: [] }, opts.nonce);
}

/** Sign an object or record. The proof lives outside the content it signs. */
export function buildSignature(target: Obj, signerRef: string, privateKey: string, opts: { keyId?: string; createdAt?: string } = {}): Obj {
  const targetRef = refOf(target);
  return { ...HEAD, proof_type: "signature", target_type: (target.object_type as string) ?? "record", target_ref: targetRef,
           algorithm: "Ed25519", verification_method: opts.keyId ?? "key-1", signer_ref: signerRef,
           proof_value: signRef(privateKey, targetRef), created_at: opts.createdAt ?? nowUtc() };
}
