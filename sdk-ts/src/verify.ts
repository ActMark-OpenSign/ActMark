// Offline checks of a bundle: every item matches its identifier, signatures are made with the signer's keys as
// they stood at that point of the stream, and the subject is signed by its issuer. This covers integrity,
// authorship, disclosure by the owner and the log (inclusion, order, consistency). It does not check time proofs,
// version chains or co-signers: ``checks`` reports those as "unsupported", never as passed. Where the two
// implementations differ, the Python reference implementation (actmark.core.verify) is the one to follow.
import { parseStrict, refOf } from "./canonical.ts";
import { checkWebauthn, verifyRef } from "./keys.ts";
import { digestOf } from "./canonical.ts";
import { leafHash, rootFromPath, verifyConsistency } from "./merkle.ts";

export interface LogSummary {
  checkpoint_ref: string;
  issuer_ref: string;
  tree_size: number;
  signed_by_issuer: boolean;
  items_proven: number;
  covers_subject: boolean;
}

const DECISIVE = ["integrity", "signature", "key_authorization", "order", "time", "bundle"];
const LOG_BROKEN = ["inclusion proof", "bundle order contradicts", "two checkpoints of the same size", "the checkpoint of"];

/** Each question on its own, by the same rules as actmark.core.verify._with_checks. */
function withChecks(r: Omit<BundleCheck, "verdict" | "checks">, coSigners: boolean, trust: Trust = {}, revokedMatch?: boolean): BundleCheck {
  const revokedKey = revokedMatch !== undefined;
  const c: Record<string, Check> = {};
  const problems = r.problems;
  if (!r.integrity) {
    c.integrity = { status: "failed", why: problems[0] ?? "the subject could not be checked" };
    for (const n of DECISIVE.slice(1, 5)) c[n] = { status: "insufficient", why: "nothing else can be judged without the subject" };
  } else {
    c.integrity = { status: "passed", why: "the content hashes to its identifier" };
    c.signature = r.signed_by_issuer ? { status: "passed", why: "a key registered for the issuer made the signature" }
      : revokedKey ? { status: "failed", why: revokedMatch ? "the signature matches the issuer's key, but that key had been revoked before it"
                                                            : "the signature does not match the issuer's key (which had also been revoked before it)",
                       matches_key: revokedMatch, key_revoked: true }
      : { status: "failed", why: "no valid signature of the issuer" };
    const covering = (r.log ?? []).filter((e) => e.signed_by_issuer && e.covers_subject);
    const operators = new Set(trust.log_operators ?? []);
    const broken = problems.find((p) => LOG_BROKEN.some((b) => p.startsWith(b)));
    if (broken) c.order = { status: "failed", why: broken };
    else if (!r.order_verified || !covering.length) c.order = { status: "insufficient", why: "no signed checkpoint in this bundle proves where the subject and its signature sit in the log" };
    else if (operators.size && !covering.some((e) => operators.has(e.issuer_ref))) c.order = { status: "insufficient", why: "the checkpoint is signed by a log operator this verifier was not told to trust" };
    else c.order = { status: "passed", why: "proven against a checkpoint signed by the log operator", rests_on: [...new Set(covering.map((e) => e.issuer_ref))].sort() };
    // A checkpoint proves where the items shown sit, not that the key's history shown is complete (see the reference).
    const historyOps = new Set(trust.key_history_operators ?? []);
    const relied = (c.order.rests_on ?? []).filter((o) => historyOps.has(o));
    if (!r.signed_by_issuer && revokedKey) c.key_authorization = { status: "failed", why: "by the records in this bundle the signing key was revoked before this signature" };
    else if (c.signature.status === "failed") c.key_authorization = { status: "failed", why: "there is no valid signature to authorize" };
    else if (c.order.status !== "passed") c.key_authorization = { status: "insufficient", why: "the key was valid by the records in this bundle, but the bundle could leave out a later revocation, and its place in the log is not proven" };
    else if (relied.length) c.key_authorization = { status: "passed", why: "the key was valid by the records in this bundle, and you rely on this log operator to keep key histories complete and to refuse signatures made with revoked keys", rests_on: relied };
    else c.key_authorization = { status: "insufficient", why: "the key was valid by the records in this bundle and the signature's place in the log is proven, but nothing independent shows that the key's history in the bundle is complete: a revocation could have been left out" };
    c.time = { status: "unsupported", why: "this verifier does not check time proofs" };
    c.latest_version = { status: "unsupported", why: "this verifier does not follow version chains" };
    if (coSigners) c.co_signers = { status: "unsupported", why: "this verifier does not check co-signers" };
  }
  c.bundle = problems.length ? { status: "failed", why: problems.join("; ") } : { status: "passed", why: "nothing in the bundle contradicts itself" };
  c.independent_comparison = r.log_consistency === "failed" ? { status: "failed", why: "two checkpoints of this log contradict each other" }
                                                            : { status: "insufficient", why: "the checkpoints were not compared with an independent copy (a witness, or a copy kept by someone other than the log operator)" };
  for (const [name, check] of Object.entries(c)) if (check.status === "insufficient" && !check.missing) Object.assign(check, missingOf(name, check, r));
  const s = DECISIVE.map((n) => c[n]?.status);
  const verdict: CheckStatus = s.includes("failed") ? "failed" : s.every((x) => x === "passed") ? "passed" : "insufficient";
  return { ...r, verdict, checks: c };
}

/** For an "insufficient" answer: what is missing and how to supply it, as in the reference (_what_is_missing). */
function missingOf(name: string, check: Check, r: { integrity: boolean }): { missing: string; remedy: string } {
  if (!r.integrity) return { missing: "the subject itself", remedy: "obtain a bundle that contains the subject" };
  switch (name) {
    case "order": return { missing: "a signed checkpoint covering the subject and its signature", remedy: "fetch the bundle again after the log's next checkpoint" };
    case "key_authorization": return { missing: "evidence that the signing key's history in the bundle is complete", remedy: "name a log operator you rely on to keep key histories complete (trust.key_history_operators)" };
    case "independent_comparison": return { missing: "a copy of the log's checkpoints kept by someone other than the log operator", remedy: "compare with a witness, or with checkpoints you or someone else saved earlier" };
    default: return { missing: "evidence this bundle does not carry", remedy: "see why" };
  }
}

/** The parties a reader relies on. This verifier uses log_operators and key_history_operators (no time proofs). */
export interface Trust { log_operators?: string[]; key_history_operators?: string[] }

export type CheckStatus = "passed" | "failed" | "insufficient" | "unsupported";
export interface Check { status: CheckStatus; why: string; rests_on?: string[]; matches_key?: boolean; key_revoked?: boolean; missing?: string; remedy?: string }

export interface BundleCheck {
  /** Narrow, as in the reference: intact, signed by the issuer, nothing wrong. Not a verdict on time or authorization. */
  ok: boolean;
  /** failed if any decisive check failed; passed only if all passed; otherwise insufficient. */
  verdict: CheckStatus;
  checks: Record<string, Check>;
  integrity: boolean;
  signed_by_issuer: boolean;
  problems: string[];
  withheld?: { sealed_ref: string; revealed: boolean; registration_signed?: boolean };
  state: null | { proof: string; disclosure: string; [more: string]: string };
  /** Inclusion under each checkpoint in the bundle, as the reference verifier reports it (absent if the bundle is unreadable). */
  log?: LogSummary[];
  /** The bundle's order was checked against the widest checkpoint signed by its issuer. */
  order_verified?: boolean;
  /** Do the checkpoints describe one log that only grew? verified | failed | not_provided | single */
  log_consistency?: string;
}

const REF = /^sha256:[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{64}$/;

/** The log section of a bundle: the same rules as actmark.core.verify (_check_log, _check_consistency). */
function checkLog(bundle: any, subjectRefs: Set<string>, exceptSubject: string | null, known: Set<string>, order: string[],
                  objects: Map<string, any>, signedBy: (ref: string, signer: string) => boolean, problems: string[]) {
  const summaries: LogSummary[] = [];
  let widest: { size: number; proven: Map<string, number> } = { size: 0, proven: new Map() };
  for (const entry of bundle.log ?? []) {
    const cpRef = entry?.checkpoint_ref;
    const cp = objects.get(cpRef);
    if (!cp || cp.object_type !== "checkpoint") {
      problems.push("log entry refers to a checkpoint that is not in the bundle");
      continue;
    }
    const size: number = cp.content.tree_size;
    const root = Buffer.from(cp.content.root_hash.slice(7), "hex");
    const proven = new Map<string, number>();
    for (const [itemId, proof] of Object.entries<any>(entry.inclusion ?? {})) {
      let ok = false;
      if (known.has(itemId) && REF.test(itemId) && Number.isInteger(proof?.index) && Array.isArray(proof?.path)
          && proof.path.every((h: unknown) => typeof h === "string" && HEX32.test(h))) {
        const got = rootFromPath(leafHash(itemId), proof.index, size, proof.path.map((h: string) => Buffer.from(h, "hex")));
        ok = got !== null && got.equals(root);
      }
      if (ok) proven.set(itemId, proof.index);
      else problems.push(`inclusion proof for ${String(itemId).slice(0, 19)}… does not match checkpoint ${String(cpRef).slice(0, 19)}…`);
    }
    const signed = signedBy(cpRef, cp.content.issuer_ref);
    summaries.push({ checkpoint_ref: cpRef, issuer_ref: cp.content.issuer_ref, tree_size: size, signed_by_issuer: signed,
                     items_proven: proven.size, covers_subject: [...subjectRefs].some((r) => proven.has(r)) });
    // only a checkpoint signed by its issuer can say where things sit in the log
    if (signed && size >= widest.size) widest = { size, proven };
  }
  let orderVerified = widest.proven.size > 0;
  let last = -1, tail = false;
  for (const id of order) {
    const index = widest.proven.get(id);
    if (index === undefined) { tail = true; continue; }
    if (tail || index <= last) {
      orderVerified = false;
      problems.push("bundle order contradicts the log order proven by the checkpoint");
      break;
    }
    last = index;
  }
  if (orderVerified && ![...subjectRefs].filter((r) => r !== exceptSubject).every((r) => widest.proven.has(r))) orderVerified = false;

  // Per log (the operator named in the checkpoints): two checkpoints of one log with the same size and different
  // roots are a fork, whatever other sizes the bundle carries; the same root twice is fine (as in the reference).
  const byLog = new Map<string, Map<number, Set<string>>>();
  for (const s of summaries) {
    const sizes = byLog.get(s.issuer_ref) ?? new Map<number, Set<string>>();
    sizes.set(s.tree_size, (sizes.get(s.tree_size) ?? new Set()).add(objects.get(s.checkpoint_ref).content.root_hash));
    byLog.set(s.issuer_ref, sizes);
  }
  const proofs = new Map<string, any>();
  for (const p of bundle.consistency ?? []) if (p && typeof p === "object") proofs.set(`${p.first}/${p.second}`, p.path);
  const statuses: string[] = [];
  for (const operator of [...byLog.keys()].sort()) {
    const roots = byLog.get(operator)!;
    const forked = [...roots.entries()].filter(([, v]) => v.size > 1).map(([k]) => k).sort((x, y) => x - y);
    if (forked.length) {
      problems.push(`two checkpoints of the same size (${forked[0]} items) of the log of ${operator.slice(0, 19)}… carry different roots: the log was forked`);
      statuses.push("failed");
      continue;
    }
    const sizes = [...roots.keys()].sort((x, y) => x - y);
    if (sizes.length < 2) { statuses.push("single"); continue; }
    let status = "verified";
    for (let i = 0; i + 1 < sizes.length; i++) {
      const [first, second] = [sizes[i], sizes[i + 1]];
      const path = proofs.get(`${first}/${second}`);
      if (path === undefined || path === null) { if (status === "verified") status = "not_provided"; continue; }
      const good = Array.isArray(path) && path.every((h: unknown) => typeof h === "string" && HEX32.test(h))
        && verifyConsistency(first, second, [...roots.get(first)!][0], [...roots.get(second)!][0], path);
      if (!good) {
        problems.push(`the checkpoint of ${second} items is not an extension of the checkpoint of ${first} items`);
        status = "failed";
      }
    }
    statuses.push(status);
  }
  const consistency = ["failed", "not_provided", "verified"].find((x) => statuses.includes(x)) ?? "single";
  return { log: summaries, order_verified: orderVerified, log_consistency: consistency };
}

/** What a package that defines further types adds to the check: which types may be withheld, what its records do,
 *  and what it reports about the subject. This package interprets only its own types; others are kept and hashed. */
export interface Extension {
  withholdable?: string[];
  record?(record: any, target: any, onSubject: boolean): void;
  state?(subject: any): Record<string, string>;
}

export function checkBundle(bundle: any, extension: Extension = {}, trust: Trust = {}): BundleCheck {
  const problems: string[] = [];
  if (bundle?.bundle_version !== "1") {
    return withChecks({ ok: false, integrity: false, signed_by_issuer: false, state: null, problems: ["unsupported bundle version"] }, false, trust);
  }
  let coSigners = false;   // the subject has named co-signers: who must agree to open it up is not decided here
  const objects = new Map<string, any>(), records = new Map<string, any>();
  const keys = new Map<string, Map<string, { publicKey: string; algorithm: string; active: boolean }>>();
  const revokedSigs = new Map<string, boolean>();   // "target signer" -> matched: a signature made with a key revoked before it
  const validSigs = new Map<string, string[]>();
  const sigIds = new Map<string, { signer: string; id: string }[]>();   // target -> valid signatures, with their ids
  const known = new Set<string>(), order: string[] = [];
  const applied = new Set<string>();
  let isPublic = false, integrity = true;
  const audience = new Set<string>();
  // Withheld content: handed over beside the log, committed in it by a signed sealed registration.
  const WITHHOLDABLE = ["claim", "profile", ...(extension.withholdable ?? [])];
  const offered = new Map<string, any>();
  for (const entry of bundle.revealed ?? []) {
    let id: string;
    try { id = refOf(entry.data); } catch { problems.push("a revealed item is not canonical JSON"); continue; }
    if (entry.id !== undefined && entry.id !== id) { problems.push(`revealed item ${String(entry.id).slice(0, 19)}… does not match its content`); continue; }
    offered.set(id, entry.data);
  }
  const withheld = new Map<string, { sealed: string; issuer: string; type: string }>();
  const revealedVia = new Map<string, string>();
  for (const entry of bundle.items ?? []) {
    let id: string;
    try { id = refOf(entry.data); } catch { integrity = false; problems.push(`item ${String(entry.id).slice(0, 19)}… is not canonical JSON`); continue; }
    if (entry.id !== id) { integrity = false; problems.push(`item ${String(entry.id).slice(0, 19)}… does not match its content`); continue; }
    const d = entry.data;
    known.add(id);
    order.push(id);
    if (entry.kind === "object") {
      objects.set(id, d);
      if (d.object_type === "sealed" && WITHHOLDABLE.includes(d.content.sealed_type) && !withheld.has(d.content.digest)) {
        const w = { sealed: id, issuer: d.content.issuer_ref, type: d.content.sealed_type };
        withheld.set(d.content.digest, w);
        const shown = offered.get(d.content.digest);
        if (shown && !objects.has(d.content.digest)) {
          if (shown.object_type === w.type && shown.content?.issuer_ref === w.issuer) {
            objects.set(d.content.digest, shown);
            revealedVia.set(d.content.digest, id);
          } else problems.push(`revealed content ${d.content.digest.slice(0, 19)}… does not match its sealed registration (type or issuer)`);
        }
      }
      if (d.object_type === "entity") {
        keys.set(id, new Map(d.content.verification_methods.map((vm: any) => [vm.key_id, { publicKey: vm.public_key, algorithm: vm.algorithm, active: true }])));
      }
    } else if (entry.kind === "record") {
      records.set(id, d);
    } else if (d.proof_type === "signature" || d.proof_type === "webauthn") {
      const key = keys.get(d.signer_ref)?.get(d.verification_method);
      if (key && !key.active && key.algorithm === d.algorithm) {
        // checked anyway, only to tell a signature made with a revoked key apart from one that never matched
        let match = false;
        try {
          match = d.proof_type === "webauthn" ? checkWebauthn(key.publicKey, d.algorithm, d.target_ref, d).valid
                                              : verifyRef(key.publicKey, d.target_ref, d.proof_value, d.algorithm);
        } catch { match = false; }
        revokedSigs.set(`${d.target_ref} ${d.signer_ref}`, match);
      }
      if (!key || !key.active || key.algorithm !== d.algorithm) continue;
      const valid = d.proof_type === "webauthn" ? checkWebauthn(key.publicKey, d.algorithm, d.target_ref, d).valid
                                                : verifyRef(key.publicKey, d.target_ref, d.proof_value, d.algorithm);
      if (!valid) continue;
      validSigs.set(d.target_ref, [...(validSigs.get(d.target_ref) ?? []), d.signer_ref]);
      sigIds.set(d.target_ref, [...(sigIds.get(d.target_ref) ?? []), { signer: d.signer_ref, id }]);
      const rec = records.get(d.target_ref);
      if (!rec || applied.has(d.target_ref) || rec.actor_ref !== d.signer_ref) continue;
      applied.add(d.target_ref);
      const w = withheld.get(rec.target_ref);
      const target = objects.get(rec.target_ref) ?? (w ? { object_type: w.type, content: { issuer_ref: w.issuer } } : undefined);
      if (!target) continue;
      if (rec.record_type === "signers_named" && rec.target_ref === bundle.subject) {
        coSigners = true;
      } else if (rec.record_type === "disclosed" && target.object_type === "claim" && target.content.issuer_ref === rec.actor_ref) {
        if (rec.target_ref !== bundle.subject) continue;
        if (rec.payload.audience === "public") isPublic = true;
        else for (const a of rec.payload.audience) audience.add(a);
      } else if (rec.record_type === "key_added" && rec.target_ref === rec.actor_ref) {
        const vm = rec.payload.verification_method;
        if (!keys.get(rec.target_ref)!.has(vm.key_id)) keys.get(rec.target_ref)!.set(vm.key_id, { publicKey: vm.public_key, algorithm: vm.algorithm, active: true });
      } else if (rec.record_type === "key_revoked" && rec.target_ref === rec.actor_ref) {
        const k = keys.get(rec.target_ref)!.get(rec.payload.key_id);
        if (k) k.active = false;
      } else extension.record?.(rec, target, rec.target_ref === bundle.subject);
    }
  }
  const subject = objects.get(bundle.subject);
  if (!subject) {
    const w = withheld.get(bundle.subject);
    if (w) return withChecks({ ok: false, integrity: false, signed_by_issuer: false, state: null, withheld: { sealed_ref: w.sealed, revealed: false },
                    problems: [...problems, "the content of the subject is withheld: only its sealed registration is in the bundle"] }, false, trust);
    return withChecks({ ok: false, integrity: false, signed_by_issuer: false, problems: [...problems, "the subject is not in the bundle"], state: null }, false, trust);
  }
  const issuer = subject.object_type === "entity" ? bundle.subject : subject.content.issuer_ref;
  const signed = (validSigs.get(bundle.subject) ?? []).includes(issuer);
  const issuerRegistered = (validSigs.get(issuer) ?? []).includes(issuer);
  if (!signed) problems.push("the subject carries no valid signature by its issuer");
  if (!issuerRegistered) problems.push("the issuer's registration is not signed with its own key");
  let withheldReport: BundleCheck["withheld"];
  const via = revealedVia.get(bundle.subject);
  if (via) {
    const registrationSigned = (validSigs.get(via) ?? []).includes(issuer);
    if (!registrationSigned) problems.push("the sealed registration of this content carries no valid signature of its issuer");
    withheldReport = { sealed_ref: via, revealed: true, registration_signed: registrationSigned };
  }
  // The subject's place in the log: the subject and its issuer's signatures (for revealed content, its registration).
  const issuerSigIds = (ref: string) => (sigIds.get(ref) ?? []).filter((s) => s.signer === issuer).map((s) => s.id);
  const subjectRefs = new Set<string>([bundle.subject, ...issuerSigIds(bundle.subject)]);
  if (via) { subjectRefs.add(via); for (const s of issuerSigIds(via)) subjectRefs.add(s); }
  const logCheck = checkLog(bundle, subjectRefs, via ? bundle.subject : null, known, order, objects,
                            (ref, signer) => (validSigs.get(ref) ?? []).includes(signer), problems);
  // With named co-signers, opening up takes every signer's agreement: this verifier does not decide that,
  // so it never reports the subject as public on the owner's word alone.
  // anyone but the issuer signing it makes co-signers a question; the reference answers it, this one does not
  if ((validSigs.get(bundle.subject) ?? []).some((s) => s !== issuer)) coSigners = true;
  const opened = isPublic || audience.size > 0;
  const disclosure = !opened ? "private" : coSigners ? "unsupported" : isPublic ? "public" : "partial";
  return withChecks({ ok: signed && issuerRegistered && problems.length === 0, integrity, signed_by_issuer: signed, problems,
           ...(withheldReport ? { withheld: withheldReport } : {}), ...logCheck,
           state: { proof: signed ? "signed" : "unsigned", disclosure,
                    ...(extension.state?.(subject) ?? {}) } }, coSigners, trust, revokedSigs.get(`${bundle.subject} ${issuer}`));
}

/** Does content shown now match what a sealed registration committed to? */
export function checkRevealed(registration: any, original: any): string[] {
  const problems: string[] = [];
  if (digestOf(original) !== registration.content.digest) problems.push("the content shown is not the content that was registered");
  if (registration.object_type === "sealed" && original && typeof original === "object" && "object_type" in original
      && original.object_type !== registration.content.sealed_type) {
    problems.push(`registered as '${registration.content.sealed_type}' but the content is a '${original.object_type}'`);
  }
  return problems;
}

/** Check a bundle given as text: parsed strictly first, so a duplicated key is refused as input. */
export function checkBundleText(text: string, extension: Extension = {}, trust: Trust = {}): BundleCheck {
  return checkBundle(parseStrict(text) as any, extension, trust);
}
