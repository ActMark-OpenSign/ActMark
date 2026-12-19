// HTTP client for an ActMark log node. Keys are made and used here; only public keys and signatures leave.
import { refOf, type Json } from "./canonical.ts";
import { buildEntity, buildFact, buildProfile, buildRecord, buildSealed, buildSignature } from "./build.ts";
import { generateKeypair } from "./keys.ts";
import { digestOf } from "./canonical.ts";
import { verifyConsistency, verifyInclusion } from "./merkle.ts";

/** Options of a disclosure to the public: verifiable shows who signed, how and when (withheld content only); public shows all. */
export interface DiscloseOptions { level?: "verifiable" | "public"; label?: string; checkable?: string[] }

export interface Identity { entityRef: string; name: string; keyId: string; privateKey: string; profileRef?: string }
export type Obj = { [key: string]: Json };
export type Item = { kind: "object" | "record" | "proof"; data: Obj };

export class ActMarkError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) { super(message); this.status = status; this.code = code; }
}

export interface ClientOptions { apiKey?: string; timeoutMs?: number; fetch?: typeof fetch }

export class Client {
  readonly baseUrl: string;
  private apiKey?: string;
  private timeoutMs: number;
  private fetchImpl: typeof fetch;

  constructor(baseUrl: string, opts: ClientOptions = {}) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.apiKey = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? 30_000;
    this.fetchImpl = opts.fetch ?? fetch;
  }

  /** Any call to /v1. Errors come back as ActMarkError with the node's status, code and message. */
  async request<T = any>(method: string, path: string, body?: unknown, query?: Record<string, string | number | undefined>): Promise<T> {
    const url = new URL(this.baseUrl + "/v1" + path);
    for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined) url.searchParams.set(k, String(v));
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["content-type"] = "application/json";
    if (this.apiKey) headers.authorization = "Bearer " + this.apiKey;
    let response: Response;
    try {
      response = await this.fetchImpl(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body),
                                             signal: AbortSignal.timeout(this.timeoutMs) });
    } catch (err) {
      throw new ActMarkError(0, "unreachable", `could not reach ${this.baseUrl}: ${(err as Error).message}`);
    }
    const data: any = await response.json().catch(() => null);
    if (!response.ok) throw new ActMarkError(response.status, data?.error?.code ?? "error", data?.error?.message ?? response.statusText);
    return data as T;
  }

  submit(items: Item[]) { return this.request("POST", "/submit", { items }); }
  protected sign(identity: Identity, target: Obj): Item {
    return { kind: "proof", data: buildSignature(target, identity.entityRef, identity.privateKey, { keyId: identity.keyId }) };
  }
  protected disclosure(identity: Identity, ref: string, audience: "public" | string[], targetType: string, opts: DiscloseOptions = {}): Obj {
    const payload: Obj = { audience: audience === "public" ? "public" : [...new Set(audience)].sort() };
    if (opts.level) payload.level = opts.level;
    if (opts.label) payload.label = opts.label;   // how long a log accepts is its policy
    const hashes = [...new Set((opts.checkable ?? []).map((h) => (h.startsWith("sha256:") ? h : "sha256:" + h)))].sort();
    if (hashes.length) payload.checkable = hashes;
    return buildRecord("disclosed", targetType, ref, identity.entityRef, { payload, nonce: true });
  }
  protected async publish(identity: Identity, obj: Obj, audience?: "public" | string[]): Promise<string> {
    const ref = refOf(obj);
    const items: Item[] = [{ kind: "object", data: obj }, this.sign(identity, obj)];
    if (audience !== undefined) {
      const record = this.disclosure(identity, ref, audience, obj.object_type as string);
      items.push({ kind: "record", data: record }, this.sign(identity, record));
    }
    await this.submit(items);
    return ref;
  }

  /** Make a key pair here and register the entity; the name goes in a profile (public unless profileAudience is null). */
  async register(name: string, opts: { entityType?: string; profileAudience?: "public" | string[] | null } = {}): Promise<Identity> {
    const { privateKey, publicKey } = generateKeypair();
    const entity = buildEntity(publicKey, { entityType: opts.entityType });
    const identity: Identity = { entityRef: refOf(entity), name, keyId: "key-1", privateKey };
    const profile = buildProfile(identity.entityRef, name, { nonce: true });
    const items: Item[] = [{ kind: "object", data: entity }, this.sign(identity, entity), { kind: "object", data: profile }, this.sign(identity, profile)];
    const audience = opts.profileAudience === undefined ? "public" : opts.profileAudience;
    if (audience !== null) {
      const record = this.disclosure(identity, refOf(profile), audience, "profile");
      items.push({ kind: "record", data: record }, this.sign(identity, record));
    }
    await this.submit(items);
    identity.profileRef = refOf(profile);
    return identity;
  }

  /** Sign and submit a fact. Private to its issuer unless an audience is given. */
  async attest(identity: Identity, text: string, value: Json = true, opts: { audience?: "public" | string[]; metadata?: Obj } = {}) {
    const fact = buildFact(identity.entityRef, text, value, { nonce: true, metadata: opts.metadata });
    return { id: await this.publish(identity, fact, opts.audience), object: fact };
  }

  /** Register that content exists now without sending it; only its digest leaves this process. */
  seal(identity: Identity, content: Json | Uint8Array, sealedType: string, opts: { about?: Obj; audience?: "public" | string[] } = {}) {
    return this.publish(identity, buildSealed(identity.entityRef, digestOf(content), sealedType, { about: opts.about, nonce: true }), opts.audience);
  }

  async disclose(identity: Identity, ref: string, audience: "public" | string[], targetType = "claim", opts: DiscloseOptions = {}) {
    const record = this.disclosure(identity, ref, audience, targetType, opts);
    await this.submit([{ kind: "record", data: record }, this.sign(identity, record)]);
    return refOf(record);
  }
  // ---- versions: nothing signed is withdrawn or overwritten; versions are only appended ------
  /** Append a new version of one of this identity's claims. ``ref`` must be the latest version; the earlier ones
   *  stay as they are. (Plain claims.) */
  async revise(identity: Identity, ref: string, text: string, value: Json = true, opts: { audience?: "public" | string[]; metadata?: Obj } = {}) {
    const fact = buildFact(identity.entityRef, text, value, { nonce: true, metadata: opts.metadata,
                                                            references: [{ relation_type: "supersedes", target_ref: ref }] });
    return { id: await this.publish(identity, fact, opts.audience), object: fact, follows: ref };
  }
  /** Every version of the object, oldest first: {version, ref (null if not yours to see), added_at, level, latest, this}. */
  async versions(ref: string) { return (await this.request("GET", `/objects/${ref}/versions`)).versions; }

  // ---- reading ---------------------------------------------------------------------
  info() { return this.request("GET", "/info"); }
  get(ref: string) { return this.request("GET", `/objects/${ref}`); }
  state(ref: string) { return this.request("GET", `/objects/${ref}/state`); }
  bundle(ref: string) { return this.request("GET", `/objects/${ref}/bundle`); }
  verify(ref: string) { return this.request("POST", "/verify", { ref }); }
  checkpoint() { return this.request("GET", "/log/checkpoint"); }
  inclusionProof(ref: string) { return this.request("GET", `/log/proof/${ref}`); }

  /** Is the item in the log under the latest checkpoint? Checked here, not taken on trust. */
  async isLogged(ref: string): Promise<boolean> {
    return verifyInclusion(await this.inclusionProof(ref));
  }

  /** Is the node's log now an extension of a checkpoint saved earlier? Keep the returned checkpoint for next time. */
  async logExtends(earlier: { checkpoint_ref: string; tree_size: number; root_hash: string }) {
    const now = await this.checkpoint();
    if (!now?.checkpoint_ref || !earlier?.checkpoint_ref) return { extends: null, reason: "no checkpoint to compare", checkpoint: now };
    if (now.tree_size < earlier.tree_size) return { extends: false, reason: "the log is shorter than it was", checkpoint: now };
    const proof = await this.request("GET", "/log/consistency", undefined, { first: earlier.tree_size, second: now.tree_size });
    const ok = verifyConsistency(earlier.tree_size, now.tree_size, earlier.root_hash, now.root_hash, proof.path);
    return { extends: ok, reason: ok ? "ok" : "the earlier checkpoint is not a prefix of the current log", checkpoint: now };
  }
}
