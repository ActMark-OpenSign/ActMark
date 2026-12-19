// The log: RFC 6962 hashing over item identifiers; inclusion and consistency proofs (RFC 9162).
import { createHash } from "node:crypto";

const sha = (...parts: Buffer[]) => createHash("sha256").update(Buffer.concat(parts)).digest();
export const leafHash = (ref: string): Buffer => sha(Buffer.from([0]), Buffer.from(ref.slice(7), "hex"));
const nodeHash = (l: Buffer, r: Buffer) => sha(Buffer.from([1]), l, r);
const digest = (ref: string) => Buffer.from(ref.startsWith("sha256:") ? ref.slice(7) : ref, "hex");
// Exact arithmetic over the protocol's safe integers: JavaScript's bit operators work on signed 32-bit numbers and
// would break past 2^31 items.
const odd = (n: number) => n % 2 === 1;
const half = (n: number) => Math.floor(n / 2);
const powerOfTwo = (n: number) => { while (n > 1 && n % 2 === 0) n /= 2; return n === 1; };
const sizes = (...ns: number[]) => ns.every((n) => Number.isSafeInteger(n));

export function rootFromPath(leaf: Buffer, index: number, size: number, path: Buffer[]): Buffer | null {
  if (!sizes(index, size) || index < 0 || index >= size) return null;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of path) {
    if (sn === 0) return null;
    if (odd(fn) || fn === sn) {
      r = nodeHash(p, r);
      if (!odd(fn)) while (fn && !odd(fn)) { fn = half(fn); sn = half(sn); }
    } else r = nodeHash(r, p);
    fn = half(fn); sn = half(sn);
  }
  return sn === 0 ? r : null;
}

/** Check an inclusion proof as /v1/log/proof/{ref} returns it: the item sits at that place under that root. */
export function verifyInclusion(proof: { id: string; included: boolean; index: number; tree_size: number; root_hash: string; path: string[] }): boolean {
  if (!proof.included) return false;
  const got = rootFromPath(leafHash(proof.id), proof.index, proof.tree_size, proof.path.map((h) => Buffer.from(h, "hex")));
  return got !== null && got.equals(digest(proof.root_hash));
}

/** Check that a log of `second` items extends a log of `first` items, given both roots and the proof. */
export function verifyConsistency(first: number, second: number, firstRoot: string | Buffer, secondRoot: string | Buffer, proof: (string | Buffer)[]): boolean {
  const a = typeof firstRoot === "string" ? digest(firstRoot) : firstRoot;
  const b = typeof secondRoot === "string" ? digest(secondRoot) : secondRoot;
  const nodes = proof.map((p) => (typeof p === "string" ? Buffer.from(p, "hex") : p));
  if (!sizes(first, second) || !(first > 0 && first <= second)) return false;
  if (first === second) return nodes.length === 0 && a.equals(b);
  const path = powerOfTwo(first) ? [a, ...nodes] : [...nodes];
  if (path.length === 0) return false;
  let fn = first - 1, sn = second - 1;
  while (odd(fn)) { fn = half(fn); sn = half(sn); }
  let fr = path[0], sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (odd(fn) || fn === sn) {
      fr = nodeHash(c, fr); sr = nodeHash(c, sr);
      if (!odd(fn)) while (fn && !odd(fn)) { fn = half(fn); sn = half(sn); }
    } else sr = nodeHash(sr, c);
    fn = half(fn); sn = half(sn);
  }
  return sn === 0 && fr.equals(a) && sr.equals(b);
}
