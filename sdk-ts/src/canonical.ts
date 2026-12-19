// Canonical JSON (RFC 8785, restricted as ActMark uses it) and content identifiers.
import { createHash } from "node:crypto";

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export class CanonicalizationError extends Error {}

export function canonicalize(value: Json): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new CanonicalizationError("floating point numbers are not allowed; use decimal strings");
    if (Math.abs(value) > Number.MAX_SAFE_INTEGER) throw new CanonicalizationError("integer outside the safe range");
    return String(value);
  }
  if (typeof value === "string") {
    if (!value.isWellFormed()) throw new CanonicalizationError("string contains a lone surrogate");
    if (value.normalize("NFC") !== value) throw new CanonicalizationError("string is not in Unicode NFC form");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  if (typeof value !== "object") throw new CanonicalizationError(`unsupported value of type ${typeof value}`);
  // Default string comparison in ECMAScript is by UTF-16 code unit, as RFC 8785 requires.
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => canonicalize(k) + ":" + canonicalize((value as Record<string, Json>)[k])).join(",") + "}";
}

export const sha256Hex = (data: string | Uint8Array): string => createHash("sha256").update(data).digest("hex");

/** The identifier of a JSON value: sha256 of its canonical form. */
export function refOf(value: Json): string {
  return "sha256:" + sha256Hex(Buffer.from(canonicalize(value), "utf8"));
}

/** Identifier of content kept outside ActMark: bytes as they are, text as UTF-8, anything else as canonical JSON. */
export function digestOf(content: Json | Uint8Array): string {
  if (content instanceof Uint8Array) return "sha256:" + sha256Hex(content);
  if (typeof content === "string") return "sha256:" + sha256Hex(Buffer.from(content, "utf8"));
  return refOf(content);
}

export const isRef = (value: unknown): value is string => typeof value === "string" && /^sha256:[0-9a-f]{64}$/.test(value);

/** Parse JSON text strictly, as the reference does (protocol §1): a duplicated key, a number that is not a whole
 * number within ±(2^53 − 1), or anything after the value is refused, not silently resolved. */
export function parseStrict(text: string): Json {
  let i = 0;
  const fail = (why: string): never => { throw new CanonicalizationError(`${why} at position ${i}`); };
  const ws = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  const value = (): Json => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const out: Record<string, Json> = {};
      ws();
      if (text[i] === "}") { i++; return out; }
      for (;;) {
        ws();
        if (text[i] !== '"') fail("expected a key");
        const key = str();
        if (Object.prototype.hasOwnProperty.call(out, key)) fail(`duplicate key ${JSON.stringify(key)}`);
        ws();
        if (text[i++] !== ":") fail("expected ':'");
        // defined, not assigned: a key "__proto__" is data here, never the object's prototype
        Object.defineProperty(out, key, { value: value(), enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return out; }
        fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i++;
      const out: Json[] = [];
      ws();
      if (text[i] === "]") { i++; return out; }
      for (;;) {
        out.push(value());
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return out; }
        fail("expected ',' or ']'");
      }
    }
    if (c === '"') return str();
    for (const [word, v] of [["true", true], ["false", false], ["null", null]] as const) {
      if (text.startsWith(word, i)) { i += word.length; return v; }
    }
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(text.slice(i));
    if (!m) fail("unexpected character");
    if (m![2] || m![3]) fail("a number that is not a whole number");
    const n = Number(m![0]);
    if (!Number.isSafeInteger(n)) fail("a whole number beyond ±(2^53 − 1)");
    i += m![0].length;
    return n;
  };
  const str = (): string => {
    const start = i;
    i++;
    while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    if (i >= text.length) fail("an unterminated string");
    i++;
    return JSON.parse(text.slice(start, i));
  };
  const out = value();
  ws();
  if (i !== text.length) fail("something after the value");
  return out;
}
