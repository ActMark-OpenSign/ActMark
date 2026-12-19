// Strict parsing of text input: the TypeScript entry refuses what the reference refuses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseStrict, checkBundleText, CanonicalizationError } from "../src/index.ts";

test("a duplicated key, a fraction and trailing text are refused", () => {
  for (const bad of ['{"a": 1, "a": 2}', '{"a": 1.5}', '{"a": 1e3}', '{"a": 1} x', '{"a": 9007199254740992}'])
    assert.throws(() => parseStrict(bad), CanonicalizationError, bad);
  assert.deepEqual(parseStrict(' {"a": [1, -2, "x\\"y", true, null], "b": {}} '), { a: [1, -2, 'x"y', true, null], b: {} });
  const proto = parseStrict('{"__proto__": {"polluted": true}}') as any;
  assert.equal(({} as any).polluted, undefined);
  assert.deepEqual(Object.keys(proto), ["__proto__"]);
});

test("a bundle given as text is parsed strictly before it is checked", () => {
  const cases = JSON.parse(readFileSync(new URL("../../conformance/vectors/checks.json", import.meta.url), "utf8")).cases;
  const text = JSON.stringify(cases[0].bundle);
  assert.equal(checkBundleText(text).verdict, cases[0].expect.verdict);
  assert.throws(() => checkBundleText(text.slice(0, -1) + ', "subject": "x"}'), /duplicate key/);
});
