// What a user of the npm package gets: pack it, install the tarball into an empty project with no
// network, then import it, sign, and verify a check vector. Run before every release: npm run pack-check.
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const here = resolve(import.meta.dirname);
const work = mkdtempSync(join(tmpdir(), "actmark-pack-"));
try {
  const out = execFileSync("npm", ["pack", "--json", "--pack-destination", work], { cwd: here, encoding: "utf8" });
  const tarball = join(work, JSON.parse(out.slice(out.indexOf("[")))[0].filename);
  const app = join(work, "app");
  execFileSync("mkdir", ["-p", app]);
  writeFileSync(join(app, "package.json"), JSON.stringify({ name: "app", private: true, type: "module" }));
  execFileSync("npm", ["install", "--offline", "--no-audit", "--no-fund", tarball], { cwd: app, stdio: "inherit" });
  const vectors = resolve(here, "../conformance/vectors/checks.json");
  writeFileSync(join(app, "check.mjs"), `
import { readFileSync } from "node:fs";
import { generateKeypair, buildEntity, buildSignature, verifyRef, refOf, checkBundleText } from "@actmark/sdk";
const { privateKey, publicKey } = generateKeypair();
const entity = buildEntity(publicKey);
const sig = buildSignature(entity, refOf(entity), privateKey);
if (!verifyRef(publicKey, refOf(entity), sig.proof_value, "Ed25519")) throw new Error("signature does not verify");
const c = JSON.parse(readFileSync(${JSON.stringify(vectors)}, "utf8")).cases[0];
const report = checkBundleText(JSON.stringify(c.bundle));
if (report.verdict !== c.expect.verdict) throw new Error("verdict " + report.verdict + " != " + c.expect.verdict);
console.log(JSON.stringify({ imported: true, signed: true, verdict: report.verdict }));
`);
  process.stdout.write(execFileSync("node", ["check.mjs"], { cwd: app, encoding: "utf8" }));
  const listed = JSON.parse(out.slice(out.indexOf("[")))[0].files.map((f) => f.path);
  if (listed.some((p) => p.startsWith("src/") || p.startsWith("test/"))) throw new Error("sources shipped: " + listed);
} finally {
  rmSync(work, { recursive: true, force: true });
}
