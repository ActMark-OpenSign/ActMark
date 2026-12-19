// Runs the page's verification engine in Node, exactly as the page loads it: the built engine/ folder, the wheels
// checked against the manifest, and the Python code taken verbatim from verify.js. Then verifies bundles.
//
//   node verifier-web/test_engine.mjs DIST BUNDLE.json [EXPECT_OK=true|false] ...
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";

const [dist, ...rest] = process.argv.slice(2);
const engine = path.resolve(dist, "engine") + "/";
const require = createRequire(import.meta.url);
const { loadPyodide } = require(engine + "pyodide.js");
const manifest = JSON.parse(readFileSync(engine + "manifest.json", "utf8"));

const py = await loadPyodide({ indexURL: engine });
await py.loadPackage(manifest.packages, { messageCallback: () => {} });
for (const w of [...manifest.wheels, { file: manifest.actmark_wheel, sha256: manifest.actmark_wheel_sha256 }]) {
  const data = readFileSync(engine + w.file);
  if (createHash("sha256").update(data).digest("hex") !== w.sha256) throw new Error(`${w.file} does not match the manifest`);
  py.unpackArchive(new Uint8Array(data).buffer, "wheel");
}
const page = readFileSync(path.resolve(dist, "verify.js"), "utf8");
const code = /py\.runPython\(`([\s\S]*?)`\);/.exec(page)[1];
py.runPython(code);

let failed = 0;
for (let i = 0; i < rest.length; i += 2) {
  const [file, expect] = [rest[i], rest[i + 1] !== "false"];
  const report = JSON.parse(py.globals.get("run_verify")(readFileSync(file, "utf8")));
  const stamps = (report.timestamps || []).map((t) => `${t.provider}:${t.status}${t.checked_locally ? "(local)" : ""}`);
  const good = report.ok === expect;
  failed += good ? 0 : 1;
  console.log(`${good ? "ok" : "FAIL"} ${path.basename(file)} ok=${report.ok} anchors=[${stamps.join(",")}] order=${report.order_verified} problems=${JSON.stringify(report.problems)}`);
}
process.exit(failed ? 1 : 0);
