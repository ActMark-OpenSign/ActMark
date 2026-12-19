// Verification page: runs actmark.core.verify_bundle (Python, through Pyodide) on a proof package, in the browser.
// Everything shown comes from the verifier's report. Text from the package is inserted as text, never as markup.
"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  let engine = null;          // a promise of the Pyodide instance, once loading started
  let lastBundle = null;      // the package last verified, for the original-file check
  let lastText = null;        // its text, to verify again as it was chosen

  const el = (tag, text, attrs = {}) => {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    return node;
  };
  const mb = (n) => (n / 1048576).toFixed(1);

  // The files may be briefly unreachable (a server restarting answers 502 for a few seconds): wait and ask again
  // rather than fail for good.
  const pause = (n) => new Promise((r) => setTimeout(r, Math.min(8000, 500 * 2 ** n)));
  async function reachable(url, tries = 8) {
    for (let n = 0; ; n++) {
      try {
        const res = await fetch(url, { cache: "no-cache" });
        if (res.ok) return await res.json();
      } catch (_) { /* not reachable yet */ }
      if (n + 1 >= tries) throw new Error("its files can not be reached right now");
      await pause(n);
    }
  }
  async function pyodideLoaded(base, tries = 4) {
    // the page's own <script> tag may have failed during an outage; add it again until it runs
    for (let n = 0; typeof loadPyodide !== "function"; n++) {
      if (n >= tries) throw new Error("its files can not be reached right now");
      await new Promise((done) => {
        const s = document.createElement("script");
        s.src = base + "pyodide.js?try=" + n;
        s.onload = s.onerror = () => { s.remove(); done(); };
        document.head.appendChild(s);
      });
      if (typeof loadPyodide !== "function") await pause(n);
    }
  }
  function loadEngine() {
    if (engine) return engine;
    engine = (async () => {
      const base = new URL("engine/", location.href).href;
      const manifest = await reachable(base + "manifest.json");
      await pyodideLoaded(base);
      const bar = $("progress");
      bar.hidden = false;
      $("engine").textContent = `Loading the verifier (${mb(manifest.total_bytes)} MB)…`;
      let got = 0;
      const real = window.fetch;
      window.fetch = async (input, init) => {   // count bytes fetched from engine/, for the progress bar
        const resp = await real(input, init);
        // a string, a URL or a Request (Pyodide passes a URL); progress is a nicety: on anything odd, the plain response
        let url = "";
        try { url = typeof input === "string" ? input : input instanceof URL ? input.href : String(input?.url ?? input ?? ""); } catch { return resp; }
        if (!resp.body || !url.startsWith(base)) return resp;
        const reader = resp.body.getReader();
        const body = new ReadableStream({
          async pull(ctrl) {
            const { done, value } = await reader.read();
            if (done) { ctrl.close(); return; }
            got += value.byteLength;
            bar.value = Math.min(99, Math.round(got * 100 / manifest.total_bytes));
            ctrl.enqueue(value);
          },
          cancel(reason) { reader.cancel(reason); },
        });
        return new Response(body, { status: resp.status, statusText: resp.statusText, headers: resp.headers });
      };
      try {
        const py = await loadPyodide({ indexURL: base });
        await py.loadPackage(manifest.packages, { messageCallback: () => {} });
        const wheels = [...(manifest.wheels || []), { file: manifest.actmark_wheel, sha256: manifest.actmark_wheel_sha256 }];
        for (const w of wheels) {   // every wheel is checked against the manifest before it is installed
          const data = new Uint8Array(await (await fetch(base + w.file)).arrayBuffer());
          const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", data)), (b) => b.toString(16).padStart(2, "0")).join("");
          if (digest !== w.sha256) throw new Error(`${w.file} does not match the manifest`);
          py.unpackArchive(data.buffer, "wheel");
        }
        py.runPython(`
import sys
try:
    import Cryptodome  # noqa: F401
except ImportError:   # opentimestamps imports pycryptodomex; Pyodide ships the same library as pycryptodome
    import Crypto, Crypto.Hash, Crypto.Hash.keccak
    sys.modules.update({"Cryptodome": Crypto, "Cryptodome.Hash": Crypto.Hash, "Cryptodome.Hash.keccak": Crypto.Hash.keccak})
import json
from actmark import __version__
from actmark.core import verify_bundle
from actmark.core.canonical import parse_strict
from actmark.timestamp.check import check_attestation

def run_verify(text):
    # the text as chosen, parsed strictly: a duplicated key is refused, not merged
    return json.dumps(verify_bundle(parse_strict(text), attestation_checker=check_attestation), ensure_ascii=False)
`);
        $("engine").textContent = `Verifier ready: actmark ${py.globals.get("__version__")}, running in this browser.`;
        bar.value = 100;
        return py;
      } finally {
        window.fetch = real;
      }
    })();
    engine.catch((err) => { engine = null; $("engine").textContent = "The verifier could not load: " + (err && err.message || err) + ". Press Verify, or reload the page, to try again."; });
    return engine;
  }

  function row(table, name, value, mono = false) {
    const tr = el("tr");
    tr.append(el("th", name));
    const td = el("td");
    if (value instanceof Node) td.append(value); else td.append(el(mono ? "code" : "span", value ?? "—"));
    tr.append(td);
    table.append(tr);
  }

  function anchors(report) {
    const list = el("div");
    const seen = new Set();
    for (const t of report.timestamps || []) {
      const key = t.proof_id;
      if (seen.has(key)) continue;
      seen.add(key);
      const d = t.detail || {};
      const when = d.time || "";
      const by = d.tsa || (d.bitcoin_block_height ? `Bitcoin block ${d.bitcoin_block_height}` : "");
      const warn = d.warning ? ` [${d.warning}]` : "";
      const line = `${t.provider}: ${t.status}${when ? ", " + when : ""}${by ? " — " + by : ""}${warn}` +
                   (t.checked_locally ? " (checked here)" : t.check_note ? ` (${t.check_note})` : " (as stated in the package)");
      list.append(el("div", line));
    }
    return seen.size ? list : el("span", "none");
  }

  function render(report) {
    const verdict = $("verdict");
    const out = $("result");
    out.replaceChildren();
    // The verdict sums up the decisive questions; each is shown below with its own answer (passed, failed,
    // insufficient, unsupported). "Verified" only when every one of them holds.
    const v = report.verdict || (report.ok ? "insufficient" : "failed");
    verdict.className = v === "passed" ? "ok" : v === "failed" ? "bad" : "partial";
    verdict.textContent = v === "passed" ? "Verified: every decisive check holds"
      : v === "failed" ? "Not verified"
      : "Partly established: see what holds and what is missing below";
    if ((report.summary || []).length) {
      const ul = el("ul", null, { class: "summary" });
      for (const line of report.summary) ul.append(el("li", line));
      out.append(ul);
    }
    const NAMES = { integrity: "Content intact", signature: "Signature", key_authorization: "Key not revoked when it signed",
                    order: "Place in the log", time: "Signature existed no later than", bundle: "Nothing in the package is wrong",
                    latest_version: "Latest version", independent_comparison: "Compared with a copy kept by someone else",
                    published_history: "Matches the log operator's published record", co_signers: "Co-signers" };
    const checks = el("table", null, { class: "checks" });
    for (const [name, c] of Object.entries(report.checks || {})) {
      const r = el("tr");
      // an "insufficient" answer says what is missing and how to supply it
      const more = c.missing ? ` Missing: ${c.missing}. To supply it: ${c.remedy}.` : "";
      r.append(el("th", NAMES[name] || name), el("td", c.status, { class: "status " + c.status }), el("td", c.why + more));
      checks.append(r);
    }
    if (checks.childNodes.length) out.append(checks);
    const before = ((report.checks || {}).co_signers || {}).signed_before_named || [];
    if (before.length) out.append(el("p", `${before.length === 1 ? "One entity" : before.length + " entities"} signed before being named as a signer. `
      + "A signature given before the naming is not agreement to the role: they become signers only by signing again. "
      + "Their signature is on the record, so it can not be made public without their agreement either.", { class: "relied" }));
    // Nothing is trusted by default; say what this verification relied on, so "insufficient" is read correctly.
    const relied = report.relied_on || {};
    const named = Object.entries(relied).filter(([, v]) => (v || []).length).map(([k, v]) => `${k}: ${v.length}`);
    out.append(el("p", named.length ? `Relied on, as you gave them: ${named.join(", ")}.`
      : "Relied on: nothing. This page trusts no time source and no log operator by default, so the signing time "
        + "and the key's authorization show as insufficient. To name the sources you rely on, use "
        + "`actmark verify --trust`.", { class: "relied" }));
    const table = el("table");
    row(table, "Record", report.subject, true);
    row(table, "Type", report.object_type);
    row(table, "Issuer", (report.issuer_name ? report.issuer_name + " · " : "") + (report.issuer_ref || "—"));
    row(table, "Content intact", report.integrity ? "yes" : "no");
    row(table, "Signed by the issuer", report.signed_by_issuer ? "yes" : "no");
    if (report.state) row(table, "Visibility", report.state.disclosure);
    row(table, "Time anchors", anchors(report));
    const logs = (report.log || []).map((l) => `${l.tree_size} items, operator ${l.issuer_ref.slice(0, 19)}…${l.covers_subject ? "" : " (does not cover the record)"}`);
    row(table, "Log checkpoints", logs.length ? logs.join("; ") : "none");
    row(table, "Order proven against the log", report.order_verified ? "yes" : "no");
    if (report.log_consistency && report.log_consistency !== "single") row(table, "Log only grew", report.log_consistency);
    out.append(table);
    if ((report.problems || []).length) {
      out.append(el("p", "Problems:"));
      const ul = el("ul", null, { class: "problems" });
      for (const p of report.problems) ul.append(el("li", p));
      out.append(ul);
    }
    if ((report.uninterpreted || []).length) {
      out.append(el("p", "This package carries types this verifier does not define, so nothing they say was taken into account: "
                         + report.uninterpreted.join(", ") + ". Ask whoever issued the package which software interprets them."));
    }
    if ((report.unchecked || []).length) {
      out.append(el("p", "Could not be checked with what the package contains: " + report.unchecked.join("; ")));
    }
    const details = el("details");
    details.append(el("summary", "Full report"), el("pre", JSON.stringify(report, null, 2)));
    out.append(details);
  }

  // Nothing from an earlier package survives a new attempt, whether it succeeds or fails, and only
  // the latest attempt may change the page: each one takes a number, and an answer that arrives for an older one is
  // dropped (a slow first record never overwrites a second one, found or not).
  let attempt = 0;
  const begin = () => ++attempt;
  const current = (n) => n === attempt;

  function forget(message) {
    lastBundle = null;
    lastText = null;
    $("verdict").className = "";
    $("verdict").textContent = "";
    $("result").replaceChildren(el("p", message));
  }

  async function verifyText(text, n = begin()) {
    forget("Verifying…");
    try {
      const py = await loadEngine();
      if (!current(n)) return;
      const report = JSON.parse(py.globals.get("run_verify")(text));   // strict parsing happens there
      lastBundle = JSON.parse(text);
      lastText = text;
      render(report);
      await checkOriginal(n);
    } catch (err) {
      if (!current(n)) return;
      $("verdict").className = "bad";
      $("verdict").textContent = "Could not verify";
      $("result").replaceChildren(el("p", String(err && err.message || err)));
    }
  }

  async function sha256Hex(buf) {
    return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  // Which objects in the package record a file fingerprint: the record itself (or its sealed registration) first,
  // anything else (another version, evidence revealed beside it) named by its id.
  function findHash(bundle, hex) {
    const want = "sha256:" + hex;
    const keys = new Set(["content_hash", "document_hash", "digest", "content_digest"]);
    const hits = [];
    const has = (node) => {
      if (node === null || typeof node !== "object") return false;
      if (Array.isArray(node)) return node.some(has);
      return Object.entries(node).some(([k, v]) => (v === want && keys.has(k)) || has(v));
    };
    for (const e of [...(bundle.items || []), ...(bundle.revealed || [])]) {
      if (e.kind === "object" && has(e.data)) hits.push(e.id || "");
    }
    // the record itself, or the registration of the withheld content that is the record
    const own = (id) => id === bundle.subject || (bundle.items || []).some((e) => e.id === id
      && e.data && e.data.object_type === "sealed" && e.data.content && e.data.content.digest === bundle.subject);
    return { own: hits.filter(own), other: hits.filter((id) => !own(id)) };
  }

  async function checkOriginal(n = attempt) {
    const file = $("original").files[0];
    if (!file || !lastBundle) return;
    const bundle = lastBundle;
    const hex = await sha256Hex(await file.arrayBuffer());
    if (!current(n) || bundle !== lastBundle) return;      // another package was chosen meanwhile
    const { own, other } = findHash(bundle, hex);
    const text = own.length ? `The original file matches the fingerprint of this record (sha256:${hex}).`
      : other.length ? `The original file does not match this record. It matches another object in the package: ${other.join(", ")} (sha256:${hex}).`
      : `The original file does not match any fingerprint in the package (sha256:${hex}).`;
    $("result").append(el("p", text, { class: own.length ? "" : "problems" }));
  }

  $("bundle").addEventListener("change", async () => {
    const file = $("bundle").files[0];
    if (!file) return;
    const n = begin();                       // the newest choice wins, even over a lookup still on its way
    forget("Reading…");
    const text = await file.text();
    if (current(n)) await verifyText(text, n);
  });
  $("original").addEventListener("change", () => { if (lastText) verifyText(lastText); });
  $("fetch").addEventListener("click", async () => {
    const base = $("log-url").value.trim().replace(/\/+$/, "");
    const id = $("record-id").value.trim().toLowerCase().replace(/^(?!sha256:)/, "sha256:");
    if (!/^https?:\/\/[^\s]+$/.test(base) || !/^sha256:[0-9a-f]{64}$/.test(id)) {
      begin();
      forget("");
      $("verdict").className = "bad";
      $("verdict").textContent = "Enter a log URL and a record id (sha256: followed by 64 hex digits).";
      return;
    }
    const n = begin();
    forget("Fetching…");
    loadEngine();
    try {
      const resp = await fetch(`${base}/v1/objects/${id}/bundle`, { credentials: "omit", referrerPolicy: "no-referrer" });
      if (!current(n)) return;
      if (!resp.ok) throw new Error(resp.status === 404 ? "No public record with this id on that log." : `The log answered ${resp.status}.`);
      const text = await resp.text();
      if (!current(n)) return;
      await verifyText(text, n);
    } catch (err) {
      if (!current(n)) return;
      forget("");
      $("verdict").className = "bad";
      $("verdict").textContent = String(err && err.message || err);
    }
  });
  // #log=<url>&id=<ref> opens a record directly
  const hash = new URLSearchParams(location.hash.slice(1));
  if (hash.get("log") && hash.get("id")) {
    $("log-url").value = hash.get("log");
    $("record-id").value = hash.get("id");
    $("fetch").click();
  }
})();
