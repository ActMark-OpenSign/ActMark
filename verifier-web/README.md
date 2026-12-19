# Verification page

A static page that verifies an ActMark proof package in the browser, with the same Python verifier as
`actmark verify` (running in Pyodide). Nothing the user selects is uploaded; the page loads only files from its
own folder.

```bash
python verifier-web/build.py --out verifier-web/dist      # fetches Pyodide and the packages, checks every hash
python -m http.server -d verifier-web/dist 8000            # or any static web server
```

Open `http://localhost:8000/`, choose a proof package, optionally the original file. To open a public record on a
log directly: `http://localhost:8000/#log=<log URL>&id=<record id>` (the log must allow cross-origin GETs; the
reference node does).

What it checks: integrity, signatures with the keys valid at that point, inclusion and order under the log's
signed checkpoints, consistency between checkpoints, and the time anchors themselves (RFC 3161 tokens and
OpenTimestamps proofs are parsed and checked in the browser). The page trusts no time source and no log operator by default and says
so: a time proof shows that the signature (or only the content) existed no later than a time, and with nothing
trusted the signing time and the key's authorization are reported as insufficient, not as passed.

Supply chain: the Pyodide core is pinned by SHA-256; Pyodide packages are checked against Pyodide's lock file;
three pure-Python wheels (asn1crypto, opentimestamps, python-bitcoinlib) are pinned by SHA-256; the `actmark` wheel
is built from this checkout and its hash written to `engine/manifest.json`, which the page checks before loading
each wheel. The page sets a Content Security Policy that allows scripts only from its own origin.

`test_engine.mjs` runs the page's engine in Node, with the Python code taken verbatim from `verify.js`:

```bash
node verifier-web/test_engine.mjs verifier-web/dist proof.json true tampered.json false
```

Licences: the built folder contains Pyodide (MPL-2.0) and unmodified wheels of opentimestamps and python-bitcoinlib
(LGPL-3.0 or later), each with its own licence text; see `NOTICE`. Serving the folder distributes them, so keep the
wheels unmodified and their licence files in place.
