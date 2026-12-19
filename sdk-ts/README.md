# ActMark SDK for TypeScript

No runtime dependencies. The npm package is compiled JavaScript with type declarations; from a checkout, Node 22.18
or later runs the `.ts` files directly (built-in type stripping).

```ts
import { Client, checkBundle } from "@actmark/sdk";   // or "./src/index.ts" from a checkout

const actmark = new Client("http://127.0.0.1:8700", { apiKey: process.env.ACTMARK_API_KEY });   // a log node and its token
const me = await actmark.register("Acme Forecasts");                 // key pair made here; only the public key is sent
const claim = await actmark.attest(me, "parcel 7 delivered", true, { audience: "public" });
const report = checkBundle(await new Client("http://127.0.0.1:8700").bundle(claim.id));   // checked here, offline
await actmark.isLogged(claim.id);                                    // inclusion proof, checked here
```

Keep `me` (it holds the private key) as you would a password.

| Module | What it does |
|---|---|
| `canonical.ts` | canonical JSON, identifiers, digests of withheld content |
| `keys.ts` | Ed25519 keys and signatures in ActMark's format |
| `build.ts` | entities, profiles, facts, sealed registrations, records, signatures, byte-for-byte as the Python reference builds them |
| `merkle.ts` | inclusion and consistency proofs of the log |
| `verify.ts` | bundle check (integrity, authorship by current keys, disclosure, the log: inclusion, order, consistency), `checkRevealed` |
| `client.ts` | HTTP client for a log node: register, attest, seal, disclose, revise, read, log proofs |

What it does not do: time-anchor checks (OpenTimestamps, RFC 3161), version chains and co-signers are in the Python
reference implementation; `checkBundle` reports them as `unsupported` in `checks`, and its `verdict` is never
`passed` where the reference's would not be. `checkBundle(bundle, extension)` lets software with its own record types add their rules.
In the browser, Node's `crypto` module is not available; a browser build would use Web Crypto (Ed25519 is in current browsers).

Tests: `npm test` (offline; set `ACTMARK_URL` to also run against a node), `node verify-vectors.ts`.

The package ships compiled JavaScript with type declarations (`npm run build`, run by `npm pack`); the sources run
directly on Node 22.18 or later. `npm run pack-check` packs it, installs the tarball into an empty project with no
network, and imports, signs and verifies from it: run it before every release. Bundles given as text go through
`checkBundleText`, which parses strictly (a duplicated key is refused).
