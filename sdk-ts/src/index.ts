export { canonicalize, refOf, digestOf, isRef, parseStrict, CanonicalizationError, type Json } from "./canonical.ts";
export { generateKeypair, publicKeyOf, signRef, verifyRef, checkWebauthn, webauthnChallenge } from "./keys.ts";
export { buildObject, buildEntity, buildProfile, buildFact, buildSealed, buildRecord, buildSignature, nowUtc, newNonce } from "./build.ts";
export { leafHash, rootFromPath, verifyInclusion, verifyConsistency } from "./merkle.ts";
export { checkBundle, checkBundleText, checkRevealed, type BundleCheck, type Extension } from "./verify.ts";
export { Client, ActMarkError, type Identity, type ClientOptions, type DiscloseOptions, type Obj, type Item } from "./client.ts";
