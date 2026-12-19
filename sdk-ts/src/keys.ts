// Ed25519 keys as ActMark writes them: base64 of the raw 32-byte keys. Signatures cover "ACTMARK-SIG-V1\n" + ref.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";

const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const DOMAIN = "ACTMARK-SIG-V1\n";

export function generateKeypair(): { privateKey: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = (k: Buffer, prefix: Buffer) => k.subarray(prefix.length).toString("base64");
  return { privateKey: raw(privateKey.export({ format: "der", type: "pkcs8" }), PKCS8),
           publicKey: raw(publicKey.export({ format: "der", type: "spki" }), SPKI) };
}

const privateKeyObject = (b64: string) => {
  const raw = Buffer.from(b64, "base64");
  if (raw.length !== 32) throw new Error("an Ed25519 private key is 32 bytes");
  return createPrivateKey({ key: Buffer.concat([PKCS8, raw]), format: "der", type: "pkcs8" });
};

export function publicKeyOf(privateKey: string): string {
  return createPublicKey(privateKeyObject(privateKey)).export({ format: "der", type: "spki" }).subarray(SPKI.length).toString("base64");
}

export function signRef(privateKey: string, targetRef: string): string {
  return sign(null, Buffer.from(DOMAIN + targetRef, "ascii"), privateKeyObject(privateKey)).toString("base64");
}

export function verifyRef(publicKey: string, targetRef: string, signature: string, algorithm = "Ed25519"): boolean {
  if (algorithm === "ES256") return es256Verify(publicKey, Buffer.from(DOMAIN + targetRef, "ascii"), Buffer.from(signature, "base64"));
  if (algorithm !== "Ed25519") return false;
  try {
    const raw = Buffer.from(publicKey, "base64");
    if (raw.length !== 32) return false;
    const key = createPublicKey({ key: Buffer.concat([SPKI, raw]), format: "der", type: "spki" });
    return verify(null, Buffer.from(DOMAIN + targetRef, "ascii"), key, Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

// ES256: P-256 public keys as base64 SPKI DER, DER-encoded ECDSA-SHA256 signatures.
function es256Verify(publicKey: string, message: Buffer, signature: Buffer): boolean {
  try {
    const key = createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" });
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return false;
    return verify("sha256", message, { key, dsaEncoding: "der" }, signature);
  } catch {
    return false;
  }
}

/** The challenge a page passes to navigator.credentials.get() to sign `targetRef`. */
export function webauthnChallenge(targetRef: string): string {
  return Buffer.from(DOMAIN + targetRef, "ascii").toString("base64url");
}

/** Check a WebAuthn assertion (a `webauthn` proof) over `targetRef` with an ES256 key. */
export function checkWebauthn(publicKey: string, algorithm: string, targetRef: string, proof: any):
    { valid: boolean; reason: string; userVerified?: boolean; origin?: string | null } {
  if (algorithm !== "ES256") return { valid: false, reason: `unsupported algorithm ${algorithm} for a webauthn proof` };
  let authData: Buffer, clientBytes: Buffer, client: any;
  try {
    authData = Buffer.from(proof.authenticator_data, "base64");
    clientBytes = Buffer.from(proof.client_data_json, "base64");
    client = JSON.parse(clientBytes.toString("utf8"));
  } catch {
    return { valid: false, reason: "webauthn data is not readable" };
  }
  if (!client || typeof client !== "object" || authData.length < 37) return { valid: false, reason: "webauthn data is not readable" };
  const flags = authData[32];
  const facts = { userVerified: (flags & 0x04) !== 0, origin: typeof client.origin === "string" ? client.origin : null };
  if (client.type !== "webauthn.get") return { valid: false, reason: "client data is not a webauthn assertion", ...facts };
  if (client.challenge !== webauthnChallenge(targetRef)) return { valid: false, reason: "the webauthn challenge is not this target", ...facts };
  if (!(flags & 0x01)) return { valid: false, reason: "the authenticator did not report the user as present", ...facts };
  const message = Buffer.concat([authData, createHash("sha256").update(clientBytes).digest()]);
  if (!es256Verify(publicKey, message, Buffer.from(proof.proof_value, "base64"))) return { valid: false, reason: "signature does not verify", ...facts };
  return { valid: true, reason: "ok", ...facts };
}
