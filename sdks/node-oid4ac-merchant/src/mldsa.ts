/**
 * ML-DSA-65 keys and compact JWS for OID4AC (RFC 9964, FIPS 204).
 *
 * OID4AC signs with one algorithm at every end: ML-DSA-65 (RFC 9964 for JOSE,
 * FIPS 204 for the algorithm). Wire contract:
 * - JWS header alg "ML-DSA-65"; a verifier accepts exactly this value.
 * - Public JWK {"kty":"AKP","alg":"ML-DSA-65","pub":<b64url 1952 bytes>}
 *   plus kid (and use in a JWKS). A private JWK adds "priv": b64url of the
 *   32-byte seed. The seed IS the private key; the expanded key is never
 *   stored.
 * - Signature: pure ML-DSA-65, EMPTY context, over
 *   ASCII(b64url(header) "." b64url(payload)); 3309 raw bytes. Signing is
 *   hedged; never assume determinism.
 * - Thumbprint (RFC 7638): {"alg","kty","pub"} in that order, SHA-256.
 * - RFC 9421 signatures carry alg="ml-dsa-65".
 * kty OKP (Ed25519) and EC (P-256) are refused wherever a key enters.
 *
 * Library: @noble/post-quantum 0.7.1 (pinned exactly):
 * ml_dsa65.keygen(seed32) -> { publicKey (1952), secretKey (4032) },
 * ml_dsa65.sign(msg, secretKey), ml_dsa65.verify(sig, msg, publicKey).
 * Both default to the empty context. verify throws on a public key of the
 * wrong length, so every call is wrapped. Test vector:
 * tests/vectors/mldsa65-rfc9964.json (RFC 9964 Appendix A).
 *
 * SHA-256 comes from node:crypto, so no second hash dependency is declared.
 */
import { createHash } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const ALG = "ML-DSA-65";
export const KTY = "AKP";
export const HTTP_SIG_ALG = "ml-dsa-65";
export const SEED_BYTES = 32;
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;

export interface AkpPublicJwk {
  kty: "AKP";
  alg: "ML-DSA-65";
  pub: string;
  kid?: string;
  use?: string;
}

export interface AkpPrivateJwk extends AkpPublicJwk {
  priv: string;
}

/** A signing key: the seed is what is stored; secretKey is derived per process. */
export interface MlDsaKeyPair {
  seed: Uint8Array;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  kid: string;
}

export class MlDsaKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MlDsaKeyError";
  }
}

const B64URL = /^[A-Za-z0-9_-]*$/;
const encoder = new TextEncoder();

function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict: unpadded url-safe alphabet only; anything else throws. */
export function b64urlDecode(value: string): Uint8Array {
  if (typeof value !== "string" || !B64URL.test(value) || value.length % 4 === 1) {
    throw new MlDsaKeyError("value is not unpadded base64url");
  }
  const bin = atob(
    value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4),
  );
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function thumbprintOfPub(pub: Uint8Array): string {
  const canonical = `{"alg":"${ALG}","kty":"${KTY}","pub":"${b64urlEncode(pub)}"}`;
  return b64urlEncode(sha256(encoder.encode(canonical)));
}

function refuseNonAkp(jwk: Record<string, unknown>): void {
  if (jwk["kty"] !== KTY) {
    throw new MlDsaKeyError(
      `JWK kty ${JSON.stringify(jwk["kty"])} is refused; OID4AC keys are kty=AKP alg=ML-DSA-65`,
    );
  }
  if (jwk["alg"] !== ALG) {
    throw new MlDsaKeyError(`AKP JWK alg ${JSON.stringify(jwk["alg"])} is refused; only ${ALG}`);
  }
}

function decodeMember(jwk: Record<string, unknown>, name: string, size: number): Uint8Array {
  const value = jwk[name];
  if (typeof value !== "string") throw new MlDsaKeyError(`AKP JWK member ${name} must be a string`);
  const raw = b64urlDecode(value);
  if (raw.length !== size) {
    throw new MlDsaKeyError(`AKP JWK member ${name} must decode to ${size} bytes; got ${raw.length}`);
  }
  return raw;
}

/** RFC 7638 thumbprint of an AKP JWK; refuses anything that is not ML-DSA-65. */
export function jwkThumbprint(jwk: unknown): string {
  if (!jwk || typeof jwk !== "object") throw new MlDsaKeyError("JWK must be an object");
  refuseNonAkp(jwk as Record<string, unknown>);
  return thumbprintOfPub(decodeMember(jwk as Record<string, unknown>, "pub", PUBLIC_KEY_BYTES));
}

/**
 * The public key bytes of an AKP JWK. Refuses OKP / EC, another alg, a pub of
 * the wrong length, and (unless allowPrivate) a JWK carrying priv.
 */
export function publicKeyFromJwk(jwk: unknown, opts: { allowPrivate?: boolean } = {}): Uint8Array {
  if (!jwk || typeof jwk !== "object") throw new MlDsaKeyError("JWK must be an object");
  const j = jwk as Record<string, unknown>;
  refuseNonAkp(j);
  if ("priv" in j && !opts.allowPrivate) {
    throw new MlDsaKeyError("AKP JWK carries priv; a public JWK must not hold the seed");
  }
  return decodeMember(j, "pub", PUBLIC_KEY_BYTES);
}

export function keyPairFromSeed(seed: Uint8Array, kid?: string): MlDsaKeyPair {
  if (!(seed instanceof Uint8Array) || seed.length !== SEED_BYTES) {
    throw new MlDsaKeyError(`ML-DSA-65 seed must be ${SEED_BYTES} bytes`);
  }
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return { seed: Uint8Array.from(seed), publicKey, secretKey, kid: kid ?? thumbprintOfPub(publicKey) };
}

export function generateKeyPair(kid?: string): MlDsaKeyPair {
  return keyPairFromSeed(crypto.getRandomValues(new Uint8Array(SEED_BYTES)), kid);
}

/** A private AKP JWK -> key pair. A pub that differs from the seed's is refused. */
export function keyPairFromPrivateJwk(jwk: unknown): MlDsaKeyPair {
  if (!jwk || typeof jwk !== "object") throw new MlDsaKeyError("JWK must be an object");
  const j = jwk as Record<string, unknown>;
  refuseNonAkp(j);
  const pair = keyPairFromSeed(
    decodeMember(j, "priv", SEED_BYTES),
    typeof j["kid"] === "string" ? j["kid"] : undefined,
  );
  if (b64urlEncode(pair.publicKey) !== j["pub"]) {
    throw new MlDsaKeyError("AKP JWK pub does not match the public key of its priv seed");
  }
  return pair;
}

export function publicJwk(pair: { publicKey: Uint8Array; kid?: string }, use?: string): AkpPublicJwk {
  const jwk: AkpPublicJwk = { kty: KTY, alg: ALG, pub: b64urlEncode(pair.publicKey) };
  jwk.kid = pair.kid ?? thumbprintOfPub(pair.publicKey);
  if (use) jwk.use = use;
  return jwk;
}

export function privateJwk(pair: MlDsaKeyPair): AkpPrivateJwk {
  return { ...publicJwk(pair), priv: b64urlEncode(pair.seed) };
}

/** Pure ML-DSA-65, empty context, hedged (noble's default); 3309 bytes. */
export function sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ml_dsa65.sign(message, secretKey);
}

/** True only for a valid signature; wrong lengths and malformed keys are false, never a throw. */
export function verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== SIGNATURE_BYTES || publicKey.length !== PUBLIC_KEY_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

/**
 * Compact JWS with alg fixed to ML-DSA-65. A header that names alg keeps
 * the caller's member order (the mandate, KB-JWT and DPoP headers have
 * pinned byte forms other implementations reproduce); a header without
 * alg gets it written first.
 */
export function signCompact(
  header: Record<string, unknown>,
  payload: Uint8Array,
  secretKey: Uint8Array,
): string {
  if ("alg" in header && header["alg"] !== ALG) {
    throw new Error(`OID4AC signs with ${ALG} only; header asked for ${String(header["alg"])}`);
  }
  const full = "alg" in header ? header : { alg: ALG, ...header };
  const h = b64urlEncode(encoder.encode(JSON.stringify(full)));
  const p = b64urlEncode(payload);
  const sig = sign(encoder.encode(`${h}.${p}`), secretKey);
  return `${h}.${p}.${b64urlEncode(sig)}`;
}

export function signJwt(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  secretKey: Uint8Array,
): string {
  return signCompact(header, encoder.encode(JSON.stringify(claims)), secretKey);
}

export type JwsVerifyCode = "malformed" | "algorithm_disallowed" | "signature_invalid" | "kid_unresolved";

export class JwsVerifyError extends Error {
  readonly code: JwsVerifyCode;
  constructor(code: JwsVerifyCode, message: string) {
    super(message);
    this.name = "JwsVerifyError";
    this.code = code;
  }
}

export interface VerifiedJws {
  header: Record<string, unknown>;
  payload: Uint8Array;
}

/**
 * Verify a compact JWS. The alg gate runs before the key is resolved:
 * anything but "ML-DSA-65" (none, HS*, EdDSA, ES256, RS256) is refused with
 * code algorithm_disallowed and the resolver is never called.
 */
export function verifyCompact(
  jws: string,
  resolveKey: (header: Record<string, unknown>) => Uint8Array,
): VerifiedJws {
  if (typeof jws !== "string") throw new JwsVerifyError("malformed", "JWS must be a string");
  const parts = jws.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new JwsVerifyError("malformed", "JWS compact form needs three segments");
  }
  let header: Record<string, unknown>;
  let payload: Uint8Array;
  let signature: Uint8Array;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0])));
    payload = b64urlDecode(parts[1]);
    signature = parts[2] ? b64urlDecode(parts[2]) : new Uint8Array(0);
  } catch {
    throw new JwsVerifyError("malformed", "JWS segment is not base64url JSON");
  }
  if (!header || typeof header !== "object" || Array.isArray(header)) {
    throw new JwsVerifyError("malformed", "JOSE header must be an object");
  }
  if (header["alg"] !== ALG) {
    throw new JwsVerifyError(
      "algorithm_disallowed",
      `alg ${JSON.stringify(header["alg"])} is refused; OID4AC accepts ${ALG} only`,
    );
  }
  let publicKey: Uint8Array;
  try {
    publicKey = resolveKey(header);
  } catch (err) {
    throw new JwsVerifyError("kid_unresolved", `key resolution failed: ${(err as Error).message}`);
  }
  if (!verify(signature, encoder.encode(`${parts[0]}.${parts[1]}`), publicKey)) {
    throw new JwsVerifyError("signature_invalid", `${ALG} signature verification failed`);
  }
  return { header, payload };
}
