/**
 * ML-DSA-65 verification for the browser bundle (RFC 9964, FIPS 204).
 *
 * OID4Pay signs offers and catalogs with ML-DSA-65 and nothing else.
 * Browsers have no ML-DSA in WebCrypto, so the bundle carries
 * @noble/post-quantum (pinned exactly to 0.7.1) and esbuild inlines it.
 * There is only verification here, no signing: a merchant key never
 * lives in the browser.
 *
 * Wire contract:
 * - Public JWK {"kty":"AKP","alg":"ML-DSA-65","pub":<b64url 1952 bytes>}.
 *   kty OKP (Ed25519) and EC (P-256) are refused.
 * - Signature: pure ML-DSA-65, empty context, 3309 raw bytes.
 * - RFC 9421 signatures carry alg="ml-dsa-65"; the JWK says "ML-DSA-65".
 *   The two spellings never stand in for each other.
 * - Thumbprint (RFC 7638): {"alg","kty","pub"} in that order, SHA-256.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export const ALG = "ML-DSA-65";
export const KTY = "AKP";
export const HTTP_SIG_ALG = "ml-dsa-65";
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;

export class MlDsaKeyError extends Error {
  constructor(message) {
    super(message);
    this.name = "MlDsaKeyError";
  }
}

const B64URL = /^[A-Za-z0-9_-]*$/;

function b64urlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Strict: unpadded url-safe alphabet only. A key member that is padded or
// carries other characters is malformed, not something to repair.
function b64urlDecode(value) {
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

function refuseNonAkp(jwk) {
  if (jwk.kty !== KTY) {
    throw new MlDsaKeyError(
      `JWK kty ${JSON.stringify(jwk.kty)} is refused; OID4AC keys are kty=AKP alg=ML-DSA-65`,
    );
  }
  if (jwk.alg !== ALG) {
    throw new MlDsaKeyError(`AKP JWK alg ${JSON.stringify(jwk.alg)} is refused; only ${ALG}`);
  }
}

function decodePub(jwk) {
  if (typeof jwk.pub !== "string") throw new MlDsaKeyError("AKP JWK member pub must be a string");
  const raw = b64urlDecode(jwk.pub);
  if (raw.length !== PUBLIC_KEY_BYTES) {
    throw new MlDsaKeyError(
      `AKP JWK member pub must decode to ${PUBLIC_KEY_BYTES} bytes; got ${raw.length}`,
    );
  }
  return raw;
}

/**
 * The public key bytes of an AKP JWK. Refuses OKP / EC, another alg, a pub
 * of the wrong length, and a JWK that carries the private seed.
 */
export function publicKeyFromJwk(jwk) {
  if (!jwk || typeof jwk !== "object") throw new MlDsaKeyError("JWK must be an object");
  refuseNonAkp(jwk);
  if ("priv" in jwk || "d" in jwk) {
    throw new MlDsaKeyError("AKP JWK carries private material; a public JWK must not hold it");
  }
  return decodePub(jwk);
}

/** RFC 7638 thumbprint of an AKP ML-DSA-65 JWK; anything else is refused. */
export async function jwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== "object") throw new MlDsaKeyError("JWK must be an object");
  refuseNonAkp(jwk);
  const pub = b64urlEncode(decodePub(jwk));
  const canonical = `{"alg":"${ALG}","kty":"${KTY}","pub":"${pub}"}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return b64urlEncode(new Uint8Array(digest));
}

/**
 * True only for a valid signature. noble throws on a public key of the
 * wrong length, so wrong lengths and malformed keys are false, never a
 * throw.
 */
export function verify(signature, message, publicKey) {
  if (signature.length !== SIGNATURE_BYTES || publicKey.length !== PUBLIC_KEY_BYTES) return false;
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
