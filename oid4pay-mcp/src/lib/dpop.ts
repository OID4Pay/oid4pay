// DPoP proof generation per RFC 9449.
//
// Wire shape:
//
//   header: {typ: "dpop+jwt", alg: "ML-DSA-65",
//            jwk: {kty: "AKP", alg: "ML-DSA-65", pub: <1952 bytes b64url>}}
//   payload: {htm: <METHOD>, htu: <normalised_url>, iat: <unix_s>,
//             jti: <random>, nonce?: <server_nonce>, ath?: <hash>}
//
// HTU normalisation rule (RFC 9449 section 4.3):
//   - lowercase scheme + host
//   - strip default port (443 for https, 80 for http)
//   - strip fragment and query
//   - keep path verbatim
//
// JTI is 16 bytes of randomness, base64url-encoded; AS dedupes on
// (jkt, jti) for 60 s.
//
// `ath` (Access Token Hash) per RFC 9449 section 4.2 is the
// base64url(sha256(access_token)) value; it binds the proof to the
// specific access token being presented. We compute it when caller
// passes an access token (i.e. proofs against a resource server).
//
// Canonical byte encoding. Both JOSE segments are serialised as
// compact JSON with sorted keys at every nesting level and tight
// separators, so the header bytes are
// {"alg":"ML-DSA-65","jwk":{"alg":"ML-DSA-65","kty":"AKP","pub":"..."},"typ":"dpop+jwt"}
// exactly. A verifier
// JSON-decodes the header and recomputes the RFC 7638 thumbprint
// canonically, so another member order would still verify, but the
// sorted form keeps header and payload bytes reproducible. The signature is pure ML-DSA-65 (empty context) and hedged:
// two proofs over the same input differ in their signature bytes, so
// nothing may compare proofs byte for byte; compare by verifying.
//
// Size: the header jwk is about 2.6 KB and the 3309-byte signature
// about 4.4 KB in base64url, so a proof is about 8.2 KB. With the
// access token (about 5 KB) in Authorization, a resource request
// carries about 13 KB in those two headers.

import { createHash, randomBytes } from "node:crypto";

import {
  dpopHeaderJwk,
  signingKeyPair,
  type StoredKey,
} from "./jwk.js";
import { canonicalJsonBytes } from "./canonicalJson.js";
import {
  decodeJwtHeaderUnverified,
  verifyJwtStrict,
  JwtVerifyError,
  type VerifiedJwt,
} from "./jwtStrict.js";
import {
  ALG,
  b64urlEncode,
  publicKeyFromJwk,
  sign,
  type AkpPublicJwk,
} from "./mldsa.js";

// Build a new DPoP proof JWT.
//
// Args:
//   method: HTTP method (uppercased before signing per RFC 7231 / 9449).
//   url: target URL; this helper normalises before insertion.
//   key: the StoredKey whose public half is embedded and whose
//        private half signs the proof.
//   nonce: optional server-issued nonce (RFC 9449 section 8).
//   accessToken: optional access token; when present, the proof gets
//        an `ath` claim binding it to that token (resource-server use).
//   iat: optional override for the issued-at timestamp (testing).
//   jti: optional override for the jti claim (testing).
export interface BuildProofArgs {
  method: string;
  url: string;
  key: StoredKey;
  nonce?: string;
  accessToken?: string;
  iat?: number;
  jti?: string;
}

export async function buildDPoPProof(args: BuildProofArgs): Promise<string> {
  const { method, url, key, nonce, accessToken } = args;
  // Resolve (and validate) the signing key first: a StoredKey holding
  // an Ed25519 or P-256 key is refused here, before anything is built.
  const pair = signingKeyPair(key);
  const htu = normaliseHtu(url);
  const iat = args.iat ?? Math.floor(Date.now() / 1000);
  const jti = args.jti ?? base64UrlRandom(16);

  const payload: Record<string, string | number> = {
    htm: method.toUpperCase(),
    htu,
    iat,
    jti,
  };
  if (typeof nonce === "string" && nonce.length > 0) {
    payload.nonce = nonce;
  }
  if (typeof accessToken === "string" && accessToken.length > 0) {
    payload.ath = base64UrlSha256(accessToken);
  }

  // dpopHeaderJwk returns exactly {kty, alg, pub}: no `priv` (the
  // seed) and no `kid` can reach the wire. canonicalJsonBytes sorts
  // every nesting level, so the byte stream is canonical regardless of
  // the object literal's authoring order.
  const header: Record<string, unknown> = {
    typ: "dpop+jwt",
    alg: ALG,
    jwk: dpopHeaderJwk(key),
  };

  const headerB64 = base64Url(canonicalJsonBytes(header));
  const payloadB64 = base64Url(canonicalJsonBytes(payload));
  // RFC 7515 section 5.1: the JWS signing input is the ASCII bytes
  // of `<header_b64>.<payload_b64>`.
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const signature = sign(signingInput, pair.secretKey);

  return `${headerB64}.${payloadB64}.${b64urlEncode(signature)}`;
}

function base64Url(data: Buffer): string {
  return data.toString("base64url");
}

// Normalise an HTU per RFC 9449 section 4.3.
export function normaliseHtu(input: string): string {
  const u = new URL(input);
  u.hash = "";
  u.search = "";
  // URL automatically lowercases the host; the protocol stays
  // lowercase as well. Strip default ports.
  if (
    (u.protocol === "https:" && u.port === "443") ||
    (u.protocol === "http:" && u.port === "80")
  ) {
    u.port = "";
  }
  // URL serialises `https://example.com/` even if the input had no
  // trailing slash; preserve the path verbatim.
  return u.toString();
}

// Base64url-encode random bytes without padding.
export function base64UrlRandom(byteLength: number): string {
  return randomBytes(byteLength).toString("base64url");
}

export function base64UrlSha256(input: string): string {
  return createHash("sha256").update(input, "utf-8").digest("base64url");
}

// Verify a DPoP proof per RFC 9449.
//
// The alg whitelist (ML-DSA-65 only), the typ gate and the signature
// are delegated to verifyJwtStrict, so the alg gate runs before any key
// is looked at. The key checks then run in the resolver: the header
// `jwk` must be exactly an AKP ML-DSA-65 public key (an OKP or EC jwk,
// or one carrying `priv` or `d`, is refused), the caller's expected key
// must be one too, and the two must be the same key. DPoP-specific
// htm / htu / jti / ath validation stays here. The caller owns the
// (jkt, jti) replay cache; this function only checks that an optional
// `seenJtis` Set has not already seen the jti and adds it on success.
//
// Reasons: alg_not_allowed, header.typ, invalid_jwk, key_refused,
// jwk_mismatch, signature_invalid, htm_mismatch, htu_mismatch,
// ath_mismatch, jti_missing, replay.
export interface VerifyDPoPOpts {
  proof: string;
  expectedMethod: string;
  expectedUrl: string;
  expectedAccessToken?: string;
  /** The key the proof must be signed with (for example the registered DPoP key). */
  publicJwk: AkpPublicJwk | Record<string, unknown>;
  seenJtis?: Set<string>;
  allowedAlgorithms?: readonly string[];
  leewaySeconds?: number;
  now?: number;
}

export interface VerifyDPoPResult {
  ok: boolean;
  reason?: string;
  verified?: VerifiedJwt;
}

export async function verifyDPoPProof(
  args: VerifyDPoPOpts,
): Promise<VerifyDPoPResult> {
  let verified: VerifiedJwt;
  try {
    const verifyOpts: Parameters<typeof verifyJwtStrict>[2] = {
      expectedTyp: "dpop+jwt",
    };
    if (args.allowedAlgorithms !== undefined) {
      verifyOpts.allowedAlgorithms = args.allowedAlgorithms;
    }
    if (args.leewaySeconds !== undefined) {
      verifyOpts.leewaySeconds = args.leewaySeconds;
    }
    if (args.now !== undefined) {
      verifyOpts.now = args.now;
    }
    verified = await verifyJwtStrict(
      args.proof,
      async () => dpopKeyFor(args.proof, args.publicJwk),
      verifyOpts,
    );
  } catch (err) {
    if (err instanceof JwtVerifyError) {
      switch (err.code) {
        case "algorithm_disallowed":
          return { ok: false, reason: "alg_not_allowed" };
        case "typ_mismatch":
          return { ok: false, reason: "header.typ" };
        case "invalid_jwk":
        case "key_refused":
        case "jwk_mismatch":
          return { ok: false, reason: err.code };
        default:
          break;
      }
    }
    return { ok: false, reason: "signature_invalid" };
  }

  const payload = verified.payload;
  if (payload["htm"] !== args.expectedMethod.toUpperCase()) {
    return { ok: false, reason: "htm_mismatch", verified };
  }
  const expectedHtu = normaliseHtu(args.expectedUrl);
  if (payload["htu"] !== expectedHtu) {
    return { ok: false, reason: "htu_mismatch", verified };
  }
  if (args.expectedAccessToken !== undefined) {
    const expectedAth = base64UrlSha256(args.expectedAccessToken);
    if (payload["ath"] !== expectedAth) {
      return { ok: false, reason: "ath_mismatch", verified };
    }
  }
  const jti = payload["jti"];
  if (typeof jti !== "string" || jti.length === 0) {
    return { ok: false, reason: "jti_missing", verified };
  }
  if (args.seenJtis !== undefined) {
    if (args.seenJtis.has(jti)) {
      return { ok: false, reason: "replay", verified };
    }
    args.seenJtis.add(jti);
  }
  return { ok: true, verified };
}

// The key a DPoP proof is checked with. Runs inside verifyJwtStrict's
// resolver, i.e. only after the proof's alg passed the ML-DSA-65 gate.
function dpopKeyFor(
  proof: string,
  expected: AkpPublicJwk | Record<string, unknown>,
): Uint8Array {
  const header = decodeJwtHeaderUnverified(proof);
  const jwk = header["jwk"];
  if (jwk === null || typeof jwk !== "object" || Array.isArray(jwk)) {
    throw new JwtVerifyError("invalid_jwk", "DPoP header.jwk is missing");
  }
  const members = jwk as Record<string, unknown>;
  if ("d" in members || "priv" in members) {
    throw new JwtVerifyError(
      "invalid_jwk",
      "DPoP header.jwk must not carry a private member (priv or d)",
    );
  }
  let headerKey: Uint8Array;
  try {
    headerKey = publicKeyFromJwk(members);
  } catch (err) {
    throw new JwtVerifyError(
      "invalid_jwk",
      `DPoP header.jwk refused: ${(err as Error).message}`,
    );
  }
  let expectedKey: Uint8Array;
  try {
    expectedKey = publicKeyFromJwk(expected);
  } catch (err) {
    throw new JwtVerifyError(
      "key_refused",
      `DPoP public key refused: ${(err as Error).message}`,
    );
  }
  if (b64urlEncode(headerKey) !== b64urlEncode(expectedKey)) {
    throw new JwtVerifyError(
      "jwk_mismatch",
      "DPoP header.jwk is not the expected key",
    );
  }
  return expectedKey;
}
