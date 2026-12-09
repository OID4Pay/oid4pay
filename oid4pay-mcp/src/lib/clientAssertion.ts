// private_key_jwt client assertion (RFC 7523).
//
// Wire shape:
//   header: {alg: "ML-DSA-65", typ: "JWT", kid: <client_kid>}
//   payload: {iss: <client_id>, sub: <client_id>, aud: <token-or-par-url>,
//             iat: <now>, exp: <now + 300>, jti: <unique>}
//
// `aud` MUST exact-match the endpoint URL (path included). The MCP
// builds the URL with query and fragment stripped, so the `aud` value
// carries the bare endpoint URL and no query strings have to be
// coordinated to make it match.
//
// The signature is pure ML-DSA-65 (3309 bytes), so an assertion is
// about 5 KB. It travels in the form body of PAR and token requests,
// not in a header.

import { randomBytes } from "node:crypto";

import { signingKeyPair, type StoredKey } from "./jwk.js";
import {
  verifyJwtStrict,
  type KeyResolver,
  type VerifiedJwt,
} from "./jwtStrict.js";
import { ALG, signJwt, type AkpPublicJwk } from "./mldsa.js";

export interface ClientAssertionArgs {
  clientId: string;
  audience: string;
  key: StoredKey;
  ttlSeconds?: number;
  iat?: number;
  jti?: string;
}

export async function buildClientAssertion(
  args: ClientAssertionArgs,
): Promise<string> {
  // An Ed25519 or P-256 StoredKey is refused here, before any claim
  // is built.
  const pair = signingKeyPair(args.key);
  const ttl = args.ttlSeconds ?? 300;
  const iat = args.iat ?? Math.floor(Date.now() / 1000);
  const exp = iat + ttl;
  const jti = args.jti ?? randomBytes(16).toString("base64url");

  return signJwt(
    { alg: ALG, typ: "JWT", kid: args.key.kid },
    {
      iss: args.clientId,
      sub: args.clientId,
      aud: args.audience,
      iat,
      exp,
      jti,
    },
    pair.secretKey,
  );
}

export const CLIENT_ASSERTION_TYPE =
  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

// Verify a private_key_jwt client assertion (RFC 7523).
//
// Delegates algorithm enforcement (the ML-DSA-65-only whitelist, the
// alg=none / HMAC / classical refusal, all before any key is resolved)
// to verifyJwtStrict. There is no fallback algorithm: an assertion signed
// with EdDSA, ES256 or RS256 is refused with AlgorithmDisallowed.
//
// The caller supplies a key resolver that returns the registered
// client's public AKP JWK (or raw ML-DSA-65 public key) by kid.
// Returning null signals the kid is not registered, which surfaces as
// JwtSignatureError.
export interface VerifyClientAssertionOpts {
  expectedAudience: string;
  expectedIssuer: string;
  leewaySeconds?: number;
  allowedAlgorithms?: readonly string[];
  now?: number;
}

export async function verifyClientAssertion(
  assertion: string,
  keyResolver: KeyResolver,
  opts: VerifyClientAssertionOpts,
): Promise<VerifiedJwt> {
  const verifyOpts: Parameters<typeof verifyJwtStrict>[2] = {
    expectedAud: opts.expectedAudience,
    expectedIss: opts.expectedIssuer,
  };
  if (opts.leewaySeconds !== undefined) {
    verifyOpts.leewaySeconds = opts.leewaySeconds;
  }
  if (opts.allowedAlgorithms !== undefined) {
    verifyOpts.allowedAlgorithms = opts.allowedAlgorithms;
  }
  if (opts.now !== undefined) {
    verifyOpts.now = opts.now;
  }
  return verifyJwtStrict(assertion, keyResolver, verifyOpts);
}

// Convenience wrapper for the common case where the caller already
// holds the registered client's public JWK. The JWK is only looked at
// after the alg gate; an OKP or EC JWK is refused (JwtSignatureError).
export async function verifyClientAssertionWithJwk(
  assertion: string,
  publicJwk: AkpPublicJwk | Record<string, unknown>,
  opts: VerifyClientAssertionOpts,
): Promise<VerifiedJwt> {
  return verifyClientAssertion(assertion, async () => publicJwk, opts);
}
