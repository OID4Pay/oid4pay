// Algorithm-whitelist JWT verifier.
//
// Centralises algorithm-whitelist enforcement for every JWS-compact
// JWT the MCP verifies (client_assertion echoes from the AS, KB-JWTs in
// SD-JWT VC presentations, DPoP proofs round-tripped in tests).
//
// The function returns the verified header + claims or raises a typed
// error. Header inspection runs BEFORE any key is resolved or used, so
// an alg=none, HMAC or classical token never reaches the signature
// check (defends against alg-confusion attacks where a clever payload
// tricks an asymmetric verifier into accepting an HMAC signed with the
// public key's bytes).
//
// The whitelist is ONE algorithm:
//
// - ML-DSA-65 (FIPS 204, RFC 9964; JWK kty=AKP): every OID4AC
//   signature (AS-issued JWT-AT, SD-JWT VC mandate, KB-JWT, DPoP
//   proofs, private_key_jwt client assertions). Pure ML-DSA-65 with the
//   empty context over ASCII(header "." payload).
//
// There is no second algorithm: EdDSA, ES256 and RS256 are refused
// like any other value outside the whitelist. A
// caller may narrow allowedAlgorithms, but widening it admits nothing:
// the verifier implements ML-DSA-65 alone and refuses every other alg
// with AlgorithmDisallowed before a key is resolved. alg=none and HMAC
// (HS256 / HS384 / HS512) are refused unconditionally, and so is a
// caller whitelist that names them (defensive layer against a
// misconfigured caller).

import {
  ALG,
  PUBLIC_KEY_BYTES,
  b64urlDecode,
  publicKeyFromJwk,
  verify,
  type AkpPublicJwk,
} from "./mldsa.js";

export const SIGNED_JWT_ALLOWED_ALGORITHMS = [ALG] as const;
// The whitelist: ML-DSA-65 and nothing else.

export const SIGNED_JWT_REJECTED_ALGORITHMS = [
  "none",
  "None",
  "NONE",
  "HS256",
  "HS384",
  "HS512",
] as const;
// Algorithms that are NEVER acceptable regardless of caller config.

const REJECTED_SET: ReadonlySet<string> = new Set(SIGNED_JWT_REJECTED_ALGORITHMS);

export class JwtVerifyError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "JwtVerifyError";
    this.code = code;
  }
}

export class AlgorithmDisallowed extends JwtVerifyError {
  constructor(message: string) {
    super("algorithm_disallowed", message);
    this.name = "AlgorithmDisallowed";
  }
}

export class JwtSignatureError extends JwtVerifyError {
  constructor(message: string) {
    super("signature_invalid", message);
    this.name = "JwtSignatureError";
  }
}

export class JwtClaimsError extends JwtVerifyError {
  constructor(code: string, message: string) {
    super(code, message);
    this.name = "JwtClaimsError";
  }
}

/** The registered claims a verified JWT may carry, plus any other claim. */
export interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  jti?: string;
  nbf?: number;
  exp?: number;
  iat?: number;
  [claim: string]: unknown;
}

// A resolved verification key: the 1952 raw ML-DSA-65 public key bytes
// or an AKP public JWK. An OKP / EC JWK, a JWK carrying `priv`, or a
// byte string of another length is refused as JwtSignatureError (an
// alg-confusion probe or a misconfigured resolver), after the alg gate.
export type ResolvedKey = Uint8Array | AkpPublicJwk | Record<string, unknown>;

// kid -> resolved verification key (or null if unresolvable).
// Returning null signals an unknown kid; throwing signals an
// unrecoverable resolver fault. Both flow into JwtSignatureError so
// the verifier never falls through silently. A resolver may throw a
// JwtVerifyError of its own; it reaches the caller unchanged.
export type KeyResolver = (
  kid: string | undefined,
) => Promise<ResolvedKey | null | undefined>;

export interface VerifyJwtOptions {
  expectedAud?: string;
  expectedIss?: string;
  expectedTyp?: string;
  leewaySeconds?: number;
  allowedAlgorithms?: readonly string[];
  now?: number;
}

export interface VerifiedJwt {
  header: Record<string, unknown>;
  payload: JwtPayload;
  alg: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function decodeJsonSegment(segment: string, what: string): unknown {
  let bytes: Uint8Array;
  try {
    bytes = b64urlDecode(segment);
  } catch {
    throw new JwtVerifyError("malformed", `JOSE ${what} is not unpadded base64url`);
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch (err) {
    throw new JwtVerifyError(
      "malformed",
      `JOSE ${what} decode failed: ${(err as Error).message}`,
    );
  }
}

function splitCompact(jwtCompact: unknown): [string, string, string] {
  if (typeof jwtCompact !== "string") {
    throw new JwtVerifyError(
      "malformed",
      `JWT must be a compact serialised string; got ${typeof jwtCompact}`,
    );
  }
  const parts = jwtCompact.split(".");
  if (parts.length !== 3) {
    throw new JwtVerifyError(
      "malformed",
      `JWT compact form must have exactly two dots`,
    );
  }
  const [h, p, s] = parts as [string, string, string];
  if (h.length === 0 || p.length === 0) {
    throw new JwtVerifyError(
      "malformed",
      "JWT header / payload segments must not be empty",
    );
  }
  return [h, p, s];
}

/**
 * The claims of a compact JWT, decoded WITHOUT verifying anything. Only
 * for reading a token this process does not verify (the AS access token
 * whose authorization_details the agent reads back, the mandate it
 * presents). Never a trust decision.
 */
export function decodeJwtPayloadUnverified(jwtCompact: string): JwtPayload {
  const [, p] = splitCompact(jwtCompact);
  const payload = decodeJsonSegment(p, "payload");
  if (!isRecord(payload)) {
    throw new JwtVerifyError("malformed", "JWT payload must be a JSON object");
  }
  return payload as JwtPayload;
}

/** The protected header of a compact JWS, decoded WITHOUT verifying it. */
export function decodeJwtHeaderUnverified(jwtCompact: string): Record<string, unknown> {
  const [h] = splitCompact(jwtCompact);
  const header = decodeJsonSegment(h, "header");
  if (!isRecord(header)) {
    throw new JwtVerifyError("malformed", "JOSE header must be a JSON object");
  }
  return header;
}

function publicKeyBytes(resolved: ResolvedKey): Uint8Array {
  if (resolved instanceof Uint8Array) {
    if (resolved.length !== PUBLIC_KEY_BYTES) {
      throw new JwtSignatureError(
        `alg=${ALG} but the resolved key is ${resolved.length} bytes, not an ${ALG} public key`,
      );
    }
    return resolved;
  }
  try {
    return publicKeyFromJwk(resolved);
  } catch (err) {
    throw new JwtSignatureError(
      `alg=${ALG} but the resolved key is refused: ${(err as Error).message}`,
    );
  }
}

// Verify a JWS-compact JWT against the algorithm whitelist.
//
// The order of operations matters: header inspection runs BEFORE any
// key is resolved, so a malicious header cannot steer the crypto layer
// into a weak algorithm. Defends against:
//
// - alg=none confusion (RFC 7518 section 3.6): header.alg=none is
//   rejected before any key is resolved.
// - HMAC swap attack (CVE 2015-9235 class): header.alg=HS256 with
//   a public-key body is rejected before any key is touched.
// - classical downgrade: EdDSA / ES256 / RS256 are refused at the same
//   gate, so a token signed with a classical algorithm cannot verify.
// - key confusion: a resolver that hands back an OKP / EC key or a
//   key of the wrong size raises JwtSignatureError.
// - kid confusion: the resolver returning null raises
//   JwtSignatureError; the verifier never silently falls through.
export async function verifyJwtStrict(
  jwtCompact: string,
  keyResolver: KeyResolver,
  opts: VerifyJwtOptions = {},
): Promise<VerifiedJwt> {
  const [headerB64, payloadB64, signatureB64] = splitCompact(jwtCompact);

  const allowed = opts.allowedAlgorithms ?? SIGNED_JWT_ALLOWED_ALGORITHMS;
  const leeway = opts.leewaySeconds ?? 60;

  // Step 1: defensive check that the caller's allowedAlgorithms does
  // not include any rejected algorithm. Even a misconfigured caller
  // cannot override the unconditional reject list.
  for (const candidate of allowed) {
    if (REJECTED_SET.has(candidate)) {
      throw new AlgorithmDisallowed(
        `caller-supplied allowedAlgorithms includes '${candidate}', ` +
          `which is on the unconditional reject list`,
      );
    }
  }

  // Step 2: parse the header WITHOUT verifying the signature, so we
  // can gate on alg before any key is resolved.
  const headerValue = decodeJsonSegment(headerB64, "header");
  if (!isRecord(headerValue)) {
    throw new JwtVerifyError("malformed", "JOSE header must be a JSON object");
  }
  const header = headerValue;

  const algValue = header["alg"];
  if (typeof algValue !== "string") {
    throw new AlgorithmDisallowed(
      `JOSE header.alg must be a string; got ${typeof algValue}`,
    );
  }
  if (REJECTED_SET.has(algValue)) {
    throw new AlgorithmDisallowed(
      `alg '${algValue}' is in the unconditional reject list; ` +
        `callers cannot override this`,
    );
  }
  if (!allowed.includes(algValue)) {
    throw new AlgorithmDisallowed(
      `alg '${algValue}' is not in caller's whitelist ` +
        `[${[...allowed].sort().join(", ")}]`,
    );
  }
  // Defence in depth: a caller that widened allowedAlgorithms still
  // cannot get a non-ML-DSA-65 signature checked.
  if (algValue !== ALG) {
    throw new AlgorithmDisallowed(
      `alg '${algValue}' is refused; OID4AC accepts ${ALG} only`,
    );
  }
  // RFC 7515 section 4.1.11: a recipient that does not understand a
  // critical extension must refuse the JWS. This verifier understands
  // none.
  if (header["crit"] !== undefined) {
    throw new JwtVerifyError(
      "malformed",
      "JOSE header.crit names extensions this verifier does not support",
    );
  }

  // Step 3: typ gate (if requested by the caller). Defends against
  // id-token-as-access-token confusion (RFC 9068).
  if (opts.expectedTyp !== undefined) {
    const actualTyp = header["typ"];
    if (actualTyp !== opts.expectedTyp) {
      throw new JwtClaimsError(
        "typ_mismatch",
        `header.typ '${String(actualTyp)}' != expected '${opts.expectedTyp}'`,
      );
    }
  }

  // Step 4: resolve the key by kid. The resolver may return null to
  // signal an unknown kid; we translate that into JwtSignatureError
  // so the verifier never silently falls through.
  const kidRaw = header["kid"];
  if (kidRaw !== undefined && typeof kidRaw !== "string") {
    throw new JwtVerifyError(
      "malformed",
      `header.kid must be a string when present; got ${typeof kidRaw}`,
    );
  }
  const kid: string | undefined = typeof kidRaw === "string" ? kidRaw : undefined;
  let resolved: ResolvedKey | null | undefined;
  try {
    resolved = await keyResolver(kid);
  } catch (err) {
    if (err instanceof JwtVerifyError) {
      throw err;
    }
    throw new JwtSignatureError(
      `key_resolver failed for kid '${kid ?? "<none>"}': ${(err as Error).message}`,
    );
  }
  if (resolved === null || resolved === undefined) {
    throw new JwtSignatureError(
      `key_resolver returned null for kid '${kid ?? "<none>"}'`,
    );
  }
  const publicKey = publicKeyBytes(resolved);

  // Step 5: the ML-DSA-65 signature (pure, empty context) over the
  // ASCII bytes of `<header_b64>.<payload_b64>` (RFC 7515 section 5.2).
  let signature: Uint8Array;
  try {
    signature = b64urlDecode(signatureB64);
  } catch {
    throw new JwtSignatureError("JWS signature segment is not unpadded base64url");
  }
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  if (!verify(signature, signingInput, publicKey)) {
    throw new JwtSignatureError(`${ALG} signature verification failed`);
  }

  // Step 6: the claim set (a JSON object) and the claim checks, in the
  // order and with the codes the verifier has always reported.
  const payloadValue = decodeJsonSegment(payloadB64, "payload");
  if (!isRecord(payloadValue)) {
    throw new JwtVerifyError("malformed", "JWT payload must be a JSON object");
  }
  const payload = payloadValue as JwtPayload;
  checkClaims(payload, opts, leeway);

  return { header, payload, alg: algValue };
}

function checkClaims(
  payload: JwtPayload,
  opts: VerifyJwtOptions,
  leeway: number,
): void {
  if (opts.expectedIss !== undefined) {
    if (!("iss" in payload)) {
      throw new JwtClaimsError("iss_mismatch", `missing required "iss" claim`);
    }
    if (payload.iss !== opts.expectedIss) {
      throw new JwtClaimsError(
        "iss_mismatch",
        `iss '${String(payload.iss)}' != expected '${opts.expectedIss}'`,
      );
    }
  }
  if (opts.expectedAud !== undefined) {
    if (!("aud" in payload)) {
      throw new JwtClaimsError("aud_mismatch", `missing required "aud" claim`);
    }
    const aud = payload.aud;
    const matches = Array.isArray(aud)
      ? aud.includes(opts.expectedAud)
      : aud === opts.expectedAud;
    if (!matches) {
      throw new JwtClaimsError(
        "aud_mismatch",
        `aud ${JSON.stringify(aud)} != expected '${opts.expectedAud}'`,
      );
    }
  }
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (payload.iat !== undefined && typeof payload.iat !== "number") {
    throw new JwtClaimsError("iat_mismatch", `"iat" claim must be a number`);
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number") {
      throw new JwtClaimsError("nbf_mismatch", `"nbf" claim must be a number`);
    }
    if (payload.nbf > now + leeway) {
      throw new JwtClaimsError(
        "nbf_mismatch",
        `JWT not valid before ${payload.nbf} (now ${now}, leeway ${leeway})`,
      );
    }
  }
  if (payload.exp !== undefined) {
    if (typeof payload.exp !== "number") {
      throw new JwtClaimsError("exp_mismatch", `"exp" claim must be a number`);
    }
    if (payload.exp <= now - leeway) {
      throw new JwtClaimsError(
        "expired",
        `JWT expired: exp ${payload.exp}, now ${now}, leeway ${leeway}`,
      );
    }
  }
}
