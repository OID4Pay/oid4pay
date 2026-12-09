/**
 * Trusted third-party issuers: the one place this SDK
 * verifies a classical (EdDSA or ES256) signature.
 *
 * OID4Pay signs with ML-DSA-65 only, and every
 * mandate its Authorization Server issues, with its KB-JWT, is verified
 * under that rule in mandate.ts and sdJwt.ts. A credential from another
 * party's issuer (an AP2-shaped `dc+sd-jwt` with an ES256 issuer key and a
 * `cnf.jwk` holder key) is signed under that party's protocol, so its
 * algorithms are theirs. This module accepts such a credential only when
 * its `iss` is in the verifier's explicit `trustedIssuers` list and is not
 * the OID4Pay issuer; an OID4Pay mandate type (`vct`) is never accepted
 * from it.
 *
 * Everything the path needs lives here so it can be removed in one step:
 * delete this file and tests/trustedIssuers.test.ts, delete the
 * `trustedIssuers` branch, overload and import in mandate.ts and the
 * trusted-issuer exports in index.ts, then move `jose` to
 * devDependencies: no other source module imports it, and the tests use
 * it only to mint the classical signatures the verifiers must refuse.
 */

import { compactVerify, importJWK, type JWK } from "jose";
import {
  DEFAULT_IAT_TOLERANCE_SECONDS,
  DEFAULT_VCT,
  OID4PAY_MANDATE_VCT_PREFIX,
  checkAudience,
  checkOfferDigestPin,
  checkTransactionPins,
  resolveHolderBinding,
  sharedResultFields,
  validateTemporalClaims,
  type HolderBinding,
  type HolderKeyRule,
  type VerifyMandateOptions,
} from "./claims.js";
import { MandateVerifyError } from "./errors.js";
import { b64urlDecode, sha256B64Url, type JWKSet } from "./jwk.js";
import { assertJwksUrl, fetchJwks, type JWKSCache } from "./jwks.js";
import {
  ACCEPTED_MANDATE_TYPS,
  KB_JWT_TYP,
  MANDATE_SIGNING_ALGORITHM,
  checkKbJwtClaims,
  constantTimeStringEq,
  decodeJwtHeader,
  isAcceptedMandateTyp,
  splitCompactWithoutKb,
  unfoldDisclosures,
  type DecodedHeader,
  type KBJWTContext,
} from "./sdJwt.js";

const CURRENCY_CODE = /^[A-Z]{3}$/;

export type TrustedIssuerAlgorithm = "EdDSA" | "ES256";

/**
 * Algorithms a trusted third-party issuer may sign with, and its holders'
 * KB-JWTs with. A trusted-issuer entry may narrow this list but never
 * widen it; `none`, HMAC and RSA are refused.
 */
export const TRUSTED_ISSUER_ALGORITHMS: readonly TrustedIssuerAlgorithm[] = [
  "EdDSA",
  "ES256",
];

/**
 * Every algorithm the issuer router lets through to an issuer's own
 * check: ML-DSA-65 for the OID4Pay AS, the classical pair for a trusted
 * issuer. Each profile then admits only its own.
 */
const ROUTABLE_ALGORITHMS: readonly string[] = [
  MANDATE_SIGNING_ALGORITHM,
  ...TRUSTED_ISSUER_ALGORITHMS,
];

/** An issuer other than the OID4Pay AS whose credentials are accepted. */
export interface TrustedIssuer {
  /** The exact `iss` value (compared case-sensitively) this entry accepts. */
  issuer: string;
  /** Pre-fetched issuer JWKS. Set exactly one of `jwks` and `jwksUrl`. */
  jwks?: JWKSet;
  /** Issuer JWKS URL. Must be https. */
  jwksUrl?: string;
  /** Cache for `jwksUrl`. Defaults to the top-level `jwksCache` option. */
  jwksCache?: JWKSCache;
  /** Algorithms accepted from this issuer. Defaults to EdDSA and ES256. */
  algorithms?: readonly TrustedIssuerAlgorithm[];
  /** Accepted `vct` values. Unset accepts any `vct` the issuer signs. */
  vct?: string | readonly string[];
}

export interface VerifyMandateWithTrustedIssuersOptions extends VerifyMandateOptions {
  /**
   * Issuers other than the OID4Pay AS whose credentials are accepted.
   * Setting this (even to an empty list) turns on issuer routing: the
   * credential `iss` must equal `expectedIssuer` (verified against the
   * AS JWKS under the OID4Pay profile) or the `issuer` of one entry.
   * Any other `iss` is rejected with `untrusted_issuer`.
   */
  trustedIssuers?: readonly TrustedIssuer[];
}

/**
 * A credential from a configured trusted issuer. The OID4AC-only claims
 * are not required of it, so they are null when absent.
 */
export interface VerifiedTrustedCredential {
  profile: "trusted_issuer";
  issuer: string;
  vct: string;
  mandateId: string | null;
  agentClientId: string | null;
  principalId: string | null;
  amountMinor: number | null;
  currency: string | null;
  merchant: string | null;
  lineItems: unknown[] | null;
  /** RFC 7638 thumbprint of the holder key (`cnf.jkt`, or computed from `cnf.jwk`). */
  cnfJkt: string;
  audienceResolved: string;
  offerDigest: string | null;
  issuedAt: number;
  expiresAt: number;
  verifiedAt: string;
  issuerClaims: Record<string, unknown>;
  disclosedClaims: Record<string, unknown>;
}

export interface ResolvedTrustedIssuer {
  issuer: string;
  jwks: JWKSet | undefined;
  jwksUrl: string | undefined;
  jwksCache: JWKSCache | undefined;
  algorithms: readonly string[];
  vcts: readonly string[] | null;
}

// -------------------------------------------------------------------------
// Classical keys: the key type each algorithm requires, and the RFC 7638
// thumbprint of an OKP or EC key
// -------------------------------------------------------------------------

/**
 * True when the JWK is the key type the algorithm requires: `EdDSA`
 * needs an OKP Ed25519 key, `ES256` an EC P-256 key. Checked before any
 * key import so a key can never be used with an algorithm of another
 * family.
 */
function keyMatchesAlgorithm(jwk: Record<string, unknown>, alg: string): boolean {
  if (alg === "EdDSA") {
    return jwk["kty"] === "OKP" && jwk["crv"] === "Ed25519";
  }
  if (alg === "ES256") {
    return jwk["kty"] === "EC" && jwk["crv"] === "P-256";
  }
  return false;
}

/**
 * Copy only the public key members of an OKP or EC JWK, so the key
 * import never sees private material or usage metadata.
 */
function publicKeyMembers(jwk: Record<string, unknown>): JWK {
  if (jwk["kty"] === "EC") {
    return {
      kty: "EC",
      crv: jwk["crv"] as string,
      x: jwk["x"] as string,
      y: jwk["y"] as string,
    };
  }
  return { kty: jwk["kty"] as string, crv: jwk["crv"] as string, x: jwk["x"] as string };
}

/**
 * RFC 7638 thumbprint of a third-party holder key: `kty=OKP` (Ed25519)
 * or `kty=EC` (P-256). The canonical form sorts the required member names
 * lexically and emits compact JSON with no whitespace; its SHA-256,
 * unpadded base64url, is the thumbprint. OID4AC keys (AKP) use
 * `jktThumbprint` in jwk.ts instead.
 */
export function thirdPartyJktThumbprint(jwk: {
  kty?: unknown;
  crv?: unknown;
  x?: unknown;
  y?: unknown;
}): string {
  let canonical: string;
  if (jwk.kty === "OKP") {
    if (typeof jwk.crv !== "string" || typeof jwk.x !== "string") {
      throw new Error("OKP JWK requires 'crv' and 'x' string members");
    }
    canonical = JSON.stringify({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  } else if (jwk.kty === "EC") {
    if (
      typeof jwk.crv !== "string" ||
      typeof jwk.x !== "string" ||
      typeof jwk.y !== "string"
    ) {
      throw new Error("EC JWK requires 'crv', 'x', and 'y' string members");
    }
    canonical = JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y });
  } else {
    throw new Error(`unsupported kty=${JSON.stringify(jwk.kty)}; expected 'OKP' or 'EC'`);
  }
  return sha256B64Url(Buffer.from(canonical, "utf-8"));
}

const THIRD_PARTY_HOLDER_KEYS: HolderKeyRule = {
  refuse(jwk) {
    if (keyMatchesAlgorithm(jwk, "EdDSA") || keyMatchesAlgorithm(jwk, "ES256")) {
      return null;
    }
    return `mandate cnf.jwk must be an OKP/Ed25519 or EC/P-256 key, got kty=${JSON.stringify(jwk["kty"])} crv=${JSON.stringify(jwk["crv"])}`;
  },
  thumbprint: (jwk) => thirdPartyJktThumbprint(jwk),
};

// -------------------------------------------------------------------------
// Configuration
// -------------------------------------------------------------------------

function issuerConfigError(message: string): MandateVerifyError {
  return new MandateVerifyError("issuer_config_invalid", message);
}

function asJwksConfigured(options: VerifyMandateOptions): boolean {
  return options.jwks !== undefined || options.jwksUrl !== undefined;
}

export function resolveTrustedIssuers(
  options: VerifyMandateWithTrustedIssuersOptions,
): Map<string, ResolvedTrustedIssuer> {
  const entries: unknown = options.trustedIssuers;
  if (!Array.isArray(entries)) {
    throw issuerConfigError("trustedIssuers must be an array");
  }
  const asIssuer = options.expectedIssuer;
  if (asJwksConfigured(options) && (typeof asIssuer !== "string" || asIssuer.length === 0)) {
    throw issuerConfigError(
      "expectedIssuer is required with trustedIssuers so OID4Pay mandates route to the AS JWKS",
    );
  }

  const resolved = new Map<string, ResolvedTrustedIssuer>();
  for (const raw of entries as unknown[]) {
    if (raw === null || typeof raw !== "object") {
      throw issuerConfigError("each trusted issuer must be an object");
    }
    const entry = raw as TrustedIssuer;
    const issuer: unknown = entry.issuer;
    if (typeof issuer !== "string" || issuer.length === 0) {
      throw issuerConfigError("each trusted issuer needs a non-empty issuer");
    }
    const label = JSON.stringify(issuer);
    if (resolved.has(issuer)) {
      throw issuerConfigError(`trusted issuer ${label} is listed twice`);
    }
    if (issuer === asIssuer) {
      throw issuerConfigError(
        `trusted issuer ${label} is the OID4Pay issuer; its mandates always verify under the OID4Pay profile`,
      );
    }
    if ((entry.jwks === undefined) === (entry.jwksUrl === undefined)) {
      throw issuerConfigError(`trusted issuer ${label} needs exactly one of jwks and jwksUrl`);
    }
    if (
      entry.jwks !== undefined &&
      (entry.jwks === null ||
        typeof entry.jwks !== "object" ||
        !Array.isArray((entry.jwks as { keys?: unknown }).keys))
    ) {
      throw issuerConfigError(`trusted issuer ${label} jwks must be a {"keys": [...]} document`);
    }
    if (entry.jwksUrl !== undefined) {
      // The rule every JWKS fetch follows: https, or http on a loopback host.
      try {
        assertJwksUrl(entry.jwksUrl);
      } catch (err) {
        if ((err as { code?: unknown }).code === "jwks_url_insecure") {
          throw issuerConfigError(
            `trusted issuer ${label} jwksUrl must use https (http is allowed only for localhost, 127.0.0.1 and ::1)`,
          );
        }
        throw issuerConfigError(`trusted issuer ${label} jwksUrl is not a valid URL`);
      }
    }
    const algorithms: unknown = entry.algorithms ?? TRUSTED_ISSUER_ALGORITHMS;
    if (
      !Array.isArray(algorithms) ||
      algorithms.length === 0 ||
      !algorithms.every((a) => (TRUSTED_ISSUER_ALGORITHMS as readonly unknown[]).includes(a))
    ) {
      throw issuerConfigError(
        `trusted issuer ${label} algorithms must be a non-empty subset of ${TRUSTED_ISSUER_ALGORITHMS.join(", ")}`,
      );
    }
    let vcts: readonly string[] | null = null;
    if (entry.vct !== undefined) {
      const list: unknown = typeof entry.vct === "string" ? [entry.vct] : entry.vct;
      if (
        !Array.isArray(list) ||
        list.length === 0 ||
        !list.every((v) => typeof v === "string" && v.length > 0)
      ) {
        throw issuerConfigError(
          `trusted issuer ${label} vct must be a non-empty string or a non-empty list of them`,
        );
      }
      vcts = [...(list as string[])];
    }
    resolved.set(issuer, {
      issuer,
      jwks: entry.jwks,
      jwksUrl: entry.jwksUrl,
      jwksCache: entry.jwksCache ?? options.jwksCache,
      algorithms: [...(algorithms as string[])],
      vcts,
    });
  }

  if (resolved.size === 0 && !asJwksConfigured(options)) {
    throw new MandateVerifyError(
      "jwks_missing",
      "verifyMandate requires the AS JWKS or at least one trusted issuer",
    );
  }
  return resolved;
}

// -------------------------------------------------------------------------
// Issuer JWT
// -------------------------------------------------------------------------

function readUnverifiedIssuer(issuerJws: string): string {
  let payload: unknown;
  try {
    const bytes = b64urlDecode(issuerJws.split(".")[1] ?? "");
    payload = JSON.parse(new TextDecoder().decode(bytes));
  } catch (err) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      `issuer JWT payload decode failed: ${(err as Error).message}`,
    );
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "issuer JWT payload is not a JSON object",
    );
  }
  const iss = (payload as Record<string, unknown>)["iss"];
  if (typeof iss !== "string" || iss.length === 0) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate iss missing or empty",
    );
  }
  return iss;
}

async function resolveTrustedJwks(
  entry: ResolvedTrustedIssuer,
  forceRefresh: boolean,
): Promise<JWKSet> {
  if (entry.jwks !== undefined) {
    return entry.jwks;
  }
  const url = entry.jwksUrl as string;
  try {
    if (entry.jwksCache !== undefined) {
      return await entry.jwksCache.get(url, { forceRefresh });
    }
    return await fetchJwks(url);
  } catch (err) {
    throw new MandateVerifyError("jwks_fetch_failed", (err as Error).message, { cause: err });
  }
}

function hasKid(jwks: JWKSet, kid: string): boolean {
  return jwks.keys.some(
    (k) => k !== null && typeof k === "object" && k.kid === kid,
  );
}

/**
 * A JWKS member may verify this JWS only when its key type matches the
 * algorithm, it carries no private material, and any `kid`, `alg`,
 * `use` or `key_ops` it declares permits the operation.
 */
function isUsableIssuerKey(key: unknown, alg: string, kid: string | null): boolean {
  if (key === null || typeof key !== "object") {
    return false;
  }
  const jwk = key as Record<string, unknown>;
  if (kid !== null && jwk["kid"] !== kid) {
    return false;
  }
  if (!keyMatchesAlgorithm(jwk, alg) || "d" in jwk) {
    return false;
  }
  if (typeof jwk["alg"] === "string" && jwk["alg"] !== alg) {
    return false;
  }
  if (typeof jwk["use"] === "string" && jwk["use"] !== "sig") {
    return false;
  }
  if (Array.isArray(jwk["key_ops"]) && !(jwk["key_ops"] as unknown[]).includes("verify")) {
    return false;
  }
  return true;
}

async function verifyTrustedIssuerJwt(
  issuerJws: string,
  header: DecodedHeader,
  alg: string,
  entry: ResolvedTrustedIssuer,
): Promise<Record<string, unknown>> {
  if (!entry.algorithms.includes(alg)) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      `issuer ${JSON.stringify(entry.issuer)} is not configured for alg ${alg}`,
    );
  }
  const kid = typeof header.kid === "string" && header.kid.length > 0 ? header.kid : null;
  let jwks = await resolveTrustedJwks(entry, false);
  if (
    kid !== null &&
    entry.jwksUrl !== undefined &&
    entry.jwksCache !== undefined &&
    !hasKid(jwks, kid)
  ) {
    jwks = await resolveTrustedJwks(entry, true);
  }
  const candidates = jwks.keys.filter((k) => isUsableIssuerKey(k, alg, kid));
  if (candidates.length === 0) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      `JWKS of issuer ${JSON.stringify(entry.issuer)} has no usable ${alg} key${kid === null ? "" : ` with kid ${JSON.stringify(kid)}`}`,
    );
  }

  let lastError = "no candidate key verified the signature";
  for (const candidate of candidates) {
    let payload: Uint8Array;
    try {
      const key = await importJWK(
        publicKeyMembers(candidate as unknown as Record<string, unknown>),
        alg,
      );
      const verified = await compactVerify(
        issuerJws,
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        key as any,
        { algorithms: [alg] },
      );
      payload = verified.payload;
    } catch (err) {
      lastError = (err as Error).message;
      continue;
    }
    let claims: unknown;
    try {
      claims = JSON.parse(new TextDecoder().decode(payload));
    } catch (err) {
      throw new MandateVerifyError(
        "invalid_mandate_format",
        `issuer JWT payload is not JSON: ${(err as Error).message}`,
      );
    }
    if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
      throw new MandateVerifyError(
        "invalid_mandate_format",
        "issuer JWT payload is not a JSON object",
      );
    }
    return claims as Record<string, unknown>;
  }
  throw new MandateVerifyError(
    "invalid_mandate_signature",
    `issuer JWT signature failed verification: ${lastError}`,
  );
}

export interface RoutedIssuerJwt {
  claims: Record<string, unknown>;
  /** The trusted issuer that verified the JWS; null for the OID4Pay AS. */
  trusted: ResolvedTrustedIssuer | null;
}

/**
 * Select the issuer profile from the unverified `iss`, then verify the
 * signature with that issuer's keys only. The OID4Pay AS is verified by
 * the caller's ML-DSA-65 verifier, never by this module; the `iss` of a
 * trusted issuer's verified payload must equal the routed one.
 */
export async function routeIssuerJwt(
  issuerJws: string,
  options: VerifyMandateWithTrustedIssuersOptions,
  trusted: Map<string, ResolvedTrustedIssuer>,
  verifyOid4PayIssuerJwt: (
    issuerJws: string,
    options: VerifyMandateOptions,
  ) => Promise<Record<string, unknown>>,
): Promise<RoutedIssuerJwt> {
  const header = decodeJwtHeader(issuerJws);
  const alg = header.alg;
  if (typeof alg !== "string" || !ROUTABLE_ALGORITHMS.includes(alg)) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      `issuer JWT alg ${JSON.stringify(alg)} is not in the credential algorithm whitelist`,
    );
  }
  if (!isAcceptedMandateTyp(header.typ)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `issuer JWT typ ${JSON.stringify(header.typ)} is not one of ${ACCEPTED_MANDATE_TYPS.join(", ")}`,
    );
  }
  if ("b64" in header) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "issuer JWT must not carry the b64 header parameter",
    );
  }

  const iss = readUnverifiedIssuer(issuerJws);
  if (asJwksConfigured(options) && iss === options.expectedIssuer) {
    return { claims: await verifyOid4PayIssuerJwt(issuerJws, options), trusted: null };
  }
  const entry = trusted.get(iss);
  if (entry === undefined) {
    throw new MandateVerifyError(
      "untrusted_issuer",
      `issuer ${JSON.stringify(iss)} is not in the configured trusted-issuer list`,
    );
  }
  const claims = await verifyTrustedIssuerJwt(issuerJws, header, alg, entry);
  if (claims["iss"] !== iss) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      "verified issuer JWT iss differs from the routed issuer",
    );
  }
  return { claims, trusted: entry };
}

// -------------------------------------------------------------------------
// Claims
// -------------------------------------------------------------------------

function validateTrustedIssuerClaims(
  claims: Record<string, unknown>,
  entry: ResolvedTrustedIssuer,
  options: VerifyMandateOptions,
): HolderBinding {
  const tolerance = options.iatToleranceSeconds ?? DEFAULT_IAT_TOLERANCE_SECONDS;
  const vct = claims["vct"];
  if (typeof vct !== "string" || vct.length === 0) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "credential vct missing or empty",
    );
  }
  if (vct === (options.expectedVct ?? DEFAULT_VCT) || vct.startsWith(OID4PAY_MANDATE_VCT_PREFIX)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `vct ${JSON.stringify(vct)} is an OID4Pay mandate type and is accepted only from the OID4Pay issuer`,
    );
  }
  if (entry.vcts !== null && !entry.vcts.includes(vct)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `vct ${JSON.stringify(vct)} is not accepted from issuer ${JSON.stringify(entry.issuer)}`,
    );
  }
  const sdAlg = claims["_sd_alg"];
  if (sdAlg !== undefined && sdAlg !== "sha-256") {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `_sd_alg ${JSON.stringify(sdAlg)} is not supported; only sha-256 is`,
    );
  }
  validateTemporalClaims(claims, tolerance);
  return resolveHolderBinding(claims, THIRD_PARTY_HOLDER_KEYS);
}

/** RFC 7519 section 4.1.3: an `aud` that is present must name this merchant. */
function checkCredentialAudience(
  claims: Record<string, unknown>,
  merchantAudience: string,
): string {
  if (claims["aud"] === undefined) {
    return merchantAudience;
  }
  return checkAudience(claims, merchantAudience);
}

/**
 * Amount, currency and payee claims from a trusted issuer must be well
 * formed when present, so a malformed value can never read as absent.
 */
function validateTransactionClaims(disclosed: Record<string, unknown>): void {
  const amount = disclosed["amount_minor"];
  if (
    amount !== undefined &&
    !(typeof amount === "number" && Number.isSafeInteger(amount) && amount >= 0)
  ) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "amount_minor must be a non-negative integer when present",
    );
  }
  const currency = disclosed["currency"];
  if (currency !== undefined && !(typeof currency === "string" && CURRENCY_CODE.test(currency))) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "currency must be a three-letter upper-case code when present",
    );
  }
  const payee = disclosed["merchant"];
  if (payee !== undefined && !(typeof payee === "string" && payee.length > 0)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "merchant must be a non-empty string when present",
    );
  }
}

function optionalString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

// -------------------------------------------------------------------------
// KB-JWT of a third-party holder key
// -------------------------------------------------------------------------

/**
 * Select the KB-JWT verification key. A header `jwk` is accepted only
 * when its thumbprint equals the credential's holder thumbprint;
 * without one, the issuer-signed `cnf.jwk` is the key.
 */
function resolveThirdPartyKbJwtKey(
  header: DecodedHeader,
  alg: string,
  ctx: KBJWTContext,
): Record<string, unknown> {
  const jwkObj = header.jwk;
  if (jwkObj === undefined || jwkObj === null) {
    const holderJwk = ctx.holderJwk ?? null;
    if (holderJwk === null) {
      throw new MandateVerifyError("kb_jwt_jwk_missing", "KB-JWT header missing jwk");
    }
    if (!keyMatchesAlgorithm(holderJwk, alg)) {
      throw new MandateVerifyError(
        "kb_jwt_jwk_kty_or_crv_rejected",
        `KB-JWT alg ${alg} does not match the cnf.jwk key type kty=${JSON.stringify(holderJwk["kty"])} crv=${JSON.stringify(holderJwk["crv"])}`,
      );
    }
    return holderJwk;
  }
  if (typeof jwkObj !== "object") {
    throw new MandateVerifyError("kb_jwt_jwk_missing", "KB-JWT header missing jwk");
  }
  const jwk = jwkObj as Record<string, unknown>;
  if ("d" in jwk || "k" in jwk) {
    throw new MandateVerifyError(
      "kb_jwt_jwk_has_private_material",
      "KB-JWT embedded JWK must carry public parameters only",
    );
  }
  if (!keyMatchesAlgorithm(jwk, alg)) {
    throw new MandateVerifyError(
      "kb_jwt_jwk_kty_or_crv_rejected",
      `KB-JWT alg ${alg} requires ${alg === "ES256" ? "EC/P-256" : "OKP/Ed25519"}, got kty=${JSON.stringify(jwk["kty"])} crv=${JSON.stringify(jwk["crv"])}`,
    );
  }

  let embeddedJkt: string;
  try {
    embeddedJkt = thirdPartyJktThumbprint(jwk);
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_thumbprint_failed",
      `could not compute JWK thumbprint: ${(err as Error).message}`,
    );
  }
  if (!constantTimeStringEq(embeddedJkt, ctx.holderJkt)) {
    throw new MandateVerifyError(
      "kb_jwt_jkt_mismatch",
      "embedded JWK thumbprint does not match the SD-JWT VC holder binding",
    );
  }
  return jwk;
}

async function verifyThirdPartyKbJwt(
  kbJwtCompact: string,
  ctx: KBJWTContext,
): Promise<void> {
  const header = decodeJwtHeader(kbJwtCompact);

  if (header.typ !== KB_JWT_TYP) {
    throw new MandateVerifyError(
      "kb_jwt_typ_mismatch",
      `expected typ=${KB_JWT_TYP}, got ${JSON.stringify(header.typ)}`,
    );
  }

  const alg = header.alg;
  if (typeof alg !== "string" || !(TRUSTED_ISSUER_ALGORITHMS as readonly string[]).includes(alg)) {
    throw new MandateVerifyError(
      "kb_jwt_alg_rejected",
      `only ${TRUSTED_ISSUER_ALGORITHMS.join(" or ")} accepted from a trusted issuer's holder, got ${JSON.stringify(alg)}`,
    );
  }

  const keyJwk = resolveThirdPartyKbJwtKey(header, alg, ctx);

  let holderKey: Awaited<ReturnType<typeof importJWK>>;
  try {
    holderKey = await importJWK(publicKeyMembers(keyJwk), alg);
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_jwk_import_failed",
      `KB-JWT JWK import failed: ${(err as Error).message}`,
    );
  }

  let verifiedPayload: Uint8Array;
  try {
    // compactVerify checks the signature only, so checkKbJwtClaims keeps
    // the explicit kb_jwt_iat_* codes; jose's jwtVerify would re-tag a
    // stale iat as a signature failure.
    const verified = await compactVerify(
      kbJwtCompact,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      holderKey as any,
      { algorithms: [alg] },
    );
    verifiedPayload = verified.payload;
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_signature_invalid",
      `KB-JWT signature failed verification: ${(err as Error).message}`,
    );
  }
  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(verifiedPayload));
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_payload_invalid",
      `KB-JWT payload is not valid JSON: ${(err as Error).message}`,
    );
  }
  checkKbJwtClaims(payload as Record<string, unknown>, ctx);
}

// -------------------------------------------------------------------------
// The trusted-issuer profile, end to end
// -------------------------------------------------------------------------

export interface TrustedCredentialInput {
  presentation: string;
  merchantAudience: string;
  options: VerifyMandateOptions;
  issuerClaims: Record<string, unknown>;
  entry: ResolvedTrustedIssuer;
  disclosures: string[];
  kbJwt: string;
}

/**
 * Finish verifying a credential whose issuer JWT a trusted issuer's key
 * has verified: its claims, the merchant audience, the disclosures, the
 * caller's pins and the KB-JWT, in the order the OID4Pay profile uses.
 */
export async function verifyTrustedCredential(
  input: TrustedCredentialInput,
): Promise<VerifiedTrustedCredential> {
  const { issuerClaims, options } = input;
  const binding = validateTrustedIssuerClaims(issuerClaims, input.entry, options);
  const audienceResolved = checkCredentialAudience(issuerClaims, input.merchantAudience);
  const disclosedClaims = unfoldDisclosures(issuerClaims, input.disclosures);
  validateTransactionClaims(disclosedClaims);
  checkOfferDigestPin(disclosedClaims, options);
  checkTransactionPins(disclosedClaims, options);

  await verifyThirdPartyKbJwt(input.kbJwt, {
    expectedAud: audienceResolved,
    expectedNonce: options.expectedNonce as string,
    holderJkt: binding.jkt,
    holderJwk: binding.jwk,
    sdHashInput: splitCompactWithoutKb(input.presentation),
    iatToleranceSeconds: options.iatToleranceSeconds ?? DEFAULT_IAT_TOLERANCE_SECONDS,
  });

  return {
    profile: "trusted_issuer",
    mandateId: optionalString(disclosedClaims["mandate_id"]),
    agentClientId: optionalString(disclosedClaims["agent_client_id"]),
    principalId: optionalString(disclosedClaims["sub"]),
    ...sharedResultFields(issuerClaims, disclosedClaims, binding.jkt, audienceResolved),
  };
}
