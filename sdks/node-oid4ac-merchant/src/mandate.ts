/**
 * Mandate verification entry point for the OID4Pay Node merchant SDK.
 *
 * The verifier:
 *
 * 1. Parse the compact presentation into issuer JWS + disclosures +
 *    KB-JWT.
 * 2. Verify the issuer JWS signature. An OID4Pay mandate is signed with
 *    ML-DSA-65 by a key in the AS JWKS (pre-fetched JWKS dict, JWKS URL
 *    the SDK should fetch, or a `JWKSCache`); any other alg is refused
 *    before a key is looked up. When the caller configures
 *    `trustedIssuers`, the credential `iss` selects the profile: the
 *    OID4Pay AS (`expectedIssuer`) or one configured trusted
 *    third-party issuer (trustedIssuers.ts). Any other `iss` is refused
 *    before a key is used.
 * 3. Validate the claims of the selected issuer profile. OID4Pay
 *    mandates keep every OID4AC claim requirement; credentials from a
 *    trusted issuer are checked for the claims they share with it.
 * 4. Confirm the merchant audience.
 * 5. Unfold the SD-JWT disclosures into a flat claim map.
 * 6. Verify the Key-Binding JWT against the holder key the credential
 *    binds through `cnf.jkt` or `cnf.jwk`: an AKP ML-DSA-65 key for an
 *    OID4Pay mandate.
 */

import { MandateVerifyError } from "./errors.js";
import type { JWKSet } from "./jwk.js";
import { fetchJwks } from "./jwks.js";
import {
  ALG as ML_DSA_65,
  KTY as AKP,
  jwkThumbprint,
  publicKeyFromJwk,
  verifyCompact,
} from "./mldsa.js";
import {
  DEFAULT_IAT_TOLERANCE_SECONDS,
  DEFAULT_OID4AC_VERSION,
  DEFAULT_VCT,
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
import {
  ACCEPTED_MANDATE_TYPS,
  MANDATE_SIGNING_ALGORITHM,
  decodeJwtHeader,
  isAcceptedMandateTyp,
  parsePresentation,
  splitCompactWithoutKb,
  unfoldDisclosures,
  verifyKbJwt,
} from "./sdJwt.js";
// Trusted third-party issuers. Removing that path removes
// this import, the trustedIssuers branch of verifyMandate and its
// overload; see the header of trustedIssuers.ts.
import {
  resolveTrustedIssuers,
  routeIssuerJwt,
  verifyTrustedCredential,
  type VerifiedTrustedCredential,
  type VerifyMandateWithTrustedIssuersOptions,
} from "./trustedIssuers.js";

export type MandateProfile = "oid4ac" | "trusted_issuer";

/** A mandate issued by the OID4Pay Authorization Server. */
export interface VerifiedMandate {
  profile: "oid4ac";
  issuer: string;
  vct: string;
  mandateId: string;
  agentClientId: string;
  principalId: string;
  amountMinor: number | null;
  currency: string | null;
  merchant: string | null;
  lineItems: unknown[] | null;
  /** RFC 7638 thumbprint of the holder key. */
  cnfJkt: string;
  audienceResolved: string;
  offerDigest: string | null;
  issuedAt: number;
  expiresAt: number;
  verifiedAt: string;
  issuerClaims: Record<string, unknown>;
  disclosedClaims: Record<string, unknown>;
}

/**
 * An OID4Pay holder is bound to an AKP ML-DSA-65 key. A `cnf.jwk` of
 * any other type (for example an Ed25519 or P-256 key) is
 * refused, so the KB-JWT can never be checked against it.
 */
const OID4AC_HOLDER_KEYS: HolderKeyRule = {
  refuse(jwk) {
    if (jwk["kty"] === AKP && jwk["alg"] === ML_DSA_65) {
      return null;
    }
    return `mandate cnf.jwk must be an ${AKP} ${ML_DSA_65} key, got kty=${JSON.stringify(jwk["kty"])} alg=${JSON.stringify(jwk["alg"])}`;
  },
  thumbprint: (jwk) => jwkThumbprint(jwk),
};

async function resolveJwks(
  options: VerifyMandateOptions,
  forceRefresh: boolean,
): Promise<JWKSet> {
  if (options.jwks !== undefined) {
    return options.jwks;
  }
  if (options.jwksUrl !== undefined && options.jwksCache !== undefined) {
    try {
      return await options.jwksCache.get(options.jwksUrl, { forceRefresh });
    } catch (err) {
      throw new MandateVerifyError(
        "jwks_fetch_failed",
        (err as Error).message,
        { cause: err },
      );
    }
  }
  if (options.jwksUrl !== undefined) {
    try {
      return await fetchJwks(options.jwksUrl);
    } catch (err) {
      throw new MandateVerifyError(
        "jwks_fetch_failed",
        (err as Error).message,
        { cause: err },
      );
    }
  }
  throw new MandateVerifyError(
    "jwks_missing",
    "verifyMandate requires one of jwks, jwksUrl, or jwksCache+jwksUrl",
  );
}

function hasKid(jwks: JWKSet, kid: string): boolean {
  return jwks.keys.some(
    (k) => k !== null && typeof k === "object" && k.kid === kid,
  );
}

/**
 * The public key of an AS JWKS member that may verify a mandate, or null
 * when the member is not one.
 *
 * A keyset is parsed by skipping, not by refusing: the AS JWKS also
 * publishes an X25519 `use: "enc"` key (audit export), and a JWKS may
 * carry other keys, so a member that is not an AKP ML-DSA-65 signing key
 * (an OKP or EC key, a `use` other than `sig`, `key_ops` without
 * `verify`, private material, a malformed `pub`) is passed over here. The
 * caller refuses only when the members its kid resolves to hold no
 * usable key.
 */
function mandateVerificationKey(member: unknown): Uint8Array | null {
  if (member === null || typeof member !== "object") {
    return null;
  }
  const jwk = member as Record<string, unknown>;
  if (typeof jwk["use"] === "string" && jwk["use"] !== "sig") {
    return null;
  }
  if (Array.isArray(jwk["key_ops"]) && !(jwk["key_ops"] as unknown[]).includes("verify")) {
    return null;
  }
  try {
    return publicKeyFromJwk(jwk);
  } catch {
    return null;
  }
}

function describeKeyTypes(members: readonly unknown[]): string {
  const kinds = new Set<string>();
  for (const member of members) {
    if (member !== null && typeof member === "object") {
      const jwk = member as Record<string, unknown>;
      kinds.add(`kty=${JSON.stringify(jwk["kty"])} alg=${JSON.stringify(jwk["alg"])} use=${JSON.stringify(jwk["use"])}`);
    }
  }
  return [...kinds].join("; ");
}

/**
 * Verify the issuer JWT of an OID4Pay mandate: ML-DSA-65 only.
 *
 * The alg gate runs on the decoded header before the AS JWKS is fetched
 * or a key is looked at, so a mandate signed under EdDSA, ES256,
 * an HMAC or `none` is refused with
 * `invalid_mandate_signature` whatever keys the JWKS holds.
 */
async function verifyIssuerJwt(
  issuerJws: string,
  options: VerifyMandateOptions,
): Promise<Record<string, unknown>> {
  const header = decodeJwtHeader(issuerJws);
  if (header.alg !== MANDATE_SIGNING_ALGORITHM) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      `issuer JWT alg ${JSON.stringify(header.alg)} is not in the mandate algorithm whitelist; OID4Pay mandates are signed with ${MANDATE_SIGNING_ALGORITHM} only`,
    );
  }
  if (!isAcceptedMandateTyp(header.typ)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `issuer JWT typ ${JSON.stringify(header.typ)} is not one of ${ACCEPTED_MANDATE_TYPS.join(", ")}`,
    );
  }
  // RFC 7515 section 4.1.11: a critical extension this verifier does not
  // implement must fail the JWS. None is implemented, so any crit does.
  if ("crit" in header) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      "issuer JWT carries crit; no critical header extension is supported",
    );
  }

  const kid = typeof header.kid === "string" && header.kid.length > 0 ? header.kid : null;
  let jwks = await resolveJwks(options, false);
  if (kid !== null && !hasKid(jwks, kid)) {
    if (options.jwksUrl !== undefined && options.jwksCache !== undefined) {
      jwks = await resolveJwks(options, true);
    }
    if (!hasKid(jwks, kid)) {
      throw new MandateVerifyError(
        "invalid_mandate_signature",
        `issuer JWT kid ${JSON.stringify(kid)} is not in the AS JWKS`,
      );
    }
  }

  const members: unknown[] =
    kid === null
      ? jwks.keys
      : jwks.keys.filter((k) => k !== null && typeof k === "object" && k.kid === kid);
  const keys: Uint8Array[] = [];
  for (const member of members) {
    const key = mandateVerificationKey(member);
    if (key !== null) {
      keys.push(key);
    }
  }
  if (keys.length === 0) {
    const where = kid === null ? "the AS JWKS" : `AS JWKS kid ${JSON.stringify(kid)}`;
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      `${where} holds no usable ${ML_DSA_65} signing key (found ${describeKeyTypes(members) || "no keys"}); OID4AC keys are kty=${AKP} alg=${ML_DSA_65}, and Ed25519 or P-256 keys are refused`,
    );
  }

  let payload: Uint8Array | null = null;
  let lastError = "no candidate key verified the signature";
  for (const key of keys) {
    try {
      // verifyCompact checks the signature only, so validateIssuerClaims
      // owns exp / nbf / iat and an expired mandate surfaces as
      // invalid_mandate_claims rather than as a signature failure.
      payload = verifyCompact(issuerJws, () => key).payload;
      break;
    } catch (err) {
      lastError = (err as Error).message;
    }
  }
  if (payload === null) {
    throw new MandateVerifyError(
      "invalid_mandate_signature",
      `issuer JWT signature failed verification: ${lastError}`,
    );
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

function validateIssuerClaims(
  claims: Record<string, unknown>,
  options: VerifyMandateOptions,
): HolderBinding {
  const expectedVct = options.expectedVct ?? DEFAULT_VCT;
  const expectedVersion = options.expectedOid4acVersion ?? DEFAULT_OID4AC_VERSION;
  const tolerance = options.iatToleranceSeconds ?? DEFAULT_IAT_TOLERANCE_SECONDS;

  const iss = claims["iss"];
  if (typeof iss !== "string" || iss.length === 0) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate iss missing or empty",
    );
  }
  if (options.expectedIssuer !== undefined && iss !== options.expectedIssuer) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `mandate iss ${JSON.stringify(iss)} does not match expected ${JSON.stringify(options.expectedIssuer)}`,
    );
  }

  if (claims["vct"] !== expectedVct) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `mandate vct ${JSON.stringify(claims["vct"])} does not match ${JSON.stringify(expectedVct)}`,
    );
  }

  if (claims["oid4ac_version"] !== expectedVersion) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `mandate oid4ac_version ${JSON.stringify(claims["oid4ac_version"])} does not match ${JSON.stringify(expectedVersion)}`,
    );
  }

  validateTemporalClaims(claims, tolerance);
  const binding = resolveHolderBinding(claims, OID4AC_HOLDER_KEYS);

  for (const field of ["mandate_id", "agent_client_id", "sub"]) {
    const value = claims[field];
    if (typeof value !== "string" || value.length === 0) {
      throw new MandateVerifyError(
        "invalid_mandate_claims",
        `mandate ${field} missing or empty`,
      );
    }
  }
  return binding;
}

function isNonEmptyString(value: unknown): boolean {
  return typeof value === "string" && value.length > 0;
}

/**
 * The options every verification needs, checked before any network or
 * crypto work: the issuer to trust (the AS issuer, or a non-empty
 * trusted-issuer list) and the nonce the verifier issued.
 */
function requireMandateOptions(options: VerifyMandateWithTrustedIssuersOptions): void {
  if (options === null || typeof options !== "object") {
    throw new MandateVerifyError(
      "invalid_options",
      "verifyMandate options must be an object with expectedIssuer and expectedNonce",
    );
  }
  const hasIssuer = isNonEmptyString(options.expectedIssuer);
  const hasTrustedList =
    Array.isArray(options.trustedIssuers) && options.trustedIssuers.length > 0;
  const asKeysConfigured = options.jwks !== undefined || options.jwksUrl !== undefined;
  if (!hasIssuer && (!hasTrustedList || asKeysConfigured)) {
    throw new MandateVerifyError(
      "invalid_options",
      "expectedIssuer is required (or a non-empty trustedIssuers list): a verifier never accepts an iss it was not configured with",
    );
  }
  if (!isNonEmptyString(options.expectedNonce)) {
    throw new MandateVerifyError(
      "invalid_options",
      "expectedNonce is required: the KB-JWT nonce must be checked on every presentation",
    );
  }
}

/**
 * Verify an SD-JWT VC mandate presentation.
 *
 * `expectedIssuer` (or a non-empty `trustedIssuers` list) and
 * `expectedNonce` are required; a missing one raises
 * `invalid_options` before any key is fetched.
 *
 * Without `trustedIssuers` only mandates of the OID4Pay AS are accepted:
 * issuer JWT and KB-JWT both ML-DSA-65. With `trustedIssuers`,
 * credentials of those third-party issuers are accepted too (under
 * their own algorithms) and the result carries `profile` to
 * tell them apart.
 */
export function verifyMandate(
  presentation: string,
  merchantAudience: string,
  options: VerifyMandateOptions & { trustedIssuers?: undefined },
): Promise<VerifiedMandate>;
export function verifyMandate(
  presentation: string,
  merchantAudience: string,
  options: VerifyMandateWithTrustedIssuersOptions,
): Promise<VerifiedMandate | VerifiedTrustedCredential>;
export async function verifyMandate(
  presentation: string,
  merchantAudience: string,
  options: VerifyMandateWithTrustedIssuersOptions,
): Promise<VerifiedMandate | VerifiedTrustedCredential> {
  requireMandateOptions(options);
  if (typeof presentation !== "string" || presentation.length === 0) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "presentation must be a non-empty string",
    );
  }
  if (typeof merchantAudience !== "string" || merchantAudience.length === 0) {
    throw new MandateVerifyError(
      "audience_mismatch",
      "merchantAudience must be a non-empty string",
    );
  }
  const trustedIssuers =
    options.trustedIssuers === undefined ? null : resolveTrustedIssuers(options);

  const { issuerJws, disclosures, kbJwt } = parsePresentation(presentation);
  let issuerClaims: Record<string, unknown>;
  if (trustedIssuers === null) {
    issuerClaims = await verifyIssuerJwt(issuerJws, options);
  } else {
    const routed = await routeIssuerJwt(issuerJws, options, trustedIssuers, verifyIssuerJwt);
    if (routed.trusted !== null) {
      return await verifyTrustedCredential({
        presentation,
        merchantAudience,
        options,
        issuerClaims: routed.claims,
        entry: routed.trusted,
        disclosures,
        kbJwt,
      });
    }
    issuerClaims = routed.claims;
  }

  const binding = validateIssuerClaims(issuerClaims, options);
  const audienceResolved = checkAudience(issuerClaims, merchantAudience);
  const disclosedClaims = unfoldDisclosures(issuerClaims, disclosures);
  checkOfferDigestPin(disclosedClaims, options);
  checkTransactionPins(disclosedClaims, options);

  await verifyKbJwt(kbJwt, {
    expectedAud: audienceResolved,
    expectedNonce: options.expectedNonce as string,
    holderJkt: binding.jkt,
    holderJwk: binding.jwk,
    sdHashInput: splitCompactWithoutKb(presentation),
    iatToleranceSeconds: options.iatToleranceSeconds ?? DEFAULT_IAT_TOLERANCE_SECONDS,
  });

  return {
    profile: "oid4ac",
    mandateId: issuerClaims["mandate_id"] as string,
    agentClientId: issuerClaims["agent_client_id"] as string,
    principalId: issuerClaims["sub"] as string,
    ...sharedResultFields(issuerClaims, disclosedClaims, binding.jkt, audienceResolved),
  };
}
