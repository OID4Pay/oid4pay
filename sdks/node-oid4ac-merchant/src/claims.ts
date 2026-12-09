/**
 * Claim checks shared by the two mandate profiles: the OID4Pay `oid4ac`
 * profile (mandate.ts) and the trusted third-party issuer path
 * (trustedIssuers.ts). They live here, not in mandate.ts, so the
 * trusted-issuer module depends only on shared code and can be removed on
 * its own. No key or algorithm rule lives here: each profile owns its own.
 */

import { MandateVerifyError } from "./errors.js";
import type { JWKSet } from "./jwk.js";
import type { JWKSCache } from "./jwks.js";

export const DEFAULT_VCT = "https://schema.oid4pay.com/oid4ac/mandate/v1";
export const DEFAULT_OID4AC_VERSION = "1.0";
export const DEFAULT_IAT_TOLERANCE_SECONDS = 60;

/** Every OID4Pay mandate type version lives under this prefix. */
export const OID4PAY_MANDATE_VCT_PREFIX = "https://schema.oid4pay.com/oid4ac/mandate/";

export interface VerifyMandateOptions {
  /** Pre-fetched JWKS document. Mutually exclusive with jwksUrl. */
  jwks?: JWKSet;
  /** AS JWKS URL. The SDK fetches the document over HTTPS. */
  jwksUrl?: string;
  /** Optional cache for repeated verifications. Used with jwksUrl. */
  jwksCache?: JWKSCache;
  /**
   * The expected `iss` claim. Required (unless `trustedIssuers` is a
   * non-empty list): an `iss` outside the configured set is never accepted.
   */
  expectedIssuer?: string;
  /** Expected `vct` claim. Defaults to the OID4Pay schema URL. */
  expectedVct?: string;
  /** Expected `oid4ac_version` claim. Defaults to "1.0". */
  expectedOid4acVersion?: string;
  /**
   * The KB-JWT nonce the merchant issued for this presentation.
   * Required: the nonce is checked on every presentation.
   */
  expectedNonce?: string;
  /** Expected disclosed `offer_digest`. The merchant pins this per-offer. */
  expectedOfferDigest?: string;
  /**
   * Expected `amount_minor`. When set, the credential must carry an
   * equal value, plain or disclosed.
   */
  expectedAmountMinor?: number;
  /** Expected `currency`. When set, the credential must carry it. */
  expectedCurrency?: string;
  /** Expected payee (the `merchant` claim). When set, the credential must carry it. */
  expectedPayee?: string;
  /** Acceptable clock skew on the mandate and KB-JWT `iat`. */
  iatToleranceSeconds?: number;
}

/** The holder key a credential binds, by thumbprint and, with `cnf.jwk`, by key. */
export interface HolderBinding {
  jkt: string;
  jwk: Record<string, unknown> | null;
}

/**
 * The key rule a profile applies to `cnf.jwk`: which key types bind a
 * holder, and how their RFC 7638 thumbprint is computed.
 */
export interface HolderKeyRule {
  /** Why this `cnf.jwk` is refused, or null when its key type binds a holder. */
  refuse(jwk: Record<string, unknown>): string | null;
  /** RFC 7638 thumbprint of an accepted key; throws on a malformed one. */
  thumbprint(jwk: Record<string, unknown>): string;
}

/**
 * Resolve the holder key binding from `cnf`. `cnf.jkt` (RFC 9449) names
 * the key by its RFC 7638 thumbprint; `cnf.jwk` (RFC 7800) carries the
 * public key, whose thumbprint is computed here under the profile's key
 * rule. A credential that carries both must have them agree.
 */
export function resolveHolderBinding(
  claims: Record<string, unknown>,
  rule: HolderKeyRule,
): HolderBinding {
  const cnf = claims["cnf"];
  if (cnf === null || typeof cnf !== "object") {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate cnf missing; the KB-JWT cannot be bound to a holder without cnf.jkt or cnf.jwk",
    );
  }
  const confirmation = cnf as Record<string, unknown>;
  const jkt = confirmation["jkt"];
  const jwk = confirmation["jwk"];
  if (jkt !== undefined && typeof jkt !== "string") {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate cnf.jkt must be a string",
    );
  }
  if (jkt === undefined && jwk === undefined) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate cnf.jkt missing; the KB-JWT cannot be bound to a holder without it",
    );
  }
  if (jwk === undefined) {
    return { jkt: jkt as string, jwk: null };
  }

  if (jwk === null || typeof jwk !== "object" || Array.isArray(jwk)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate cnf.jwk must be a JSON object",
    );
  }
  const holderJwk = jwk as Record<string, unknown>;
  if ("d" in holderJwk || "k" in holderJwk || "priv" in holderJwk) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate cnf.jwk must carry public parameters only",
    );
  }
  const refusal = rule.refuse(holderJwk);
  if (refusal !== null) {
    throw new MandateVerifyError("invalid_mandate_claims", refusal);
  }
  let thumbprint: string;
  try {
    thumbprint = rule.thumbprint(holderJwk);
  } catch (err) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `mandate cnf.jwk thumbprint failed: ${(err as Error).message}`,
    );
  }
  if (jkt !== undefined && jkt !== thumbprint) {
    throw new MandateVerifyError(
      "holder_binding_mismatch",
      "mandate cnf.jkt does not match the RFC 7638 thumbprint of cnf.jwk",
    );
  }
  return { jkt: thumbprint, jwk: holderJwk };
}

export function validateTemporalClaims(
  claims: Record<string, unknown>,
  tolerance: number,
): void {
  const now = Math.floor(Date.now() / 1000);
  const iat = claims["iat"];
  if (typeof iat !== "number" || !Number.isInteger(iat)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate iat missing or non-integer",
    );
  }
  if (iat > now + tolerance) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `mandate iat ${iat} is in the future (now=${now}, tolerance=${tolerance}s)`,
    );
  }

  const exp = claims["exp"];
  if (typeof exp !== "number" || !Number.isInteger(exp)) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      "mandate exp missing or non-integer",
    );
  }
  if (exp <= now) {
    throw new MandateVerifyError(
      "invalid_mandate_claims",
      `mandate has expired (exp=${exp}, now=${now})`,
    );
  }

  // RFC 7519 sec 4.1.5: the `nbf` claim identifies the time before which
  // the JWT MUST NOT be accepted for processing. RFC 7519 requires
  // verifiers to honour `nbf` when present. The Authorization Server
  // issuer stamps `nbf == iat` on every mandate today; this gate
  // provides defence in depth in case a future revision introduces a
  // delayed-payment or scheduled-authorization use case with
  // `nbf > iat`. Tolerance reuses the same clock-skew knob as `iat`.
  //
  // JSON-number coercion contract: per RFC 7519 sec 2, NumericDate is a
  // JSON numeric value. RFC 8259 sec 6 defines JSON numbers without
  // distinguishing integer from float syntax; the JavaScript runtime
  // collapses `JSON.parse("1700000000.0")` to the integer 1700000000
  // (`Number.isInteger` returns true), so this verifier transparently
  // accepts the float-that-round-trips-integer form. The `Number.isInteger`
  // guard here rejects only true non-integers (`1700000000.5`, NaN,
  // Infinity) and booleans (`Number.isInteger(true)` is false).
  const nbf = claims["nbf"];
  if (nbf !== undefined && nbf !== null) {
    if (typeof nbf !== "number" || !Number.isInteger(nbf)) {
      throw new MandateVerifyError(
        "invalid_mandate_claims",
        `mandate nbf must be integer when present; got ${typeof nbf}`,
      );
    }
    if (nbf > now + tolerance) {
      throw new MandateVerifyError(
        "invalid_mandate_claims",
        `mandate not yet valid (nbf=${nbf}, now=${now}, tolerance=${tolerance}s)`,
      );
    }
  }
}

export function checkAudience(
  claims: Record<string, unknown>,
  merchantAudience: string,
): string {
  const aud = claims["aud"];
  if (typeof aud === "string") {
    if (aud !== merchantAudience) {
      throw new MandateVerifyError(
        "audience_mismatch",
        `mandate aud ${JSON.stringify(aud)} does not match request audience ${JSON.stringify(merchantAudience)}`,
      );
    }
    return aud;
  }
  if (Array.isArray(aud)) {
    if (!aud.includes(merchantAudience)) {
      throw new MandateVerifyError(
        "audience_mismatch",
        `mandate aud ${JSON.stringify(aud)} does not include request audience ${JSON.stringify(merchantAudience)}`,
      );
    }
    return merchantAudience;
  }
  throw new MandateVerifyError(
    "invalid_mandate_claims",
    `mandate aud must be string or array of strings, got ${typeof aud}`,
  );
}

export function checkOfferDigestPin(
  disclosed: Record<string, unknown>,
  options: VerifyMandateOptions,
): void {
  if (options.expectedOfferDigest === undefined) {
    return;
  }
  const actual = disclosed["offer_digest"];
  if (actual !== options.expectedOfferDigest) {
    throw new MandateVerifyError(
      "offer_digest_mismatch",
      `disclosed offer_digest ${JSON.stringify(actual)} does not match expected ${JSON.stringify(options.expectedOfferDigest)}`,
    );
  }
}

export function checkTransactionPins(
  disclosed: Record<string, unknown>,
  options: VerifyMandateOptions,
): void {
  if (
    options.expectedAmountMinor !== undefined &&
    disclosed["amount_minor"] !== options.expectedAmountMinor
  ) {
    throw new MandateVerifyError(
      "amount_mismatch",
      `amount_minor ${JSON.stringify(disclosed["amount_minor"])} does not match expected ${JSON.stringify(options.expectedAmountMinor)}`,
    );
  }
  if (
    options.expectedCurrency !== undefined &&
    disclosed["currency"] !== options.expectedCurrency
  ) {
    throw new MandateVerifyError(
      "currency_mismatch",
      `currency ${JSON.stringify(disclosed["currency"])} does not match expected ${JSON.stringify(options.expectedCurrency)}`,
    );
  }
  if (options.expectedPayee !== undefined && disclosed["merchant"] !== options.expectedPayee) {
    throw new MandateVerifyError(
      "payee_mismatch",
      `merchant ${JSON.stringify(disclosed["merchant"])} does not match expected payee ${JSON.stringify(options.expectedPayee)}`,
    );
  }
}

/** The result members both profiles fill the same way. */
export interface SharedResultFields {
  issuer: string;
  vct: string;
  amountMinor: number | null;
  currency: string | null;
  merchant: string | null;
  lineItems: unknown[] | null;
  cnfJkt: string;
  audienceResolved: string;
  offerDigest: string | null;
  issuedAt: number;
  expiresAt: number;
  verifiedAt: string;
  issuerClaims: Record<string, unknown>;
  disclosedClaims: Record<string, unknown>;
}

export function sharedResultFields(
  issuerClaims: Record<string, unknown>,
  disclosedClaims: Record<string, unknown>,
  cnfJkt: string,
  audienceResolved: string,
): SharedResultFields {
  const verifiedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const lineItemsRaw = disclosedClaims["line_items"];
  const lineItems = Array.isArray(lineItemsRaw) ? lineItemsRaw : null;
  const offerDigestRaw = disclosedClaims["offer_digest"];
  const offerDigest = typeof offerDigestRaw === "string" ? offerDigestRaw : null;
  const amountMinorRaw = disclosedClaims["amount_minor"];
  const amountMinor =
    typeof amountMinorRaw === "number" ? amountMinorRaw : null;
  const currencyRaw = disclosedClaims["currency"];
  const currency = typeof currencyRaw === "string" ? currencyRaw : null;
  const merchantRaw = disclosedClaims["merchant"];
  const merchant = typeof merchantRaw === "string" ? merchantRaw : null;
  return {
    issuer: issuerClaims["iss"] as string,
    vct: issuerClaims["vct"] as string,
    amountMinor,
    currency,
    merchant,
    lineItems,
    cnfJkt,
    audienceResolved,
    offerDigest,
    issuedAt: issuerClaims["iat"] as number,
    expiresAt: issuerClaims["exp"] as number,
    verifiedAt,
    issuerClaims,
    disclosedClaims,
  };
}
