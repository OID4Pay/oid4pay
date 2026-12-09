// Browse a merchant's signed catalog and verify it.
//
// The directory proxies the merchant's catalog page with its detached
// ML-DSA-65 signature carried in the body (signature, signature_input,
// content_digest). Here the agent checks that signature itself, against
// the JWKS of the merchant's verified directory registration, before the
// catalog reaches the model:
//
//   - the catalog names a merchant that the directory lists as verified,
//     and that registration is the merchant the caller asked for;
//   - when the registration publishes a catalog_url, the catalog carries
//     the same one;
//   - the catalog has not expired, and its content digest and signature
//     (RFC 9421 base over the catalog without its three signature members,
//     alg ml-dsa-65, at most 600 s of lifetime) verify.

import { createHash } from "node:crypto";

import { canonicalJsonBytes } from "./canonicalJson.js";
import {
  browseMerchant,
  type DiscoveryClientConfig,
  type SignedCatalog,
} from "./discovery.js";
import {
  fetchMerchantJwks,
  findMerchantRegistration,
  verifySignedBody,
} from "./orderOffer.js";

export const CATALOG_CONTEXT_IRI =
  "https://oid4pay.com/contexts/oid4ac-catalog/v1";
const CATALOG_MAX_LIFETIME_SECONDS = 600;

export class CatalogVerificationError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "CatalogVerificationError";
  }
}

export interface VerifiedCatalogPage extends SignedCatalog {
  signature_verified: true;
  verified_key_id: string;
}

function parseUtc(value: unknown, field: string): number {
  if (typeof value !== "string" || !value.endsWith("Z")) {
    throw new CatalogVerificationError(
      "catalog_malformed",
      `${field} must be an RFC 3339 UTC time`,
    );
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new CatalogVerificationError(
      "catalog_malformed",
      `${field} is not a time`,
    );
  }
  return Math.floor(ms / 1000);
}

/**
 * Verify the catalog page the directory returned for `merchantId`. Throws
 * CatalogVerificationError, or OrderOfferError for a bad signature.
 */
export async function verifyCatalogPage(
  merchantId: string,
  catalog: SignedCatalog,
  config?: DiscoveryClientConfig,
  now: number = Math.floor(Date.now() / 1000),
): Promise<VerifiedCatalogPage> {
  if (catalog["@context"] !== CATALOG_CONTEXT_IRI) {
    throw new CatalogVerificationError(
      "catalog_context_mismatch",
      `@context ${JSON.stringify(catalog["@context"])} is not ${CATALOG_CONTEXT_IRI}`,
    );
  }
  if (typeof catalog.merchant !== "string" || catalog.merchant.length === 0) {
    throw new CatalogVerificationError(
      "catalog_malformed",
      "the catalog names no merchant",
    );
  }
  if (typeof catalog.catalog_url !== "string" || catalog.catalog_url.length === 0) {
    throw new CatalogVerificationError(
      "catalog_malformed",
      "the catalog carries no catalog_url",
    );
  }
  const registration = await findMerchantRegistration(catalog.merchant, config);
  if (registration.id !== merchantId) {
    throw new CatalogVerificationError(
      "catalog_merchant_mismatch",
      `the catalog is for ${catalog.merchant}, which is not merchant ${merchantId}`,
    );
  }
  if (
    typeof registration.catalog_url === "string" &&
    registration.catalog_url.length > 0 &&
    registration.catalog_url !== catalog.catalog_url
  ) {
    throw new CatalogVerificationError(
      "catalog_url_mismatch",
      "the catalog_url differs from the one in the merchant's directory registration",
    );
  }
  const expiresAt = parseUtc(catalog["expires_at"], "expires_at");
  const generatedAt = parseUtc(catalog["generated_at"], "generated_at");
  if (expiresAt <= now) {
    throw new CatalogVerificationError(
      "catalog_expired",
      `the catalog expired at ${expiresAt}`,
    );
  }
  if (
    expiresAt - generatedAt <= 0 ||
    expiresAt - generatedAt > CATALOG_MAX_LIFETIME_SECONDS
  ) {
    throw new CatalogVerificationError(
      "catalog_malformed",
      "expires_at minus generated_at must be in (0, 600] seconds",
    );
  }
  const integrity: Record<string, unknown> = { ...catalog };
  delete integrity["signature"];
  delete integrity["signature_input"];
  delete integrity["content_digest"];
  const digest = `sha-256=:${createHash("sha256")
    .update(canonicalJsonBytes(integrity))
    .digest("base64")}:`;
  if (catalog.content_digest !== digest) {
    throw new CatalogVerificationError(
      "catalog_body_digest_mismatch",
      "content_digest does not match the canonical catalog body",
    );
  }
  const jwks = await fetchMerchantJwks(registration, config?.fetchImpl);
  const verified = verifySignedBody({
    body: integrity,
    headers: {
      signatureInput: catalog.signature_input,
      signature: catalog.signature,
      contentDigest: catalog.content_digest,
      contentType: "application/json",
    },
    targetUri: catalog.catalog_url,
    jwks,
    now,
    maxLifetimeSeconds: CATALOG_MAX_LIFETIME_SECONDS,
  });
  return { ...catalog, signature_verified: true, verified_key_id: verified.keyId };
}

/**
 * Fetch a merchant's catalog preview from the directory and verify its
 * signature. Use this, not browseMerchant, wherever the catalog reaches a
 * model.
 */
export async function browseVerifiedMerchant(
  merchantId: string,
  config?: DiscoveryClientConfig,
  now?: number,
): Promise<VerifiedCatalogPage> {
  const catalog = await browseMerchant(merchantId, config);
  return verifyCatalogPage(merchantId, catalog, config, now);
}
