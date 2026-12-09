/**
 * OID4AC catalog protocol serving + verification (Node).
 *
 * This module verifies merchant catalog pages and, for servers, signs
 * them. The catalog protocol specifies a per-merchant catalog endpoint
 * hosted
 * at `/.well-known/oid4ac-catalog`; the endpoint emits a JSON-LD
 * `OID4ACCatalog` body signed with the merchant's ML-DSA-65 key
 * (RFC 9421, `alg="ml-dsa-65"`).
 *
 * The SDK ships:
 *
 *  - `serveCatalog`: emits a signed catalog page. Reuses the same
 *    canonical body and RFC 9421 base assembly the Offer signer
 *    uses (the merchant uses one signing key for both Offer and
 *    catalog endpoints).
 *  - `verifyCatalog`: fetches the merchant JWKS, verifies the
 *    detached RFC 9421 signature carried inside the body, refuses
 *    any expired catalog, returns a parsed `VerifiedCatalog`.
 *  - `pickInStock` / `pickCheapestMatching`: small selection
 *    helpers an agent uses after a verified fetch.
 */

import { createHash, randomBytes } from "node:crypto";
import { OfferVerifyError } from "./errors.js";
import type { JWKSet } from "./jwk.js";
import { fetchJwks, JWKSCache } from "./jwks.js";
import {
  HTTP_SIG_ALG,
  MlDsaKeyError,
  keyPairFromPrivateJwk,
  sign as mlDsaSign,
  type AkpPrivateJwk,
  type MlDsaKeyPair,
} from "./mldsa.js";
import {
  buildSignatureBase,
  DEFAULT_OFFER_CREATED_SKEW_SECONDS,
  MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
  OfferSignatureHeaders,
  verifySignedBody,
  type JWKSLoader,
} from "./offer.js";

export const CATALOG_CONTEXT_IRI =
  "https://oid4pay.com/contexts/oid4ac-catalog/v1";

export const CATALOG_TYPE = "OID4ACCatalog";

export const CATALOG_VERSION = "1.0";

export const DEFAULT_CATALOG_TTL_SECONDS = 300;

export const DEFAULT_CATALOG_PAGE_SIZE = 50;

export const DEFAULT_CATALOG_PATH = "/.well-known/oid4ac-catalog";

export interface CatalogItem {
  sku: string;
  name: string;
  amountMinor: number;
  currency: string;
  inStock: boolean;
  /**
   * Relative or absolute URL agents follow to fetch the
   * individually-signed Offer body for this SKU.
   */
  offerUrl: string;
  imageUrl?: string;
  description?: string;
}

export interface CatalogPage {
  number: number;
  size: number;
  totalPages: number;
  totalItems: number;
}

export interface VerifiedCatalog {
  merchant: string;
  version: string;
  /** UNIX seconds. */
  generatedAt: number;
  /** UNIX seconds. */
  expiresAt: number;
  page: CatalogPage;
  next: string | null;
  items: CatalogItem[];
  keyid: string;
  alg: string;
}

export interface ServeCatalogOptions {
  merchantAudience: string;
  items: CatalogItem[];
  /**
   * The merchant's ML-DSA-65 signing key as an AKP private JWK:
   * `{"kty":"AKP","alg":"ML-DSA-65","pub":...,"priv":...}`, where `priv`
   * is the base64url 32-byte seed (`privateJwk(generateKeyPair())`).
   * The same key signs offers; its public JWK (`publicJwk`) goes in the
   * merchant JWKS. Ed25519 and P-256 keys (a Node `KeyObject`, an OKP or
   * EC JWK) are refused.
   */
  merchantSigningKey: AkpPrivateJwk | Record<string, unknown>;
  keyid: string;
  page?: number;
  pageSize?: number;
  catalogUrl?: string;
  ttlSeconds?: number;
  now?: number;
  label?: string;
}

export interface VerifyCatalogOptions {
  /**
   * The merchant the caller meant to read the catalog of. Required:
   * a catalog signed for another merchant is refused.
   */
  expectedMerchant?: string;
  /**
   * The URL the caller fetched the catalog from. When given, the
   * signed `catalog_url` must equal it, so a valid catalog served
   * for another URL is refused.
   */
  catalogUrl?: string;
  now?: number;
  createdSkewSeconds?: number;
  jwksCache?: JWKSCache;
}

// -------------------------------------------------------------------------
// Canonical helpers
// -------------------------------------------------------------------------

function canonicalStringify(value: unknown): string {
  if (value === null || value === undefined) {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalStringify).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(
      ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
    );
    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function itemCanonicalBody(item: CatalogItem): Record<string, unknown> {
  const body: Record<string, unknown> = {
    "@type": "Offer",
    sku: item.sku,
    name: item.name,
    amount_minor: item.amountMinor,
    currency: item.currency,
    in_stock: item.inStock,
    offer_url: item.offerUrl,
  };
  if (item.imageUrl !== undefined) body.image_url = item.imageUrl;
  if (item.description !== undefined) body.description = item.description;
  return body;
}

function itemDigest(item: CatalogItem): string {
  const canonical = canonicalStringify(itemCanonicalBody(item));
  return createHash("sha256").update(canonical, "utf-8").digest("base64url");
}

function formatIsoUtc(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function parseIsoUtc(value: string): number {
  if (typeof value !== "string" || !value.endsWith("Z")) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      `catalog timestamp ${JSON.stringify(value)} must be UTC (Z suffix)`,
    );
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      `catalog timestamp ${JSON.stringify(value)} is not ISO-8601`,
    );
  }
  return Math.floor(ms / 1000);
}

function stripSignatureFields(
  body: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...body };
  delete out.signature;
  delete out.signature_input;
  delete out.content_digest;
  return out;
}

function contentDigestHeader(canonical: string): string {
  const digest = createHash("sha256").update(canonical, "utf-8").digest("base64");
  return `sha-256=:${digest}:`;
}

/**
 * Load the merchant signing key. Only an AKP ML-DSA-65 private JWK is
 * accepted; any other key is refused with the steps to make an
 * ML-DSA-65 key rather than converted, so a catalog is never signed under an
 * algorithm the verifiers refuse.
 */
function loadSigningKey(raw: unknown): MlDsaKeyPair {
  const keyHelp =
    "catalogs and offers are signed with ML-DSA-65 only; generate a key with generateKeyPair(), " +
    "pass privateJwk(pair) as merchantSigningKey and publish publicJwk(pair) in the merchant JWKS";
  if (raw !== null && typeof raw === "object" && "asymmetricKeyType" in raw) {
    const type = (raw as { asymmetricKeyType?: unknown }).asymmetricKeyType;
    throw new MlDsaKeyError(
      `merchantSigningKey is a Node KeyObject (${String(type)}); ${keyHelp}`,
    );
  }
  try {
    return keyPairFromPrivateJwk(raw);
  } catch (err) {
    throw new MlDsaKeyError(
      `merchantSigningKey must be an AKP ML-DSA-65 private JWK with the seed in priv (${(err as Error).message}); ${keyHelp}`,
    );
  }
}

// -------------------------------------------------------------------------
// serveCatalog
// -------------------------------------------------------------------------

export function serveCatalog(
  options: ServeCatalogOptions,
): Record<string, unknown> {
  const page = options.page ?? 1;
  const pageSize = options.pageSize ?? DEFAULT_CATALOG_PAGE_SIZE;
  const ttlSeconds = options.ttlSeconds ?? DEFAULT_CATALOG_TTL_SECONDS;
  const label = options.label ?? "catalog-sig";
  if (page < 1) throw new Error(`page must be >= 1, got ${page}`);
  if (pageSize < 1) throw new Error(`pageSize must be >= 1, got ${pageSize}`);
  if (ttlSeconds <= 0 || ttlSeconds > 600) {
    throw new Error(
      `ttlSeconds must be in (0, 600] per the catalog signing policy, got ${ttlSeconds}`,
    );
  }
  const merchantAudience = options.merchantAudience;
  const items = options.items;
  const totalItems = items.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const start = (page - 1) * pageSize;
  const end = start + pageSize;
  const pageItems = items.slice(start, end);

  const wallClock = options.now ?? Math.floor(Date.now() / 1000);
  const expiresAt = wallClock + ttlSeconds;
  const catalogUrl =
    options.catalogUrl ??
    `${merchantAudience.replace(/\/$/, "")}${DEFAULT_CATALOG_PATH}`;

  const signingKey = loadSigningKey(options.merchantSigningKey);
  const alg = HTTP_SIG_ALG;

  let nextLink: string | null = null;
  if (page < totalPages) {
    const u = new URL(catalogUrl);
    nextLink = `${u.pathname}?page=${page + 1}`;
  }

  const itemsJson: Record<string, unknown>[] = pageItems.map((item) => {
    const body = itemCanonicalBody(item);
    body.offer_digest = itemDigest(item);
    return body;
  });

  const integrityBody: Record<string, unknown> = {
    "@context": CATALOG_CONTEXT_IRI,
    "@type": CATALOG_TYPE,
    merchant: merchantAudience,
    version: CATALOG_VERSION,
    catalog_url: catalogUrl,
    generated_at: formatIsoUtc(wallClock),
    expires_at: formatIsoUtc(expiresAt),
    page: {
      number: page,
      size: pageSize,
      total_pages: totalPages,
      total_items: totalItems,
    },
    next: nextLink,
    items: itemsJson,
  };

  const canonical = canonicalStringify(integrityBody);
  const cdHeader = contentDigestHeader(canonical);
  // RFC 9421 section 2.3.4: the nonce SHOULD be unique and unpredictable.
  // Use a CSPRNG (node:crypto randomBytes), not the non-cryptographic
  // Math.random.
  const nonce = randomBytes(16).toString("base64url");
  const components = [
    "@method",
    "@target-uri",
    "@authority",
    "content-type",
    "content-digest",
  ];
  const componentsSerialised = components.map((c) => `"${c}"`).join(" ");
  const paramsValue = `(${componentsSerialised});keyid="${options.keyid}";created=${wallClock};expires=${expiresAt};alg="${alg}";nonce="${nonce}"`;
  const signatureInputHeader = `${label}=${paramsValue}`;

  const signatureBase = buildSignatureBase({
    components,
    params: {
      keyid: options.keyid,
      created: String(wallClock),
      expires: String(expiresAt),
      alg,
      nonce,
    },
    method: "GET",
    targetUri: catalogUrl,
    contentType: "application/json",
    contentDigestHeader: cdHeader,
  });

  // Pure ML-DSA-65, empty context, over the RFC 9421 signature base;
  // carried as sf-binary (padded standard base64 between colons).
  const rawSig = mlDsaSign(signatureBase, signingKey.secretKey);
  const signatureHeader = `${label}=:${Buffer.from(rawSig).toString("base64")}:`;

  const out: Record<string, unknown> = { ...integrityBody };
  out.signature_input = signatureInputHeader;
  out.signature = signatureHeader;
  out.content_digest = cdHeader;
  return out;
}

// -------------------------------------------------------------------------
// verifyCatalog
// -------------------------------------------------------------------------

export async function verifyCatalog(
  catalogResponse: Record<string, unknown>,
  merchantJwksUrl: JWKSet | string,
  options: VerifyCatalogOptions,
): Promise<VerifiedCatalog> {
  if (
    options === null ||
    typeof options !== "object" ||
    typeof options.expectedMerchant !== "string" ||
    options.expectedMerchant.length === 0
  ) {
    throw new OfferVerifyError(
      "invalid_options",
      "expectedMerchant is required: pass the merchant whose catalog you meant to read",
    );
  }
  if (options.catalogUrl !== undefined && typeof options.catalogUrl !== "string") {
    throw new OfferVerifyError("invalid_options", "catalogUrl must be a string when given");
  }
  if (catalogResponse === null || typeof catalogResponse !== "object" || Array.isArray(catalogResponse)) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      "catalogResponse must be a JSON object",
    );
  }
  for (const required of ["@context", "@type", "merchant", "version", "items"]) {
    if (!(required in catalogResponse)) {
      throw new OfferVerifyError(
        "catalog_signature_malformed",
        `catalog response missing required field ${required}`,
      );
    }
  }
  if (catalogResponse["@context"] !== CATALOG_CONTEXT_IRI) {
    throw new OfferVerifyError(
      "catalog_context_mismatch",
      `catalog @context ${JSON.stringify(catalogResponse["@context"])} does not match the pinned value ${JSON.stringify(CATALOG_CONTEXT_IRI)}`,
    );
  }
  if (catalogResponse["@type"] !== CATALOG_TYPE) {
    throw new OfferVerifyError(
      "catalog_type_mismatch",
      `catalog @type ${JSON.stringify(catalogResponse["@type"])} does not match the pinned value ${JSON.stringify(CATALOG_TYPE)}`,
    );
  }
  for (const required of [
    "signature",
    "signature_input",
    "content_digest",
    "catalog_url",
  ]) {
    if (!(required in catalogResponse)) {
      throw new OfferVerifyError(
        "catalog_signature_malformed",
        `catalog response missing signature member ${required}`,
      );
    }
  }
  if (catalogResponse.merchant !== options.expectedMerchant) {
    throw new OfferVerifyError(
      "catalog_merchant_mismatch",
      `catalog merchant ${JSON.stringify(catalogResponse.merchant)} does not match expected ${JSON.stringify(options.expectedMerchant)}`,
    );
  }

  const signedCatalogUrl = catalogResponse["catalog_url"];
  let catalogUrlValid = typeof signedCatalogUrl === "string" && signedCatalogUrl.length > 0;
  if (catalogUrlValid) {
    try {
      new URL(signedCatalogUrl as string);
    } catch {
      catalogUrlValid = false;
    }
  }
  if (!catalogUrlValid) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      `catalog_url ${JSON.stringify(signedCatalogUrl)} is not an absolute URL`,
    );
  }

  const generatedAt = parseIsoUtc(String(catalogResponse.generated_at ?? ""));
  const expiresAt = parseIsoUtc(String(catalogResponse.expires_at ?? ""));
  const wallClock = options.now ?? Math.floor(Date.now() / 1000);
  if (expiresAt <= wallClock) {
    throw new OfferVerifyError(
      "catalog_expired",
      `catalog body expired at ${expiresAt} (now=${wallClock})`,
    );
  }

  const integrityBody = stripSignatureFields(catalogResponse);
  const canonical = canonicalStringify(integrityBody);
  const expectedDigest = contentDigestHeader(canonical);
  if (catalogResponse.content_digest !== expectedDigest) {
    throw new OfferVerifyError(
      "catalog_body_digest_mismatch",
      "content_digest field does not match the canonical body's SHA-256",
    );
  }

  // The merchant JWKS is a pre-fetched document or a URL. A URL is
  // fetched inside the signed-body verifier, after the algorithm gate,
  // so a catalog signed with a refused algorithm costs no network call.
  const jwksSource: JWKSet | JWKSLoader =
    typeof merchantJwksUrl === "string"
      ? async () => {
          try {
            if (options.jwksCache !== undefined) {
              return await options.jwksCache.get(merchantJwksUrl);
            }
            return await fetchJwks(merchantJwksUrl);
          } catch (err) {
            // The same outer shape verifyMandate gives a failed fetch; the
            // NetworkError with the specific code is the cause.
            throw new OfferVerifyError("jwks_fetch_failed", (err as Error).message, {
              cause: err,
            });
          }
        }
      : merchantJwksUrl;

  // Delegate the actual signature check to verifyOffer. Both
  // protocols share the same RFC 9421 base assembly so a single
  // implementation keeps them aligned.
  const headers: OfferSignatureHeaders = {
    signatureInput: String(catalogResponse.signature_input),
    signature: String(catalogResponse.signature),
    contentDigest: String(catalogResponse.content_digest),
    contentType: "application/json",
    method: "GET",
    targetUri: String(catalogResponse.catalog_url),
  };
  let offerResult;
  try {
    offerResult = await verifySignedBody(
      integrityBody,
      headers,
      jwksSource,
      {
        now: options.now,
        createdSkewSeconds:
          options.createdSkewSeconds ?? DEFAULT_OFFER_CREATED_SKEW_SECONDS,
        // The caller's fetch URL when given; otherwise the signed
        // catalog_url, which still binds the signature to that URL.
        expectedTargetUri: options.catalogUrl ?? (signedCatalogUrl as string),
      },
      MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
    );
  } catch (err) {
    // Only the offer_ codes are re-tagged; jwks_fetch_failed passes
    // through with its cause.
    if (err instanceof OfferVerifyError && err.code.startsWith("offer_")) {
      const newCode = err.code.replace(/^offer_/, "catalog_");
      throw new OfferVerifyError(newCode, err.message);
    }
    throw err;
  }

  const pageRaw = catalogResponse.page;
  if (pageRaw === null || typeof pageRaw !== "object") {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      "page field must be an object",
    );
  }
  const pageRecord = pageRaw as Record<string, unknown>;
  const page: CatalogPage = {
    number: Number(pageRecord.number ?? 1),
    size: Number(pageRecord.size ?? DEFAULT_CATALOG_PAGE_SIZE),
    totalPages: Number(pageRecord.total_pages ?? 1),
    totalItems: Number(pageRecord.total_items ?? 0),
  };

  const itemsRaw = catalogResponse.items;
  if (!Array.isArray(itemsRaw)) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      "items field must be a list",
    );
  }
  const items: CatalogItem[] = [];
  for (const raw of itemsRaw) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new OfferVerifyError(
        "catalog_signature_malformed",
        `items entry is not an object: ${JSON.stringify(raw)}`,
      );
    }
    const entry = raw as Record<string, unknown>;
    const item: CatalogItem = {
      sku: String(entry.sku ?? ""),
      name: String(entry.name ?? ""),
      amountMinor: Number(entry.amount_minor ?? 0),
      currency: String(entry.currency ?? ""),
      inStock: Boolean(entry.in_stock ?? false),
      offerUrl: String(entry.offer_url ?? ""),
      imageUrl:
        entry.image_url !== undefined ? String(entry.image_url) : undefined,
      description:
        entry.description !== undefined ? String(entry.description) : undefined,
    };
    const claimedDigest = entry.offer_digest;
    if (claimedDigest !== undefined) {
      const recomputed = itemDigest(item);
      if (claimedDigest !== recomputed) {
        throw new OfferVerifyError(
          "catalog_item_digest_mismatch",
          `item ${JSON.stringify(item.sku)} carries offer_digest ${JSON.stringify(claimedDigest)} but recomputed digest is ${JSON.stringify(recomputed)}`,
        );
      }
    }
    items.push(item);
  }

  return {
    merchant: String(catalogResponse.merchant),
    version: String(catalogResponse.version),
    generatedAt,
    expiresAt,
    page,
    next:
      catalogResponse.next === null || catalogResponse.next === undefined
        ? null
        : String(catalogResponse.next),
    items,
    keyid: offerResult.keyid,
    alg: offerResult.alg,
  };
}

// -------------------------------------------------------------------------
// Selection helpers
// -------------------------------------------------------------------------

export function pickInStock(items: CatalogItem[]): CatalogItem[] {
  return items.filter((item) => item.inStock);
}

export function pickCheapestMatching(
  items: CatalogItem[],
  skuPattern: string,
): CatalogItem | null {
  const candidates = pickInStock(items);
  if (candidates.length === 0) return null;

  let matcher: (sku: string) => boolean;
  if (skuPattern.includes("*")) {
    const escaped = skuPattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
    const regexSource = `^${escaped.replace(/\*/g, ".*")}$`;
    const regex = new RegExp(regexSource, "i");
    matcher = (sku: string) => regex.test(sku);
  } else {
    const needle = skuPattern.toLowerCase();
    matcher = (sku: string) => sku.toLowerCase().includes(needle);
  }
  const matching = candidates.filter((item) => matcher(item.sku));
  if (matching.length === 0) return null;
  matching.sort((a, b) => {
    if (a.amountMinor !== b.amountMinor) return a.amountMinor - b.amountMinor;
    return a.sku < b.sku ? -1 : a.sku > b.sku ? 1 : 0;
  });
  return matching[0] ?? null;
}
