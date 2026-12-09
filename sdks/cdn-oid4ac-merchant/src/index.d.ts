/**
 * Type declarations for the OID4Pay merchant CDN bundle.
 *
 * The CDN bundle is JavaScript (not TypeScript). This declaration
 * file ships in `dist/loader.esm.d.ts` (and `dist/loader.umd.d.ts`)
 * so TypeScript consumers that import the bundle via ES modules pick
 * up types for every public named export, the `window.OID4Pay`
 * surface, and the emitted `oid4pay:metric` event.
 */

export interface OID4PayOffer {
  merchantId: string;
  sku: string;
  amountMinor: number;
  currency: string;
  availability?: string;
  offerDigest?: string;
}

export interface OID4PayConfig {
  merchantId?: string;
  /**
   * https origin of the wallet (http only for localhost, 127.0.0.1 and
   * ::1). Any other value throws an `OfferVerifyError` with code
   * `invalid_options`.
   */
  walletOrigin?: string;
}

export type Oid4paymetricKind =
  | "verify_start"
  | "verify_ok"
  | "verify_error"
  | "jwks_fetch_start"
  | "jwks_fetch_ok"
  | "jwks_fetch_error"
  | "jwks_fetch_retry";

export interface Oid4payMetricDetail {
  kind: Oid4paymetricKind;
  name?: string;
  code?: string;
  attempt?: number;
  delayMs?: number;
  urlHint?: string;
}

/**
 * A JSON Web Key, narrowed to the members the verifier reads. A signed
 * offer or catalog verifies only against an AKP ML-DSA-65 key,
 * `{"kty":"AKP","alg":"ML-DSA-65","pub":...}`. Other members of the
 * JWKS (an X25519 `use: "enc"` key, for example) are passed over; a
 * keyid that names an OKP or EC key is refused.
 */
export interface OID4PayJwk {
  kty: string;
  kid?: string;
  alg?: string;
  pub?: string;
  use?: string;
  key_ops?: string[];
  crv?: string;
  x?: string;
  [key: string]: unknown;
}

export interface OID4PayJwks {
  keys: OID4PayJwk[];
}

/**
 * Detached RFC 9421 HTTP Message Signature headers, plus the request
 * context the signature was computed over.
 */
export interface OID4PaySignatureHeaders {
  signatureInput: string;
  signature: string;
  contentDigest: string;
  targetUri: string;
  method?: string;
  contentType?: string;
}

export interface VerifyOfferOptions {
  now?: number;
  createdSkewSeconds?: number;
  /**
   * The URL the offer was fetched from. Required: a missing or empty
   * value rejects with an `OfferVerifyError` of code `invalid_options`.
   */
  expectedTargetUri: string;
}

/**
 * The verified-offer record returned by `verifyOffer` once the
 * ML-DSA-65 signature, content digest, and freshness checks all pass.
 */
export interface VerifiedOffer {
  keyid: string;
  alg: string;
  created: number;
  expires: number;
  bodyDigest: string;
  method: string;
  targetUri: string;
  authority: string;
}

export interface VerifyCatalogOptions {
  now?: number;
  createdSkewSeconds?: number;
  /**
   * The merchant whose catalog you meant to read. Required: a missing
   * or empty value rejects with an `OfferVerifyError` of code
   * `invalid_options`.
   */
  expectedMerchant: string;
  /**
   * The URL the catalog was fetched from. When given, the signed
   * `catalog_url` must equal it.
   */
  catalogUrl?: string;
  /** Timeout for a JWKS URL fetch, headers and body. Default 10000. */
  jwksTimeoutMs?: number;
}

export interface CatalogPage {
  number: number;
  size: number;
  totalPages: number;
  totalItems: number;
}

export interface CatalogItem {
  sku: string;
  name: string;
  amountMinor: number;
  currency: string;
  inStock: boolean;
  offerUrl: string;
  imageUrl?: string;
  description?: string;
}

/**
 * The verified-catalog record returned by `verifyCatalog`. The
 * detached RFC 9421 signature, body digest, freshness, and per-item
 * digests have all been checked.
 */
export interface VerifiedCatalog {
  merchant: string;
  version: string;
  generatedAt: number;
  expiresAt: number;
  page: CatalogPage;
  next: string | null;
  items: CatalogItem[];
  keyid: string;
  alg: string;
}

export declare class MandateVerifyError extends Error {
  constructor(code: string, message: string, options?: { cause?: unknown });
  readonly code: string;
}

export declare class OfferVerifyError extends Error {
  constructor(code: string, message: string, options?: { cause?: unknown });
  readonly code: string;
}

export interface NetworkErrorInit {
  code?: string;
  message?: string;
  retryable?: boolean;
  statusCode?: number;
}

export declare class NetworkError extends Error {
  constructor(init?: NetworkErrorInit);
  readonly code: string;
  readonly retryable: boolean;
  readonly statusCode: number | undefined;
}

export declare function configure(options: OID4PayConfig): void;
export declare function mountOID4ACButtons(root?: Element | Document): void;
export declare function openApproveModal(offer: OID4PayOffer): string;

/**
 * Compute the canonical base64url SHA-256 digest of an offer body,
 * byte-identical to the digest the signer produces with
 * `canonicalOfferDigest`.
 */
export declare function canonicalOfferDigest(body: object): Promise<string>;

/**
 * Verify a detached RFC 9421 signature (`alg="ml-dsa-65"`, the only
 * accepted alg) over an offer body against the supplied merchant JWKS.
 * Rejects with `OfferVerifyError` on any failure.
 */
export declare function verifyOffer(
  offerBody: object,
  signatureHeaders: OID4PaySignatureHeaders,
  merchantJwks: OID4PayJwks,
  options: VerifyOfferOptions,
): Promise<VerifiedOffer>;

/**
 * Verify a signed merchant catalog response. The merchant JWKS may be
 * supplied inline or as a URL the verifier fetches (https only, http
 * for localhost, 127.0.0.1 and ::1; body capped at 1 MiB; a redirect is
 * never followed). Rejects with `OfferVerifyError` (catalog-scoped error
 * codes) on a verification failure, and with `OfferVerifyError` of code
 * `jwks_fetch_failed` when the JWKS fetch fails; its `cause` is the
 * `NetworkError` carrying the specific code.
 */
export declare function verifyCatalog(
  catalogResponse: object,
  merchantJwksOrUrl: OID4PayJwks | string,
  options: VerifyCatalogOptions,
): Promise<VerifiedCatalog>;

/** Return only the in-stock items from a verified catalog. */
export declare function pickInStock(items: CatalogItem[]): CatalogItem[];

/**
 * Return the cheapest in-stock item whose SKU matches `skuPattern`
 * (glob `*` wildcard, else case-insensitive substring), or null when
 * nothing matches.
 */
export declare function pickCheapestMatching(
  items: CatalogItem[],
  skuPattern: string,
): CatalogItem | null;

export declare const version: string;

export declare const CATALOG_CONTEXT_IRI: string;
export declare const CATALOG_TYPE: string;
export declare const CATALOG_VERSION: string;
export declare const DEFAULT_CATALOG_PATH: string;
export declare const DEFAULT_CATALOG_PAGE_SIZE: number;
export declare const DEFAULT_CATALOG_TTL_SECONDS: number;

export declare function emitVerifyStart(name: string): void;
export declare function emitVerifyOk(name: string): void;
export declare function emitVerifyError(name: string, code: string): void;
export declare function emitJwksFetchStart(urlHint: string, attempt: number): void;
export declare function emitJwksFetchOk(urlHint: string, attempt: number): void;
export declare function emitJwksFetchError(
  urlHint: string,
  attempt: number,
  code: string,
): void;
export declare function emitJwksRetry(
  urlHint: string,
  attempt: number,
  delayMs: number,
): void;

export declare const METRIC_EVENT: "oid4pay:metric";

declare global {
  interface Window {
    OID4Pay: {
      configure: typeof configure;
      mountOID4ACButtons: typeof mountOID4ACButtons;
      openApproveModal: typeof openApproveModal;
      canonicalOfferDigest: typeof canonicalOfferDigest;
      verifyOffer: typeof verifyOffer;
      verifyCatalog: typeof verifyCatalog;
      pickInStock: typeof pickInStock;
      pickCheapestMatching: typeof pickCheapestMatching;
      version: string;
    };
  }

  interface WindowEventMap {
    "oid4pay:metric": CustomEvent<Oid4payMetricDetail>;
  }
}
