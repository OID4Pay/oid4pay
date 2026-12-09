// OID4Pay merchant directory client.
//
// Two entry points hit `discover.oid4pay.com` from the MCP layer:
//
//   - listMerchants:   GET /merchants?country=...&currency=...&rail=...&q=...
//                      Paginated catalogue of verified merchants.
//
//   - browseMerchant:  GET /merchants/{id}/catalog-preview
//                      Proxies the merchant's RFC 9421 signed catalog
//                      first page so the agent can pick an offer
//                      without writing its own caching layer.
//
// Both functions are tiny HTTP wrappers around the discovery service.
// We do NOT pull a heavyweight HTTP client; `fetch` (provided by the
// host runtime or injected via `fetchImpl` for tests) does the work.
//
// `browseMerchant` enforces the response-shape invariant that the
// signed catalog body MUST carry `signature`, `signature_input`, and
// `content_digest` fields. The discovery service is a transparent
// proxy: if those fields are missing, the upstream merchant did not
// sign the body and the response must be rejected. The signature
// itself is checked against the merchant's directory JWKS by
// `browseVerifiedMerchant` (catalogVerify.ts), which the MCP tool uses.
//
// Every request goes through the network policy (netGuard.ts): https
// only, no redirects, responses capped at 1 MiB.

import { guardedFetch, readJsonCapped, requireHttps } from "./netGuard.js";

const DEFAULT_DISCOVERY_URL = "https://discover.oid4pay.com";

export interface DiscoveryClientConfig {
  /**
   * Base URL of the discovery service. Defaults to
   * `https://discover.oid4pay.com`. Tests inject a fake fetch + a
   * sentinel base URL.
   */
  baseUrl?: string;
  /**
   * Override the global `fetch`. The tests use this to stub the
   * discovery endpoints; production wiring leaves it undefined and
   * Node's built-in `fetch` is used.
   */
  fetchImpl?: typeof fetch;
}

export interface ListMerchantsArgs {
  /** Exact merchant audience (the offer's `merchant`); matches one registration. */
  merchantAudience?: string;
  country?: string;
  currency?: string;
  rail?: string;
  q?: string;
  page?: number;
  pageSize?: number;
}

export interface DiscoveryMerchant {
  id: string;
  merchant_audience: string;
  catalog_url: string;
  jwks_url: string;
  contact_email: string;
  business_name: string;
  kvk_number: string;
  country: string;
  accepts_currency: string[];
  accepts_rail: string[];
  verification_status: "pending" | "verified" | "revoked";
  /** Base of the merchant's order-bound payment API. */
  payment_api_base?: string;
  /** Template of the per-order offer URL, with `{order_ref}`. */
  offer_endpoint_template?: string;
  verified_at?: string;
  last_catalog_fetch_at?: string;
  created_at: string;
}

export interface ListMerchantsResponse {
  merchants: DiscoveryMerchant[];
  total: number;
  page: number;
  page_size: number;
}

// SignedCatalog is the wire shape of the signed catalog body the MCP
// reads from the discovery service. The fields the MCP cares about are
// pinned here; everything else is preserved as opaque JSON.
export interface SignedCatalog {
  "@context": string;
  "@type": string;
  merchant: string;
  catalog_url: string;
  signature: string;
  signature_input: string;
  content_digest: string;
  items: Array<Record<string, unknown>>;
  // The catalog body carries extra fields (version, generated_at,
  // expires_at, page, next). They round-trip but are not load-bearing
  // for the MCP layer.
  [extra: string]: unknown;
}

/**
 * Thrown by browseMerchant when the upstream response is structurally
 * valid JSON but missing one or more of the RFC 9421 signed fields
 * (signature, signature_input, content_digest). The agent's pay-
 * initiate flow MUST refuse to act on such a response.
 */
export class UnverifiedCatalogError extends Error {
  public readonly missingField: string;
  constructor(missingField: string) {
    super(
      `agent_browse_merchant: catalog response is missing the signed field ${JSON.stringify(missingField)}; the merchant did not sign the response`,
    );
    this.name = "UnverifiedCatalogError";
    this.missingField = missingField;
  }
}

// The directory is chosen by the operator (OID4PAY_DISCOVERY_URL), not by
// the model: https is required, a private address is not refused.
function directoryGet(
  config: DiscoveryClientConfig | undefined,
  url: string,
): Promise<Response> {
  return guardedFetch(
    config?.fetchImpl,
    url,
    { method: "GET", headers: { Accept: "application/json" } },
    { what: "the discovery URL" },
  );
}

function buildBaseUrl(config: DiscoveryClientConfig | undefined): string {
  const base =
    config !== undefined && config.baseUrl !== undefined
      ? config.baseUrl.replace(/\/+$/, "")
      : DEFAULT_DISCOVERY_URL;
  requireHttps(base, "the discovery URL");
  return base;
}

/**
 * List verified merchants on the OID4Pay discovery directory.
 *
 * Wraps `GET /merchants` on the discovery service. All filters are
 * optional; the discovery service caps `page_size` at 100 server-
 * side so the MCP does not need to enforce that itself. Returns the
 * paginated wire shape as-is.
 */
export async function listMerchants(
  args: ListMerchantsArgs,
  config?: DiscoveryClientConfig,
): Promise<ListMerchantsResponse> {
  const base = buildBaseUrl(config);
  const url = new URL(`${base}/merchants`);
  if (args.merchantAudience !== undefined) {
    url.searchParams.set("merchant_audience", args.merchantAudience);
  }
  if (args.country !== undefined) {
    url.searchParams.set("country", args.country);
  }
  if (args.currency !== undefined) {
    url.searchParams.set("currency", args.currency);
  }
  if (args.rail !== undefined) {
    url.searchParams.set("rail", args.rail);
  }
  if (args.q !== undefined) {
    url.searchParams.set("q", args.q);
  }
  if (args.page !== undefined) {
    url.searchParams.set("page", String(args.page));
  }
  if (args.pageSize !== undefined) {
    url.searchParams.set("page_size", String(args.pageSize));
  }
  const res = await directoryGet(config, url.toString());
  if (!res.ok) {
    throw new Error(
      `listMerchants: discovery returned ${res.status} ${res.statusText}`,
    );
  }
  return (await readJsonCapped(res)) as ListMerchantsResponse;
}

/**
 * Browse a single merchant's signed catalog via the discovery
 * service's `/merchants/{id}/catalog-preview` proxy.
 *
 * On success, returns the merchant's signed catalog body verbatim.
 * Throws an `UnverifiedCatalogError` when the response is JSON but
 * is missing any of the three RFC 9421 fields (signature,
 * signature_input, content_digest). Throws an Error on transport
 * errors and non-2xx HTTP responses.
 *
 * The MCP server tool wraps this in a try / catch to turn the
 * structured error into an MCP-flavoured error response.
 */
export async function browseMerchant(
  merchantId: string,
  config?: DiscoveryClientConfig,
): Promise<SignedCatalog> {
  if (!/^[A-Za-z0-9_:-]+$/.test(merchantId)) {
    throw new Error(
      "browseMerchant: merchant_id must be alphanumeric with _ : - only",
    );
  }
  const base = buildBaseUrl(config);
  const url = `${base}/merchants/${encodeURIComponent(merchantId)}/catalog-preview`;
  const res = await directoryGet(config, url);
  if (!res.ok) {
    throw new Error(
      `browseMerchant: discovery returned ${res.status} ${res.statusText}`,
    );
  }
  let body: unknown;
  try {
    body = await readJsonCapped(res);
  } catch (err) {
    throw new Error(
      `browseMerchant: response was not valid JSON: ${(err as Error).message}`,
    );
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new Error(
      "browseMerchant: response body was not a JSON object",
    );
  }
  const record = body as Record<string, unknown>;
  const requiredSignedFields = [
    "signature",
    "signature_input",
    "content_digest",
  ];
  for (const field of requiredSignedFields) {
    const value = record[field];
    if (typeof value !== "string" || value.length === 0) {
      throw new UnverifiedCatalogError(field);
    }
  }
  // Items list MUST be present and an array.
  if (!Array.isArray(record["items"])) {
    throw new UnverifiedCatalogError("items");
  }
  return record as SignedCatalog;
}
