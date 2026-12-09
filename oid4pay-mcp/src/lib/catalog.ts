// Merchant catalog client.
//
// `/.well-known/oid4ac-catalog` is the per-merchant catalog endpoint,
// signed with RFC 9421 HTTP Message Signatures. Here the MCP only
// needs to:
//
//   - GET the catalog JSON
//   - Pick the cheapest item that matches a category filter (when set)
//
// The catalog fetched here only helps pick an item. Its signature is not
// checked: the payment that follows takes the merchant, amount and lines
// from the merchant-signed per-order offer, which is verified against the
// directory JWKS before any authorization request, so a tampered catalog
// cannot make the agent pay for an item the merchant did not sign.

import { createHash } from "node:crypto";

import { canonicalJsonBytes } from "./canonicalJson.js";
import { guardedFetch, readJsonCapped } from "./netGuard.js";

export interface CatalogItem {
  sku: string;
  name?: string;
  category?: string;
  in_stock?: boolean;
  amount_minor: number;
  currency: string;
  offer_url?: string;
}

export interface Catalog {
  merchant_id: string;
  items: CatalogItem[];
  // RFC 9421 signed catalogs include the response body + Signature /
  // Signature-Input headers; we keep the body shape narrow here and
  // let callers grab the headers via fetchImpl directly for full
  // signature verification.
}

export interface FetchOfferArgs {
  /** The catalog item's `offer_url`. May be relative to the store. */
  offerUrl: string;
  /** Store origin the offer_url resolves against when it is relative. */
  storeUrl: string;
  fetchImpl?: typeof fetch;
}

/**
 * Fetch a single signed Offer body.
 *
 * The merchant serves the offer with RFC 9421 signature headers. The
 * agent needs the body itself to compute the digest it binds into the
 * mandate; the signature is verified merchant-side on presentation, so
 * the MCP does not re-verify it here (see the module note above).
 */
export async function fetchOffer(args: FetchOfferArgs): Promise<unknown> {
  const url = offerUrlFor(args.offerUrl, args.storeUrl);
  const res = await guardedFetch(
    args.fetchImpl,
    url,
    { method: "GET", headers: { accept: "application/json" } },
    { what: "offer_url", publicOnly: true },
  );
  if (!res.ok) {
    throw new Error(
      `fetchOffer: ${url} returned ${res.status} ${res.statusText}`,
    );
  }
  return await readJsonCapped(res);
}

/** Resolve a possibly-relative `offer_url` against the store origin. */
export function offerUrlFor(offerUrl: string, storeUrl: string): string {
  return new URL(offerUrl, storeUrl).toString();
}

/**
 * Canonical SHA-256 digest of an Offer body, unpadded base64url.
 *
 * This is the value the agent binds into the mandate as `offer_digest`
 * and the merchant recomputes on presentation. Both sides must produce
 * the same bytes, so the canonical form (sorted keys at every level,
 * no whitespace, raw UTF-8) is fixed in `canonicalJson`.
 */
export function computeOfferDigest(offerBody: unknown): string {
  return createHash("sha256")
    .update(canonicalJsonBytes(offerBody))
    .digest("base64url");
}

export interface FetchCatalogArgs {
  storeUrl: string;
  fetchImpl?: typeof fetch;
}

export async function fetchCatalog(args: FetchCatalogArgs): Promise<Catalog> {
  const url = catalogUrl(args.storeUrl);
  const res = await guardedFetch(
    args.fetchImpl,
    url,
    { method: "GET", headers: { accept: "application/json" } },
    { what: "store_url", publicOnly: true },
  );
  if (!res.ok) {
    throw new Error(
      `fetchCatalog: ${url} returned ${res.status} ${res.statusText}`,
    );
  }
  return (await readJsonCapped(res)) as Catalog;
}

export function catalogUrl(storeUrl: string): string {
  const u = new URL(storeUrl);
  u.pathname = "/.well-known/oid4ac-catalog";
  u.search = "";
  u.hash = "";
  return u.toString();
}

export interface PickCheapestArgs {
  catalog: Catalog;
  category?: string;
  shipsToCountry?: string;
  maxAmountMinor?: number;
  currency?: string;
}

export function pickCheapest(args: PickCheapestArgs): CatalogItem | undefined {
  const candidates = args.catalog.items
    .filter((item) => item.in_stock !== false)
    .filter(
      (item) =>
        args.category === undefined ||
        (item.category !== undefined && item.category === args.category),
    )
    .filter(
      (item) =>
        args.currency === undefined ||
        item.currency.toUpperCase() === args.currency.toUpperCase(),
    )
    .filter(
      (item) =>
        args.maxAmountMinor === undefined ||
        item.amount_minor <= args.maxAmountMinor,
    );
  if (candidates.length === 0) {
    return undefined;
  }
  candidates.sort((a, b) => a.amount_minor - b.amount_minor);
  return candidates[0];
}
