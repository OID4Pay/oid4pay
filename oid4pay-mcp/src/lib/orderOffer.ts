// Order-bound payments: the oid4ac://pay URI, the per-order signed offer,
// and the offer_digest that binds a mandate to one order.
//
// A merchant shows an `oid4ac://pay` URI (QR or link); the agent fetches `offer_url`, VERIFIES the RFC 9421
// signature against the merchant's directory-registered JWKS, and refuses
// when the URI hints (amount, currency, merchant, offer_id) differ from
// the verified body. The URI parameters are hints, never trusted.
//
// The offer signature is ML-DSA-65 only: Signature-Input carries
// alg="ml-dsa-65" (the RFC 9421 spelling), the keyid resolves to the
// merchant's AKP JWK with "alg":"ML-DSA-65" (the JOSE spelling; the two
// are never crossed), and the Signature value is the sf-binary (padded
// standard base64) of the 3309 raw bytes of a pure ML-DSA-65 signature
// with the empty context over the RFC 9421 signature base. An offer
// signed with ed25519 or ecdsa-p256-sha256 is refused at the alg check, before the key is looked up.

import { createHash } from "node:crypto";

import { canonicalJsonBytes } from "./canonicalJson.js";
import {
  ALG,
  HTTP_SIG_ALG,
  KTY,
  SIGNATURE_BYTES,
  publicKeyFromJwk,
  verify as mlDsaVerify,
} from "./mldsa.js";
import {
  listMerchants,
  type DiscoveryClientConfig,
  type DiscoveryMerchant,
} from "./discovery.js";
import {
  NetworkPolicyError,
  guardedFetch,
  readJsonCapped,
  requireHttps,
} from "./netGuard.js";

export class OrderOfferError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "OrderOfferError";
  }
}

// ---------------------------------------------------------------------------
// oid4ac://pay
// ---------------------------------------------------------------------------

export interface PayUri {
  offerUrl: string;
  offerId: string;
  amountMinor: number;
  currency: string;
  merchant: string;
  nonce?: string;
}

const PAY_PARAMS = new Set([
  "offer_url",
  "offer_id",
  "amount",
  "currency",
  "merchant",
  "nonce",
]);

/** Parse an `oid4ac://pay?...` URI. Throws OrderOfferError. */
export function parsePayUri(uri: string): PayUri {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    throw new OrderOfferError("pay_uri_invalid", "not a URL");
  }
  if (url.protocol !== "oid4ac:" || url.hostname !== "pay") {
    throw new OrderOfferError(
      "pay_uri_invalid",
      "expected oid4ac://pay?...",
    );
  }
  const seen = new Map<string, string>();
  for (const [k, v] of url.searchParams) {
    if (!PAY_PARAMS.has(k)) {
      continue; // unknown parameters are ignored
    }
    if (seen.has(k)) {
      throw new OrderOfferError("pay_uri_invalid", `repeated parameter ${k}`);
    }
    seen.set(k, v);
  }
  const need = (k: string): string => {
    const v = seen.get(k);
    if (v === undefined || v.length === 0) {
      throw new OrderOfferError("pay_uri_invalid", `missing parameter ${k}`);
    }
    return v;
  };
  const offerUrl = need("offer_url");
  let offer: URL;
  try {
    offer = new URL(offerUrl);
  } catch {
    throw new OrderOfferError("pay_uri_invalid", "offer_url is not absolute");
  }
  if (offer.protocol !== "https:") {
    throw new OrderOfferError("pay_uri_invalid", "offer_url must be https");
  }
  const amountRaw = need("amount");
  if (!/^[1-9][0-9]*$/.test(amountRaw)) {
    throw new OrderOfferError(
      "pay_uri_invalid",
      "amount must be a positive integer in minor units",
    );
  }
  const currency = need("currency");
  if (!/^[A-Z]{3}$/.test(currency)) {
    throw new OrderOfferError("pay_uri_invalid", "currency must be ISO 4217");
  }
  const nonce = seen.get("nonce");
  return {
    offerUrl,
    offerId: need("offer_id"),
    amountMinor: Number.parseInt(amountRaw, 10),
    currency,
    merchant: need("merchant"),
    ...(nonce !== undefined && nonce.length > 0 ? { nonce } : {}),
  };
}

// ---------------------------------------------------------------------------
// the per-order offer body and its digest
// ---------------------------------------------------------------------------

export interface OrderOfferLine {
  sku: string;
  title: string;
  quantity: number;
  unit_minor: number;
}

export interface OrderOffer {
  offer_id: string;
  merchant: string;
  total_minor: number;
  currency: string;
  line_items: OrderOfferLine[];
  valid_until: string;
}

function isInt(v: unknown, min: number): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= min;
}

/** Validate the per-order offer body schema. Integers only; no floats. */
export function parseOrderOffer(body: unknown): OrderOffer {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new OrderOfferError("offer_body_invalid", "body is not an object");
  }
  const b = body as Record<string, unknown>;
  const str = (k: string): string => {
    const v = b[k];
    if (typeof v !== "string" || v.length === 0) {
      throw new OrderOfferError("offer_body_invalid", `${k} must be a string`);
    }
    return v;
  };
  if (!isInt(b["total_minor"], 1)) {
    throw new OrderOfferError(
      "offer_body_invalid",
      "total_minor must be a positive integer",
    );
  }
  const currency = str("currency");
  if (!/^[A-Z]{3}$/.test(currency)) {
    throw new OrderOfferError("offer_body_invalid", "currency must be ISO 4217");
  }
  const validUntil = str("valid_until");
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(validUntil)) {
    throw new OrderOfferError(
      "offer_body_invalid",
      "valid_until must be RFC 3339 UTC with Z",
    );
  }
  const lines = b["line_items"];
  if (!Array.isArray(lines) || lines.length === 0) {
    throw new OrderOfferError(
      "offer_body_invalid",
      "line_items must be a non-empty array",
    );
  }
  const line_items = lines.map((raw, i): OrderOfferLine => {
    const l = raw as Record<string, unknown>;
    if (
      l === null ||
      typeof l !== "object" ||
      typeof l["sku"] !== "string" ||
      typeof l["title"] !== "string" ||
      !isInt(l["quantity"], 1) ||
      !isInt(l["unit_minor"], 0)
    ) {
      throw new OrderOfferError(
        "offer_body_invalid",
        `line_items[${i}] needs sku, title, integer quantity >= 1, integer unit_minor >= 0`,
      );
    }
    return {
      sku: l["sku"] as string,
      title: l["title"] as string,
      quantity: l["quantity"] as number,
      unit_minor: l["unit_minor"] as number,
    };
  });
  return {
    offer_id: str("offer_id"),
    merchant: str("merchant"),
    total_minor: b["total_minor"] as number,
    currency,
    line_items,
    valid_until: validUntil,
  };
}

/**
 * `offer_digest` = base64url_nopad(sha256(canonical_json(body without
 * valid_until))). `valid_until` is left out so the digest is stable across
 * the repeated signing of one order.
 */
export function orderOfferDigest(body: unknown): string {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new OrderOfferError("offer_body_invalid", "body is not an object");
  }
  const rest: Record<string, unknown> = { ...(body as Record<string, unknown>) };
  delete rest["valid_until"];
  return createHash("sha256")
    .update(canonicalJsonBytes(rest))
    .digest("base64url");
}

// ---------------------------------------------------------------------------
// RFC 9421 verification of one per-order offer response
// ---------------------------------------------------------------------------

const REQUIRED_COMPONENTS = [
  "@method",
  "@target-uri",
  "@authority",
  "content-type",
  "content-digest",
];
const MAX_LIFETIME_SECONDS = 300;
const CREATED_SKEW_SECONDS = 60;

export interface OfferSignatureHeaders {
  signatureInput: string;
  signature: string;
  contentDigest: string;
  contentType: string;
}

export interface VerifiedOrderOffer {
  offer: OrderOffer;
  /** The offer_digest to bind into the mandate. */
  offerDigest: string;
  keyId: string;
  expires: number;
}

function parseSignatureInput(header: string): {
  label: string;
  components: string[];
  paramsText: string;
  params: Map<string, string>;
} {
  const eq = header.indexOf("=");
  if (eq < 1) {
    throw new OrderOfferError("offer_signature_malformed", "Signature-Input");
  }
  const label = header.slice(0, eq).trim();
  const rhs = header.slice(eq + 1).trim();
  const close = rhs.indexOf(")");
  if (!rhs.startsWith("(") || close === -1) {
    throw new OrderOfferError("offer_signature_malformed", "Signature-Input");
  }
  const components = rhs
    .slice(1, close)
    .split(/\s+/)
    .map((c) => c.replace(/^"|"$/g, ""))
    .filter((c) => c.length > 0);
  const params = new Map<string, string>();
  for (const pair of rhs.slice(close + 1).split(";")) {
    const i = pair.indexOf("=");
    if (i < 1) continue;
    params.set(
      pair.slice(0, i).trim(),
      pair.slice(i + 1).trim().replace(/^"|"$/g, ""),
    );
  }
  return { label, components, paramsText: rhs, params };
}

// Resolve the offer's keyid in the merchant's JWKS. A JWKS can carry keys
// that sign nothing (an X25519 {"kty":"OKP","use":"enc"} entry, for one),
// so entries with use "enc" are skipped and an AKP entry wins over another
// entry of the same kid; one OKP or EC key elsewhere in the set never
// breaks verification. Refused only when the key the keyid resolves to is
// not the merchant's AKP ML-DSA-65 signing key: an OKP (Ed25519) or EC
// (P-256) key, the RFC 9421 spelling "ml-dsa-65" or no alg as the JWK alg,
// or a JWK that carries the private seed.
function offerSigningKey(
  jwks: { keys: readonly unknown[] },
  keyId: string,
): Uint8Array {
  const named = jwks.keys.filter(
    (k): k is Record<string, unknown> =>
      k !== null &&
      typeof k === "object" &&
      !Array.isArray(k) &&
      (k as Record<string, unknown>)["kid"] === keyId &&
      (k as Record<string, unknown>)["use"] !== "enc",
  );
  const jwk = named.find((k) => k["kty"] === KTY) ?? named[0];
  if (jwk === undefined) {
    throw new OrderOfferError("offer_keyid_unknown", `no signing key ${keyId}`);
  }
  if (jwk["kty"] !== KTY) {
    throw new OrderOfferError(
      "offer_signature_invalid",
      `key ${keyId} is kty ${JSON.stringify(jwk["kty"])}, not an ${ALG} (AKP) key`,
    );
  }
  if (jwk["alg"] !== ALG) {
    throw new OrderOfferError(
      "offer_alg_mismatch",
      `JWK alg ${JSON.stringify(jwk["alg"])}; the key must be ${ALG}`,
    );
  }
  try {
    return publicKeyFromJwk(jwk);
  } catch (err) {
    throw new OrderOfferError(
      "offer_signature_invalid",
      `key ${keyId} refused: ${(err as Error).message}`,
    );
  }
}

/**
 * Verify a per-order offer response and return the parsed offer plus its
 * digest. `jwks` is the merchant's directory-registered JWKS; the `keyid`
 * the signature names must resolve to an AKP ML-DSA-65 key in it. Throws
 * OrderOfferError.
 */
export function verifyOrderOffer(args: {
  body: unknown;
  headers: OfferSignatureHeaders;
  targetUri: string;
  method?: string;
  jwks: { keys: readonly unknown[] };
  now?: number;
}): VerifiedOrderOffer {
  const { keyId, expires } = verifySignedBody(args);
  return {
    offer: parseOrderOffer(args.body),
    offerDigest: orderOfferDigest(args.body),
    keyId,
    expires,
  };
}

/**
 * Verify the detached ML-DSA-65 signature (RFC 9421 base) over a JSON
 * body. Offers and catalogs share it: for a catalog `body` is the catalog
 * without its signature, signature_input and content_digest members, and
 * `maxLifetimeSeconds` is 600. Throws OrderOfferError.
 */
export function verifySignedBody(args: {
  body: unknown;
  headers: OfferSignatureHeaders;
  targetUri: string;
  method?: string;
  jwks: { keys: readonly unknown[] };
  now?: number;
  maxLifetimeSeconds?: number;
}): { keyId: string; expires: number } {
  const { label, components, paramsText, params } = parseSignatureInput(
    args.headers.signatureInput,
  );
  if (components.join(" ") !== REQUIRED_COMPONENTS.join(" ")) {
    throw new OrderOfferError(
      "offer_signature_malformed",
      `covered components must be exactly ${REQUIRED_COMPONENTS.join(" ")}`,
    );
  }
  for (const p of ["created", "expires", "keyid", "alg", "nonce"]) {
    if (!params.get(p)) {
      throw new OrderOfferError(
        "offer_signature_malformed",
        `Signature-Input is missing ${p}`,
      );
    }
  }
  // The alg gate runs before the digest is computed and before any key
  // is looked up: ed25519, ecdsa-p256-sha256, hmac-sha256 and every other
  // label are refused.
  if (params.get("alg") !== HTTP_SIG_ALG) {
    throw new OrderOfferError(
      "offer_alg_rejected",
      `per-order offers are signed with ${HTTP_SIG_ALG}; got ${JSON.stringify(params.get("alg"))}`,
    );
  }
  const created = Number.parseInt(params.get("created")!, 10);
  const expires = Number.parseInt(params.get("expires")!, 10);
  if (!Number.isFinite(created) || !Number.isFinite(expires)) {
    throw new OrderOfferError("offer_signature_malformed", "created/expires");
  }
  const now = args.now ?? Math.floor(Date.now() / 1000);
  if (expires <= now) {
    throw new OrderOfferError(
      "offer_signature_expired",
      `expired at ${expires} (now ${now})`,
    );
  }
  if (created > now + CREATED_SKEW_SECONDS) {
    throw new OrderOfferError("offer_signature_created_in_future", `${created}`);
  }
  const maxLifetime = args.maxLifetimeSeconds ?? MAX_LIFETIME_SECONDS;
  if (expires - created > maxLifetime) {
    throw new OrderOfferError(
      "offer_signature_lifetime_exceeded",
      `lives ${expires - created}s, ceiling ${maxLifetime}s`,
    );
  }

  const digestMatch = /sha-256=:([A-Za-z0-9+/=]+):/.exec(
    args.headers.contentDigest,
  );
  if (!digestMatch) {
    throw new OrderOfferError("offer_signature_malformed", "Content-Digest");
  }
  const computed = createHash("sha256")
    .update(canonicalJsonBytes(args.body))
    .digest("base64");
  if (computed !== digestMatch[1]) {
    throw new OrderOfferError(
      "offer_body_digest_mismatch",
      "Content-Digest does not match the canonical body",
    );
  }

  const keyId = params.get("keyid")!;
  const publicKey = offerSigningKey(args.jwks, keyId);

  const target = new URL(args.targetUri);
  const authority = target.host.toLowerCase();
  const lines = [
    `"@method": ${(args.method ?? "GET").toUpperCase()}`,
    `"@target-uri": ${args.targetUri}`,
    `"@authority": ${authority}`,
    `"content-type": ${args.headers.contentType}`,
    `"content-digest": ${args.headers.contentDigest}`,
    `"@signature-params": ${paramsText}`,
  ];
  const sigMatch = new RegExp(`^${label}=:([A-Za-z0-9+/=]+):$`).exec(
    args.headers.signature.trim(),
  );
  if (!sigMatch) {
    throw new OrderOfferError("offer_signature_malformed", "Signature");
  }
  const signature = Buffer.from(sigMatch[1]!, "base64");
  if (signature.length !== SIGNATURE_BYTES) {
    throw new OrderOfferError(
      "offer_signature_invalid",
      `signature is ${signature.length} bytes; an ${ALG} signature is ${SIGNATURE_BYTES}`,
    );
  }
  if (!mlDsaVerify(signature, Buffer.from(lines.join("\n"), "utf-8"), publicKey)) {
    throw new OrderOfferError(
      "offer_signature_invalid",
      `${ALG} signature did not verify`,
    );
  }
  return { keyId, expires };
}

// ---------------------------------------------------------------------------
// fetch + verify, with the JWKS from the directory
// ---------------------------------------------------------------------------

/**
 * GET one URL the model, a merchant or the directory named. https only, no
 * redirect, never a loopback, private or link-local host.
 */
export async function guardedGet(
  fetchImpl: typeof fetch | undefined,
  url: string,
  what: string,
): Promise<Response> {
  try {
    return await guardedFetch(
      fetchImpl,
      url,
      { method: "GET", headers: { accept: "application/json" } },
      { what, publicOnly: true },
    );
  } catch (err) {
    if (err instanceof NetworkPolicyError) {
      throw new OrderOfferError("url_refused", err.message);
    }
    throw err;
  }
}

/** Fetch the merchant's JWKS from its directory registration. */
export async function fetchMerchantJwks(
  registration: DiscoveryMerchant,
  fetchImpl: typeof fetch | undefined,
): Promise<{ keys: unknown[] }> {
  const jwksRes = await guardedGet(fetchImpl, registration.jwks_url, "jwks_url");
  if (!jwksRes.ok) {
    throw new OrderOfferError(
      "merchant_jwks_unavailable",
      `${registration.jwks_url} answered ${jwksRes.status}`,
    );
  }
  const jwksBody = await readJsonCapped(jwksRes);
  const keys =
    jwksBody !== null &&
    typeof jwksBody === "object" &&
    Array.isArray((jwksBody as { keys?: unknown }).keys)
      ? (jwksBody as { keys: unknown[] }).keys
      : [];
  return { keys };
}

/** Resolve a merchant's verified directory registration by audience. */
export async function findMerchantRegistration(
  merchantAudience: string,
  discovery?: DiscoveryClientConfig,
): Promise<DiscoveryMerchant> {
  const res = await listMerchants(
    { merchantAudience, pageSize: 1 },
    discovery,
  );
  const row = res.merchants.find(
    (m) =>
      m.merchant_audience === merchantAudience &&
      m.verification_status === "verified",
  );
  if (!row) {
    throw new OrderOfferError(
      "merchant_not_in_directory",
      `${merchantAudience} is not a verified merchant in the OID4Pay directory`,
    );
  }
  return row;
}

export interface FetchedOrderOffer extends VerifiedOrderOffer {
  registration: DiscoveryMerchant;
  offerUrl: string;
}

/**
 * GET the per-order offer, verify its signature against the merchant's
 * directory-registered JWKS, and (when given) check it against the hints of
 * the pay URI. Redirects are refused: the signature covers the URL fetched.
 */
export async function fetchVerifiedOrderOffer(args: {
  offerUrl: string;
  fetchImpl?: typeof fetch;
  discovery?: DiscoveryClientConfig;
  expect?: {
    offerId?: string;
    amountMinor?: number;
    currency?: string;
    merchant?: string;
  };
  now?: number;
}): Promise<FetchedOrderOffer> {
  let offerUrl: URL;
  try {
    offerUrl = requireHttps(args.offerUrl, "offer_url");
  } catch (err) {
    throw new OrderOfferError("offer_url_invalid", (err as Error).message);
  }
  const res = await guardedGet(args.fetchImpl, offerUrl.toString(), "offer_url");
  if (!res.ok) {
    throw new OrderOfferError(
      "offer_fetch_failed",
      `${offerUrl.toString()} answered ${res.status}`,
    );
  }
  const body = await readJsonCapped(res);
  const unverified = parseOrderOffer(body);
  const registration = await findMerchantRegistration(
    unverified.merchant,
    args.discovery ?? (args.fetchImpl ? { fetchImpl: args.fetchImpl } : undefined),
  );
  const jwks = await fetchMerchantJwks(registration, args.fetchImpl);
  const verified = verifyOrderOffer({
    body,
    headers: {
      signatureInput: res.headers.get("signature-input") ?? "",
      signature: res.headers.get("signature") ?? "",
      contentDigest: res.headers.get("content-digest") ?? "",
      contentType: res.headers.get("content-type") ?? "",
    },
    targetUri: offerUrl.toString(),
    jwks,
    ...(args.now !== undefined ? { now: args.now } : {}),
  });
  const e = args.expect;
  if (e) {
    const o = verified.offer;
    const diffs: string[] = [];
    if (e.offerId !== undefined && e.offerId !== o.offer_id) diffs.push("offer_id");
    if (e.amountMinor !== undefined && e.amountMinor !== o.total_minor) diffs.push("amount");
    if (e.currency !== undefined && e.currency !== o.currency) diffs.push("currency");
    if (e.merchant !== undefined && e.merchant !== o.merchant) diffs.push("merchant");
    if (diffs.length > 0) {
      throw new OrderOfferError(
        "offer_mismatch",
        `the signed offer differs from the request in: ${diffs.join(", ")}`,
      );
    }
  }
  return { ...verified, registration, offerUrl: offerUrl.toString() };
}
