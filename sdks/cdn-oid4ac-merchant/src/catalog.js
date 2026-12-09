/**
 * Browser-side OID4AC catalog verifier (CDN bundle).
 *
 * Catalog verification for the browser bundle, reduced to the verifier
 * surface only. There is no signing side here because a merchant key
 * never lives in the browser.
 *
 * The bundle ships:
 *
 *  - verifyCatalog(catalog, merchantJwksOrUrl, options): takes the
 *    merchant JWKS inline or fetches it from an https URL (body capped
 *    at 1 MiB, 5 second timeout), verifies the detached RFC 9421
 *    signature, refuses any expired body, returns a parsed
 *    VerifiedCatalog object. options.expectedMerchant is required.
 *  - pickInStock / pickCheapestMatching: small selection helpers.
 *
 * Catalogs are signed with ml-dsa-65 only, verified by the same
 * pipeline as a signed offer (./offer.js); ed25519 and
 * ecdsa-p256-sha256 are refused.
 */

import { NetworkError, OfferVerifyError } from "./errors.js";
import { b64urlEncode } from "./jwk.js";
import { MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS, verifySignedBody } from "./offer.js";

export const CATALOG_CONTEXT_IRI =
  "https://oid4pay.com/contexts/oid4ac-catalog/v1";
export const CATALOG_TYPE = "OID4ACCatalog";
export const CATALOG_VERSION = "1.0";
export const DEFAULT_CATALOG_PATH = "/.well-known/oid4ac-catalog";
export const DEFAULT_CATALOG_PAGE_SIZE = 50;
export const DEFAULT_CATALOG_TTL_SECONDS = 300;

function canonicalStringify(value) {
  if (value === null || value === undefined) return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  if (typeof value === "object") {
    const entries = Object.entries(value).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

function itemCanonicalBody(item) {
  const body = {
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

async function itemDigest(item) {
  const canonical = canonicalStringify(itemCanonicalBody(item));
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  return b64urlEncode(new Uint8Array(digest));
}

function parseIsoUtc(value) {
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

function stripSignatureFields(body) {
  const out = { ...body };
  delete out.signature;
  delete out.signature_input;
  delete out.content_digest;
  return out;
}

/** A JWKS larger than this is refused. */
export const MAX_JWKS_BYTES = 1024 * 1024;
/** How long a JWKS request may take, headers and body together. */
export const DEFAULT_JWKS_TIMEOUT_MS = 5_000;

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * Refuse a JWKS URL that is not https, other than http on a loopback host.
 * Throws a non-retryable NetworkError.
 */
export function assertJwksUrl(jwksUrl) {
  let url;
  try {
    url = new URL(jwksUrl);
  } catch {
    throw new NetworkError({
      code: "jwks_url_invalid",
      message: `JWKS URL ${JSON.stringify(jwksUrl)} is not a valid URL`,
    });
  }
  if (url.protocol === "https:") return;
  if (url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname)) return;
  throw new NetworkError({
    code: "jwks_url_insecure",
    message: `JWKS URL ${JSON.stringify(jwksUrl)} must use https (http is allowed only for localhost, 127.0.0.1 and ::1)`,
  });
}

function bodyTooLarge(jwksUrl) {
  return new NetworkError({
    code: "jwks_body_too_large",
    message: `JWKS body for ${jwksUrl} exceeds ${MAX_JWKS_BYTES} bytes`,
  });
}

async function readCappedText(response, jwksUrl) {
  const declared = response.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    if (Number.isFinite(length) && length > MAX_JWKS_BYTES) {
      await response.body?.cancel().catch(() => undefined);
      throw bodyTooLarge(jwksUrl);
    }
  }
  if (response.body === null) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_JWKS_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw bodyTooLarge(jwksUrl);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

async function fetchJwksOrThrow(jwksUrl, timeoutMs) {
  try {
    return await fetchJwks(jwksUrl, timeoutMs);
  } catch (err) {
    // The same outer shape the Node SDK gives a failed fetch: the
    // NetworkError with the specific code is the cause.
    throw new OfferVerifyError("jwks_fetch_failed", err instanceof Error ? err.message : String(err), {
      cause: err,
    });
  }
}

async function fetchJwks(jwksUrl, timeoutMs) {
  assertJwksUrl(jwksUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let response;
    try {
      // A redirect is never followed: manual mode returns the 3xx
      // response (Node) or an opaque redirect (a browser).
      response = await fetch(jwksUrl, {
        method: "GET",
        signal: controller.signal,
        redirect: "manual",
      });
    } catch (err) {
      throw new NetworkError({
        code: "jwks_fetch_transport_error",
        message: `JWKS fetch failed for ${jwksUrl}: ${err instanceof Error ? err.message : String(err)}`,
        retryable: true,
      });
    }
    if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel().catch(() => undefined);
      throw new NetworkError({
        code: "jwks_redirect_refused",
        message: `JWKS fetch for ${jwksUrl} answered with a redirect (HTTP ${response.status}); redirects are not followed`,
        statusCode: response.status === 0 ? undefined : response.status,
      });
    }
    if (!response.ok) {
      throw new NetworkError({
        code: response.status >= 500 ? "jwks_fetch_5xx" : "jwks_fetch_4xx",
        message: `JWKS fetch returned HTTP ${response.status} for ${jwksUrl}`,
        retryable: response.status >= 500,
        statusCode: response.status,
      });
    }
    let text;
    try {
      text = await readCappedText(response, jwksUrl);
    } catch (err) {
      if (err instanceof NetworkError) throw err;
      throw new NetworkError({
        code: "jwks_fetch_transport_error",
        message: `JWKS body read failed for ${jwksUrl}: ${err instanceof Error ? err.message : String(err)}`,
        retryable: true,
      });
    }
    let payload;
    try {
      payload = JSON.parse(text);
    } catch (err) {
      throw new NetworkError({
        code: "jwks_invalid_json",
        message: `JWKS body for ${jwksUrl} is not valid JSON: ${err.message}`,
      });
    }
    if (payload === null || typeof payload !== "object" || !Array.isArray(payload.keys)) {
      throw new NetworkError({
        code: "jwks_invalid_shape",
        message: `JWKS body for ${jwksUrl} does not match {keys: [...]}`,
      });
    }
    return payload;
  } finally {
    clearTimeout(timer);
  }
}

export async function verifyCatalog(catalogResponse, merchantJwksOrUrl, options) {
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
  if (
    catalogResponse === null ||
    typeof catalogResponse !== "object" ||
    Array.isArray(catalogResponse)
  ) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      "catalog response must be a JSON object",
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

  const signedCatalogUrl = catalogResponse.catalog_url;
  let catalogUrlValid = typeof signedCatalogUrl === "string" && signedCatalogUrl.length > 0;
  if (catalogUrlValid) {
    try {
      new URL(signedCatalogUrl);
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
  const computedDigest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  const computedBytes = new Uint8Array(computedDigest);
  // The signed body uses RFC 9530 sha-256=:base64: form, NOT base64url.
  let computedB64 = "";
  for (let i = 0; i < computedBytes.length; i++) {
    computedB64 += String.fromCharCode(computedBytes[i]);
  }
  const expectedDigest = `sha-256=:${btoa(computedB64)}:`;
  if (catalogResponse.content_digest !== expectedDigest) {
    throw new OfferVerifyError(
      "catalog_body_digest_mismatch",
      "content_digest field does not match the canonical body's SHA-256",
    );
  }

  // A URL is fetched inside the signed-body verifier, after the
  // algorithm gate, so a catalog signed with a refused algorithm costs no
  // network call.
  const jwksSource =
    typeof merchantJwksOrUrl === "string"
      ? () => fetchJwksOrThrow(merchantJwksOrUrl, options.jwksTimeoutMs ?? DEFAULT_JWKS_TIMEOUT_MS)
      : merchantJwksOrUrl;

  const headers = {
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
        createdSkewSeconds: options.createdSkewSeconds,
        // The caller's fetch URL when given; otherwise the signed
        // catalog_url, which still binds the signature to that URL.
        expectedTargetUri: options.catalogUrl ?? signedCatalogUrl,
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
  const page = {
    number: Number(pageRaw.number ?? 1),
    size: Number(pageRaw.size ?? DEFAULT_CATALOG_PAGE_SIZE),
    totalPages: Number(pageRaw.total_pages ?? 1),
    totalItems: Number(pageRaw.total_items ?? 0),
  };

  if (!Array.isArray(catalogResponse.items)) {
    throw new OfferVerifyError(
      "catalog_signature_malformed",
      "items field must be a list",
    );
  }
  const items = [];
  for (const raw of catalogResponse.items) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new OfferVerifyError(
        "catalog_signature_malformed",
        `items entry is not an object: ${JSON.stringify(raw)}`,
      );
    }
    const item = {
      sku: String(raw.sku ?? ""),
      name: String(raw.name ?? ""),
      amountMinor: Number(raw.amount_minor ?? 0),
      currency: String(raw.currency ?? ""),
      inStock: Boolean(raw.in_stock ?? false),
      offerUrl: String(raw.offer_url ?? ""),
      imageUrl: raw.image_url !== undefined ? String(raw.image_url) : undefined,
      description:
        raw.description !== undefined ? String(raw.description) : undefined,
    };
    if (raw.offer_digest !== undefined) {
      const recomputed = await itemDigest(item);
      if (raw.offer_digest !== recomputed) {
        throw new OfferVerifyError(
          "catalog_item_digest_mismatch",
          `item ${JSON.stringify(item.sku)} carries offer_digest ${JSON.stringify(raw.offer_digest)} but recomputed digest is ${JSON.stringify(recomputed)}`,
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

export function pickInStock(items) {
  return items.filter((item) => item.inStock);
}

export function pickCheapestMatching(items, skuPattern) {
  const candidates = pickInStock(items);
  if (candidates.length === 0) return null;
  let matcher;
  if (skuPattern.includes("*")) {
    const escaped = skuPattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(`^${escaped.replace(/\*/g, ".*")}$`, "i");
    matcher = (sku) => regex.test(sku);
  } else {
    const needle = skuPattern.toLowerCase();
    matcher = (sku) => sku.toLowerCase().includes(needle);
  }
  const matching = candidates.filter((item) => matcher(item.sku));
  if (matching.length === 0) return null;
  matching.sort((a, b) => {
    if (a.amountMinor !== b.amountMinor) return a.amountMinor - b.amountMinor;
    return a.sku < b.sku ? -1 : a.sku > b.sku ? 1 : 0;
  });
  return matching[0];
}
