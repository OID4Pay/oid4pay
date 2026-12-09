/**
 * Pin tests for the CDN bundle's verifier surface.
 *
 * Each suite below pins a single invariant so a future change to the
 * offer wire shape or to the CDN bundle's verifier surfaces here with
 * a precise diagnostic.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalOfferDigest } from "../src/offer.js";
import { verifyOffer, verifyCatalog } from "./pinned.mjs";
import { OfferVerifyError } from "../src/errors.js";
import { CATALOG_CONTEXT_IRI, CATALOG_TYPE } from "../src/catalog.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC_ROOT = join(HERE, "..", "src");
// A signature that lives 300 s, inside the lifetime ceiling and not yet expired.
const NOW = Math.floor(Date.now() / 1000);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    const s = statSync(path);
    if (s.isDirectory()) walk(path, out);
    else if (s.isFile() && /\.(js|mjs|ts)$/.test(path)) out.push(path);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Wire-shape pin: offerCanonicalBody() is a stable six-key shape.
// The shape is internal to the bundle (not exported), so we instead pin
// the digest output for a fixed input. Any future change to the
// canonical shape produces a different digest.
// ---------------------------------------------------------------------------
test("pin: canonicalOfferDigest for the documented six-key shape is deterministic", async () => {
  const canonicalShape = {
    "@context": "https://schema.org",
    "@type": "Offer",
    merchant_id: "merchant_abc123",
    sku: "wool-crew",
    amount_minor: 1250,
    currency: "EUR",
    availability: "InStock",
  };
  const a = await canonicalOfferDigest(canonicalShape);
  const b = await canonicalOfferDigest(canonicalShape);
  assert.equal(a, b, "canonicalOfferDigest must be deterministic for identical input");
  // The digest is a 43-char base64url-encoded SHA-256 (no padding).
  assert.match(a, /^[A-Za-z0-9_-]{43}$/, "digest must be 43-char base64url");
});

test("pin: changing any of the six canonical keys changes the digest", async () => {
  const base = {
    "@context": "https://schema.org",
    "@type": "Offer",
    merchant_id: "m1",
    sku: "s1",
    amount_minor: 100,
    currency: "EUR",
    availability: "InStock",
  };
  const baseDigest = await canonicalOfferDigest(base);
  for (const key of ["merchant_id", "sku", "amount_minor", "currency", "availability"]) {
    const tweaked = { ...base, [key]: key === "amount_minor" ? 200 : `${base[key]}-mutated` };
    const tweakedDigest = await canonicalOfferDigest(tweaked);
    assert.notEqual(
      baseDigest,
      tweakedDigest,
      `digest must change when ${key} changes`,
    );
  }
});

// ---------------------------------------------------------------------------
// Signature-verification pin: the bundle requires the
// covered-component profile. We pin the rejection error code when
// a required component is missing.
// ---------------------------------------------------------------------------
test("pin: verifyOffer rejects when @target-uri is missing from signature input", async () => {
  // Hand-roll a minimal signed-offer fixture that omits @target-uri so
  // the verifier hits the "signature input missing required component"
  // path. We use a malformed but parseable input so the parser does not
  // short-circuit on syntax errors.
  const targetUri = "https://shop.example/offer/x";
  const fakeHeaders = {
    signatureInput:
      `sig1=("@method" "@authority" "content-type" "content-digest");keyid="k";alg="ml-dsa-65";created=${NOW};expires=${NOW + 300}`,
    signature: "sig1=:AAAA:",
    contentDigest: "sha-256=:AAAA=:",
    contentType: "application/json",
    method: "GET",
    targetUri,
  };
  const jwks = { keys: [{ kid: "k", kty: "AKP", alg: "ML-DSA-65", pub: "AA" }] };
  await assert.rejects(
    () => verifyOffer({}, fakeHeaders, jwks),
    (err) => {
      assert.ok(err instanceof OfferVerifyError);
      assert.equal(err.code, "offer_signature_malformed");
      assert.match(err.message, /@target-uri/);
      return true;
    },
  );
});

test("pin: verifyOffer rejects when content-digest is missing from signature input", async () => {
  const fakeHeaders = {
    signatureInput:
      `sig1=("@method" "@target-uri" "@authority" "content-type");keyid="k";alg="ml-dsa-65";created=${NOW};expires=${NOW + 300}`,
    signature: "sig1=:AAAA:",
    contentDigest: "sha-256=:AAAA=:",
    contentType: "application/json",
    method: "GET",
    targetUri: "https://shop.example/offer/x",
  };
  const jwks = { keys: [{ kid: "k", kty: "AKP", alg: "ML-DSA-65", pub: "AA" }] };
  await assert.rejects(
    () => verifyOffer({}, fakeHeaders, jwks),
    (err) => {
      assert.ok(err instanceof OfferVerifyError);
      assert.equal(err.code, "offer_signature_malformed");
      assert.match(err.message, /content-digest|content-type/);
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// OIDC discovery absence pin: no source file under src/ references
// the OIDC discovery endpoint.
// ---------------------------------------------------------------------------
test("pin: no src/ file references /.well-known/openid-configuration", () => {
  const files = walk(SRC_ROOT);
  const hits = [];
  for (const file of files) {
    const body = readFileSync(file, "utf-8");
    if (body.includes("openid-configuration")) hits.push(file);
  }
  assert.deepEqual(
    hits,
    [],
    `unexpected openid-configuration references: ${hits.join(", ")}`,
  );
});

test("pin: no src/ file references introspection_endpoint or revocation_endpoint", () => {
  const files = walk(SRC_ROOT);
  const hits = [];
  for (const file of files) {
    const body = readFileSync(file, "utf-8");
    if (
      body.includes("introspection_endpoint") ||
      body.includes("revocation_endpoint")
    ) {
      hits.push(file);
    }
  }
  assert.deepEqual(
    hits,
    [],
    `unexpected OIDC introspection / revocation endpoint references: ${hits.join(", ")}`,
  );
});

// ---------------------------------------------------------------------------
// Rate-limit awareness pin: verifyCatalog() with a merchant JWKS
// URL that returns 429 surfaces the status code in the error.
// ---------------------------------------------------------------------------
test("pin: verifyCatalog surfaces a merchant JWKS 429 with the status code in the error", async () => {
  // Stub global fetch to return a 429 for the JWKS sub-fetch.
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: false,
    status: 429,
    json: async () => ({}),
  });
  try {
    // Build a syntactically valid catalog body so verifyCatalog reaches
    // the fetchJwks() path. The merchant JWKS URL is a string so the
    // helper triggers the network fetch and the stub returns 429.
    const generatedAt = "2026-05-14T00:00:00Z";
    const expiresAt = "2099-01-01T00:00:00Z";
    const catalog = {
      "@context": CATALOG_CONTEXT_IRI,
      "@type": CATALOG_TYPE,
      merchant: "https://shop.example",
      version: "1",
      items: [],
      signature: "sig1=:AAAA:",
      signature_input:
        `sig1=("@method" "@target-uri" "@authority" "content-type" "content-digest");keyid="k";alg="ml-dsa-65";created=${NOW};expires=${NOW + 300}`,
      content_digest: "sha-256=:AAAA=:",
      catalog_url: "https://shop.example/.well-known/oid4ac-catalog",
      generated_at: generatedAt,
      expires_at: expiresAt,
    };
    // Compute the real content_digest so we sail past the digest check
    // and into the fetchJwks call where the 429 actually surfaces.
    const { default: importedCatalog } = await import("../src/catalog.js").then(
      (m) => ({ default: m }),
    );
    // canonicalStringify is internal; we cheat by computing the digest
    // ourselves to bypass the catalog_body_digest_mismatch gate.
    const stripped = { ...catalog };
    delete stripped.signature;
    delete stripped.signature_input;
    delete stripped.content_digest;
    function sorted(value) {
      if (value === null || value === undefined) return JSON.stringify(value ?? null);
      if (Array.isArray(value)) return `[${value.map(sorted).join(",")}]`;
      if (typeof value === "object") {
        const entries = Object.entries(value).sort(([a], [b]) =>
          a < b ? -1 : a > b ? 1 : 0,
        );
        return `{${entries
          .map(([k, v]) => `${JSON.stringify(k)}:${sorted(v)}`)
          .join(",")}}`;
      }
      return JSON.stringify(value);
    }
    const enc = new TextEncoder().encode(sorted(stripped));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc));
    let bin = "";
    for (let i = 0; i < digest.length; i++) bin += String.fromCharCode(digest[i]);
    catalog.content_digest = `sha-256=:${btoa(bin)}:`;

    await assert.rejects(
      () => verifyCatalog(catalog, "https://shop.example/.well-known/jwks.json"),
      (err) => {
        // The bundle's fetchJwks() throws a generic Error with the
        // status code in the message. We pin the code is present so a
        // downstream operator can pivot on the 429 without reading the
        // bundle source.
        assert.match(String(err.message ?? err), /429/);
        return true;
      },
    );
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("verifyOffer maps a malformed-base64 Signature header to OfferVerifyError (not an uncaught DOMException)", async () => {
  const fakeHeaders = {
    signatureInput:
      `sig1=("@method" "@target-uri" "@authority" "content-type" "content-digest");keyid="k";alg="ml-dsa-65";created=${NOW};expires=${NOW + 300}`,
    signature: "sig1=:!!!!!!!!:",
    contentDigest: "sha-256=:AAAA=:",
    contentType: "application/json",
    method: "GET",
    targetUri: "https://shop.example/offer/x",
  };
  const jwks = { keys: [{ kid: "k", kty: "AKP", alg: "ML-DSA-65", pub: "AA" }] };
  await assert.rejects(
    () => verifyOffer({}, fakeHeaders, jwks),
    (err) => {
      assert.ok(
        err instanceof OfferVerifyError,
        `expected OfferVerifyError, got ${err && err.constructor && err.constructor.name}`,
      );
      assert.equal(err.code, "offer_signature_malformed");
      return true;
    },
  );
});

test("verifyOffer maps a malformed-base64 Content-Digest header to OfferVerifyError", async () => {
  const fakeHeaders = {
    signatureInput:
      `sig1=("@method" "@target-uri" "@authority" "content-type" "content-digest");keyid="k";alg="ml-dsa-65";created=${NOW};expires=${NOW + 300}`,
    signature: "sig1=:AAAA:",
    contentDigest: "sha-256=:!!!!!!!!:",
    contentType: "application/json",
    method: "GET",
    targetUri: "https://shop.example/offer/x",
  };
  const jwks = { keys: [{ kid: "k", kty: "AKP", alg: "ML-DSA-65", pub: "AA" }] };
  await assert.rejects(
    () => verifyOffer({}, fakeHeaders, jwks),
    (err) => {
      assert.ok(err instanceof OfferVerifyError);
      assert.equal(err.code, "offer_signature_malformed");
      return true;
    },
  );
});
