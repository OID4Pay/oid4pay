// Tests for the CDN catalog verifier.
//
// The browser-targeted entry point at src/index.js runs auto-boot
// code under `if (typeof window !== 'undefined')` which the Node
// test runner does not satisfy, so importing the module here is
// inert. We test the pure verifier helpers (verifyCatalog,
// pickInStock, pickCheapestMatching) using the Web Crypto API that
// ships in Node as `globalThis.crypto` and the bundled ML-DSA-65
// verifier.

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  CATALOG_CONTEXT_IRI,
  CATALOG_TYPE,
  CATALOG_VERSION,
  pickCheapestMatching,
  MAX_JWKS_BYTES,
  pickInStock,
  verifyCatalog as verifyCatalogStrict,
} from "../src/catalog.js";
import { verifyCatalog } from "./pinned.mjs";
import { NetworkError, OfferVerifyError } from "../src/errors.js";
import { makeEd25519Key, makeMlDsaKey, makeX25519EncJwk } from "./fixtures.mjs";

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

function sampleItems() {
  return [
    {
      sku: "demo-blanket",
      name: "Cotton Tote Bag",
      amountMinor: 8999,
      currency: "EUR",
      inStock: true,
      offerUrl: "/products/demo-blanket",
    },
    {
      sku: "demo-sock-grey",
      name: "Ceramic Mug (Grey)",
      amountMinor: 1250,
      currency: "EUR",
      inStock: true,
      offerUrl: "/products/demo-sock-grey",
    },
    {
      sku: "demo-sock-black",
      name: "Ceramic Mug (Black)",
      amountMinor: 1450,
      currency: "EUR",
      inStock: false,
      offerUrl: "/products/demo-sock-black",
    },
    {
      sku: "demo-backpack",
      name: "Demo Backpack",
      amountMinor: 1299,
      currency: "EUR",
      inStock: true,
      offerUrl: "/products/demo-backpack",
    },
  ];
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

function itemDigest(item) {
  const canonical = canonicalStringify(itemCanonicalBody(item));
  return createHash("sha256").update(canonical, "utf-8").digest("base64url");
}

function buildSignedCatalogPayload({
  merchant,
  items,
  page,
  pageSize,
  key,
  ttlSeconds = 300,
  now,
  catalogUrl,
}) {
  const totalItems = items.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const start = (page - 1) * pageSize;
  const end = start + pageSize;
  const pageItems = items.slice(start, end);
  const wall = now ?? Math.floor(Date.now() / 1000);
  const expiresAt = wall + ttlSeconds;
  const url = catalogUrl ?? `${merchant.replace(/\/$/, "")}/.well-known/oid4ac-catalog`;

  const itemsJson = pageItems.map((item) => {
    const body = itemCanonicalBody(item);
    body.offer_digest = itemDigest(item);
    return body;
  });
  let nextLink = null;
  if (page < totalPages) {
    nextLink = `/.well-known/oid4ac-catalog?page=${page + 1}`;
  }

  function formatIsoUtc(seconds) {
    return new Date(seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  const integrity = {
    "@context": CATALOG_CONTEXT_IRI,
    "@type": CATALOG_TYPE,
    merchant,
    version: CATALOG_VERSION,
    catalog_url: url,
    generated_at: formatIsoUtc(wall),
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

  const canonical = canonicalStringify(integrity);
  const bodyDigest = createHash("sha256").update(canonical, "utf-8").digest();
  const contentDigest = `sha-256=:${bodyDigest.toString("base64")}:`;

  const components = [
    "@method",
    "@target-uri",
    "@authority",
    "content-type",
    "content-digest",
  ];
  const componentsSerialised = components.map((c) => `"${c}"`).join(" ");
  const nonce = "test-catalog-nonce";
  const paramsValue = `(${componentsSerialised});keyid="${key.kid}";created=${wall};expires=${expiresAt};alg="${key.httpAlg}";nonce="${nonce}"`;
  const signatureInput = `catalog-sig=${paramsValue}`;

  const u = new URL(url);
  let authority = u.host.toLowerCase();
  if (u.protocol === "https:" && authority.endsWith(":443"))
    authority = authority.slice(0, -":443".length);
  else if (u.protocol === "http:" && authority.endsWith(":80"))
    authority = authority.slice(0, -":80".length);

  const lines = [];
  for (const c of components) {
    const name = c.toLowerCase();
    if (name === "@method") lines.push(`"@method": GET`);
    else if (name === "@target-uri") lines.push(`"@target-uri": ${url}`);
    else if (name === "@authority") lines.push(`"@authority": ${authority}`);
    else if (name === "content-type") lines.push(`"content-type": application/json`);
    else if (name === "content-digest") lines.push(`"content-digest": ${contentDigest}`);
  }
  lines.push(`"@signature-params": ${paramsValue}`);
  const signatureBase = Buffer.from(lines.join("\n"), "utf-8");
  const sigBytes = key.sign(signatureBase);
  const signature = `catalog-sig=:${sigBytes.toString("base64")}:`;

  return {
    ...integrity,
    signature_input: signatureInput,
    signature,
    content_digest: contentDigest,
  };
}

function setupKey() {
  const key = makeMlDsaKey("catalog-merchant-kid");
  return { key, kid: key.kid, merchantJwks: { keys: [key.publicJwk] } };
}

// ---------------------------------------------------------------------------
// Signature round trip
// ---------------------------------------------------------------------------

test("test_catalog_signature_round_trip", async () => {
  const { key, kid, merchantJwks } = setupKey();
  const items = sampleItems();
  const response = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items,
    page: 1,
    pageSize: 50,
    key,
  });
  const verified = await verifyCatalog(response, merchantJwks, {
    expectedMerchant: "https://shop.example.com",
  });
  assert.equal(verified.merchant, "https://shop.example.com");
  assert.equal(verified.alg, "ml-dsa-65");
  assert.equal(verified.keyid, kid);
  assert.equal(verified.page.totalItems, items.length);
});

// ---------------------------------------------------------------------------
// Pagination
// ---------------------------------------------------------------------------

test("test_catalog_pagination", async () => {
  const { key, kid, merchantJwks } = setupKey();
  const items = sampleItems();
  const page1 = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items,
    page: 1,
    pageSize: 2,
    key,
  });
  assert.equal(page1.next, "/.well-known/oid4ac-catalog?page=2");
  const v1 = await verifyCatalog(page1, merchantJwks);
  assert.equal(v1.page.number, 1);
  assert.equal(v1.page.totalPages, 2);
  assert.equal(v1.items.length, 2);

  const page2 = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items,
    page: 2,
    pageSize: 2,
    key,
  });
  assert.equal(page2.next, null);
  const v2 = await verifyCatalog(page2, merchantJwks);
  assert.equal(v2.page.number, 2);
  assert.equal(v2.items[0].sku, "demo-sock-black");
  assert.equal(v2.items[1].sku, "demo-backpack");
});

// ---------------------------------------------------------------------------
// pick_cheapest_matching
// ---------------------------------------------------------------------------

test("test_catalog_pick_cheapest_matching", () => {
  const items = sampleItems();
  const cheapest = pickCheapestMatching(items, "sock");
  assert.notEqual(cheapest, null);
  assert.equal(cheapest.sku, "demo-sock-grey");
  assert.equal(cheapest.amountMinor, 1250);

  const glob = pickCheapestMatching(items, "demo-back*");
  assert.notEqual(glob, null);
  assert.equal(glob.sku, "demo-backpack");

  assert.equal(pickCheapestMatching(items, "nonexistent"), null);

  const inStock = pickInStock(items);
  assert.equal(inStock.length, 3);
  for (const item of inStock) assert.equal(item.inStock, true);
});

// ---------------------------------------------------------------------------
// Expired catalog rejected
// ---------------------------------------------------------------------------

test("test_catalog_expired_rejected", async () => {
  const { key, kid, merchantJwks } = setupKey();
  const issuedAt = Math.floor(Date.now() / 1000) - 3600;
  const response = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items: sampleItems(),
    page: 1,
    pageSize: 50,
    key,
    ttlSeconds: 300,
    now: issuedAt,
  });
  await assert.rejects(
    () => verifyCatalog(response, merchantJwks),
    (err) => {
      assert.ok(err instanceof OfferVerifyError);
      assert.equal(err.code, "catalog_expired");
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// ML-DSA-65 only
// ---------------------------------------------------------------------------

test("test_catalog_mixed_jwks_verifies", async () => {
  // The merchant JWKS also carries an X25519 enc key and an Ed25519 key
  // under other kids; they are passed over, not refused.
  const { key, kid } = setupKey();
  const jwks = {
    keys: [makeX25519EncJwk("enc-kid"), makeEd25519Key("legacy-kid").publicJwk, key.publicJwk],
  };
  const response = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items: sampleItems(),
    page: 1,
    pageSize: 50,
    key,
  });
  const verified = await verifyCatalog(response, jwks);
  assert.equal(verified.keyid, kid);
});

test("test_catalog_ed25519_signed_refused_at_alg_gate", async () => {
  // A catalog signed with a classical algorithm (a real Ed25519 signature) is
  // refused even though the JWKS holds the matching Ed25519 key.
  const legacy = makeEd25519Key("catalog-legacy-kid");
  const response = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items: sampleItems(),
    page: 1,
    pageSize: 50,
    key: legacy,
  });
  await assert.rejects(
    () => verifyCatalog(response, { keys: [legacy.publicJwk] }),
    (err) => {
      assert.ok(err instanceof OfferVerifyError);
      assert.equal(err.code, "catalog_alg_rejected");
      return true;
    },
  );
});

test("test_catalog_keyid_naming_okp_key_refused", async () => {
  const { key, kid } = setupKey();
  const stale = makeEd25519Key(kid);
  const response = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items: sampleItems(),
    page: 1,
    pageSize: 50,
    key,
  });
  await assert.rejects(
    () => verifyCatalog(response, { keys: [stale.publicJwk] }),
    (err) => {
      assert.ok(err instanceof OfferVerifyError);
      assert.equal(err.code, "catalog_alg_mismatch");
      return true;
    },
  );
});

// ---------------------------------------------------------------------------
// Required options, JWKS fetch policy and input hygiene
// ---------------------------------------------------------------------------

function signedCatalog(overrides = {}) {
  const { key, merchantJwks } = setupKey();
  const response = buildSignedCatalogPayload({
    merchant: "https://shop.example.com",
    items: sampleItems(),
    page: 1,
    pageSize: 50,
    key,
    ...overrides,
  });
  return { response, merchantJwks };
}

function withFetch(fn, impl) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = impl;
  return Promise.resolve(fn()).finally(() => {
    globalThis.fetch = realFetch;
  });
}

const neverFetch = async () => {
  throw new Error("fetch must not be called");
};

test("verifyCatalog without expectedMerchant rejects with invalid_options", async () => {
  const { response, merchantJwks } = signedCatalog();
  for (const options of [undefined, {}, { expectedMerchant: "" }]) {
    await assert.rejects(
      () => verifyCatalogStrict(response, merchantJwks, options),
      (err) => {
        assert.ok(err instanceof OfferVerifyError);
        assert.equal(err.code, "invalid_options");
        assert.match(err.message, /expectedMerchant/);
        return true;
      },
    );
  }
});

test("verifyCatalog refuses a catalog of another merchant", async () => {
  const { response, merchantJwks } = signedCatalog();
  await assert.rejects(
    () =>
      verifyCatalog(response, merchantJwks, { expectedMerchant: "https://other.example.com" }),
    (err) => err instanceof OfferVerifyError && err.code === "catalog_merchant_mismatch",
  );
});

test("verifyCatalog pins the fetched catalog URL when given", async () => {
  const { response, merchantJwks } = signedCatalog();
  const ok = await verifyCatalog(response, merchantJwks, {
    catalogUrl: "https://shop.example.com/.well-known/oid4ac-catalog",
  });
  assert.equal(ok.merchant, "https://shop.example.com");
  await assert.rejects(
    () => verifyCatalog(response, merchantJwks, { catalogUrl: "https://shop.example.com/elsewhere" }),
    (err) => err instanceof OfferVerifyError && err.code === "catalog_target_uri_mismatch",
  );
});

for (const [label, bad] of [
  ["a number", 42],
  ["an empty string", ""],
  ["a relative path", "/.well-known/oid4ac-catalog"],
  ["null", null],
]) {
  test(`verifyCatalog with a catalog_url that is ${label} raises a typed error`, async () => {
    const { response, merchantJwks } = signedCatalog();
    response.catalog_url = bad;
    await assert.rejects(
      () => verifyCatalog(response, merchantJwks),
      (err) =>
        err instanceof OfferVerifyError && err.code === "catalog_signature_malformed",
    );
  });
}

/**
 * A failed JWKS fetch reaches the caller as OfferVerifyError
 * "jwks_fetch_failed"; the NetworkError with the specific code is its cause.
 */
function isFetchFailure(err, codeMatches) {
  return (
    err instanceof OfferVerifyError &&
    err.code === "jwks_fetch_failed" &&
    err.cause instanceof NetworkError &&
    codeMatches(err.cause.code)
  );
}

test("a catalog refused on its face costs no JWKS request", async () => {
  const jwksUrl = "https://shop.example.com/.well-known/jwks.json";
  const tampers = [
    ["alg ed25519", (si) => si.replace('alg="ml-dsa-65"', 'alg="ed25519"'), "catalog_alg_rejected"],
    ["alg hmac-sha256", (si) => si.replace('alg="ml-dsa-65"', 'alg="hmac-sha256"'), "catalog_alg_rejected"],
    ["no alg parameter", (si) => si.replace(';alg="ml-dsa-65"', ""), "catalog_signature_malformed"],
  ];
  for (const [label, tamper, code] of tampers) {
    const { response } = signedCatalog();
    response.signature_input = tamper(String(response.signature_input));
    let calls = 0;
    await withFetch(
      () =>
        assert.rejects(
          () => verifyCatalog(response, jwksUrl),
          (err) => {
            assert.ok(err instanceof OfferVerifyError, label);
            assert.equal(err.code, code, label);
            return true;
          },
        ),
      async () => {
        calls += 1;
        throw new Error("fetch must not be called");
      },
    );
    assert.equal(calls, 0, `${label}: the JWKS URL was requested`);
  }
});

test("a catalog with an accepted algorithm does fetch, and a failed fetch keeps its cause", async () => {
  const { response } = signedCatalog();
  let calls = 0;
  await withFetch(
    () =>
      assert.rejects(
        () => verifyCatalog(response, "https://shop.example.com/.well-known/jwks.json"),
        (err) => isFetchFailure(err, () => true),
      ),
    async () => {
      calls += 1;
      throw new TypeError("connection refused");
    },
  );
  assert.equal(calls, 1);
});

test("verifyCatalog refuses a plain-http or malformed JWKS URL before any request", async () => {
  const { response } = signedCatalog();
  for (const url of [
    "http://shop.example.com/jwks.json",
    "ftp://shop.example.com/jwks.json",
    "not a url",
  ]) {
    await withFetch(
      () =>
        assert.rejects(
          () => verifyCatalog(response, url),
          (err) => isFetchFailure(err, (code) => /^jwks_url_/.test(code)),
        ),
      neverFetch,
    );
  }
});

test("verifyCatalog allows http for localhost, 127.0.0.1 and ::1 JWKS URLs", async () => {
  for (const url of [
    "http://localhost:8080/jwks.json",
    "http://127.0.0.1:8080/jwks.json",
    "http://[::1]:8080/jwks.json",
  ]) {
    const { response, merchantJwks } = signedCatalog();
    const verified = await withFetch(
      () => verifyCatalog(response, url),
      async () => new Response(JSON.stringify(merchantJwks), { status: 200 }),
    );
    assert.equal(verified.merchant, "https://shop.example.com");
  }
});

test("verifyCatalog refuses a JWKS body over 1 MiB", async () => {
  const { response } = signedCatalog();
  // Declared length over the cap.
  await withFetch(
    () =>
      assert.rejects(
        () => verifyCatalog(response, "https://shop.example.com/jwks.json"),
        (err) => isFetchFailure(err, (code) => code === "jwks_body_too_large"),
      ),
    async () =>
      new Response("{}", {
        status: 200,
        headers: { "content-length": String(MAX_JWKS_BYTES + 1) },
      }),
  );
  // No content-length: the streamed body is cut off at the cap.
  const chunk = new Uint8Array(64 * 1024).fill(0x20);
  let sent = 0;
  await withFetch(
    () =>
      assert.rejects(
        () => verifyCatalog(response, "https://shop.example.com/jwks.json"),
        (err) => isFetchFailure(err, (code) => code === "jwks_body_too_large"),
      ),
    async () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            controller.enqueue(chunk);
            sent += chunk.byteLength;
            if (sent > 4 * MAX_JWKS_BYTES) controller.close();
          },
        }),
        { status: 200 },
      ),
  );
  assert.ok(sent < MAX_JWKS_BYTES + 8 * chunk.byteLength, "the read stopped near the cap");
});

test("verifyCatalog times out a hung JWKS request with a NetworkError", async () => {
  const { response } = signedCatalog();
  await withFetch(
    () =>
      assert.rejects(
        () =>
          verifyCatalog(response, "https://shop.example.com/jwks.json", {
            jwksTimeoutMs: 20,
          }),
        (err) =>
          isFetchFailure(err, (code) => code === "jwks_fetch_transport_error") &&
          err.cause.retryable === true,
      ),
    (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => reject(new Error("aborted")));
      }),
  );
});

test("verifyCatalog times out a JWKS body that stalls after the headers", async () => {
  const { response } = signedCatalog();
  await withFetch(
    () =>
      assert.rejects(
        () =>
          verifyCatalog(response, "https://shop.example.com/jwks.json", {
            jwksTimeoutMs: 20,
          }),
        (err) => isFetchFailure(err, (code) => code === "jwks_fetch_transport_error"),
      ),
    async (_url, init) =>
      new Response(
        new ReadableStream({
          start(controller) {
            init.signal.addEventListener("abort", () => controller.error(new Error("aborted")));
          },
        }),
        { status: 200 },
      ),
  );
});

test("verifyCatalog never follows a JWKS redirect", async () => {
  const { response, merchantJwks } = signedCatalog();
  let calls = 0;
  await withFetch(
    () =>
      assert.rejects(
        () => verifyCatalog(response, "https://shop.example.com/jwks.json"),
        (err) =>
          isFetchFailure(err, (code) => code === "jwks_redirect_refused") &&
          err.cause.retryable === false,
      ),
    async (_url, init) => {
      calls += 1;
      assert.equal(init.redirect, "manual");
      // A following fetch would land on a valid JWKS; this one must not.
      return new Response(JSON.stringify(merchantJwks), {
        status: 302,
        headers: { location: "https://shop.example.com/other-jwks.json" },
      });
    },
  );
  assert.equal(calls, 1);
});

test("verifyCatalog treats an opaque redirect as a refused redirect", async () => {
  const { response } = signedCatalog();
  await withFetch(
    () =>
      assert.rejects(
        () => verifyCatalog(response, "https://shop.example.com/jwks.json"),
        (err) => isFetchFailure(err, (code) => code === "jwks_redirect_refused"),
      ),
    async () => ({ type: "opaqueredirect", status: 0, ok: false, body: null, headers: new Headers() }),
  );
});
