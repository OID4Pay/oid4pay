/**
 * Tests for the catalog protocol (serve + verify).
 *
 * Four core cases: signature round trip, pagination,
 * pickCheapestMatching, expired rejected.
 */

import { afterEach, describe, expect, test, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { exportJWK } from "jose";

import {
  CATALOG_CONTEXT_IRI,
  CATALOG_TYPE,
  CATALOG_VERSION,
  type CatalogItem,
  MlDsaKeyError,
  OfferVerifyError,
  pickCheapestMatching,
  pickInStock,
  serveCatalog,
  verifyCatalog,
} from "../src/index.js";
import { makeMlDsaKey, makeX25519EncJwk, type MlDsaTestKey } from "./fixtures.js";

/** The merchant catalog key: signs with privateKey (the AKP private JWK). */
interface MerchantKey {
  kid: string;
  privateKey: MlDsaTestKey["privateJwk"];
  publicJwk: MlDsaTestKey["publicJwk"];
}

async function makeMerchantKey(kid: string): Promise<MerchantKey> {
  const key = await makeMlDsaKey(kid);
  return { kid, privateKey: key.privateJwk, publicJwk: key.publicJwk };
}

function sampleItems(): CatalogItem[] {
  return [
    {
      sku: "demo-tote",
      name: "Cotton Tote Bag",
      amountMinor: 8999,
      currency: "EUR",
      inStock: true,
      offerUrl: "/products/demo-tote",
      description: "Reusable everyday tote bag.",
    },
    {
      sku: "demo-mug-grey",
      name: "Ceramic Mug (Grey)",
      amountMinor: 1250,
      currency: "EUR",
      inStock: true,
      offerUrl: "/products/demo-mug-grey",
    },
    {
      sku: "demo-mug-black",
      name: "Ceramic Mug (Black)",
      amountMinor: 1450,
      currency: "EUR",
      inStock: false,
      offerUrl: "/products/demo-mug-black",
    },
    {
      sku: "demo-backpack",
      name: "Canvas Backpack",
      amountMinor: 1299,
      currency: "EUR",
      inStock: true,
      offerUrl: "/products/demo-backpack",
    },
  ];
}

// Every call names the merchant the catalog claims, as a caller that meant
// to read that merchant's catalog would; a test may override the options.
function verifyPinned(
  response: Record<string, unknown>,
  jwks: Parameters<typeof verifyCatalog>[1],
  options: Partial<Parameters<typeof verifyCatalog>[2]> = {},
) {
  return verifyCatalog(response, jwks, {
    expectedMerchant: String(response["merchant"]),
    ...options,
  });
}

describe("catalog protocol", () => {
  // -------------------------------------------------------------------------
  // Signature round trip.
  // -------------------------------------------------------------------------

  test("test_catalog_signature_round_trip", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const items = sampleItems();
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items,
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });

    expect(response["@context"]).toBe(CATALOG_CONTEXT_IRI);
    expect(response["@type"]).toBe(CATALOG_TYPE);
    expect(response.version).toBe(CATALOG_VERSION);
    expect(response.merchant).toBe("https://shop.example.com");
    expect(typeof response.signature).toBe("string");
    expect(typeof response.signature_input).toBe("string");
    expect(String(response.content_digest)).toMatch(/^sha-256=:/);

    const jwks = { keys: [key.publicJwk] };
    const verified = await verifyPinned(response, jwks, {
      expectedMerchant: "https://shop.example.com",
    });
    expect(verified.merchant).toBe("https://shop.example.com");
    expect(verified.version).toBe(CATALOG_VERSION);
    expect(verified.page.number).toBe(1);
    expect(verified.page.totalItems).toBe(items.length);
    expect(verified.page.totalPages).toBe(1);
    expect(verified.next).toBeNull();
    expect(verified.alg).toBe("ml-dsa-65");
    expect(verified.keyid).toBe(key.kid);
    const skus = verified.items.map((i) => i.sku).sort();
    expect(skus).toEqual([
      "demo-backpack",
      "demo-mug-black",
      "demo-mug-grey",
      "demo-tote",
    ]);
  });

  test("tampered item is rejected with catalog_body_digest_mismatch", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    (response.items as Record<string, unknown>[])[0]!.amount_minor = 1;
    const jwks = { keys: [key.publicJwk] };
    await expect(verifyPinned(response, jwks)).rejects.toMatchObject({
      code: "catalog_body_digest_mismatch",
    });
  });

  test("alg substitution is rejected with catalog_alg_rejected", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    response.signature_input = String(response.signature_input).replace(
      'alg="ml-dsa-65"',
      'alg="hmac-sha256"',
    );
    const jwks = { keys: [key.publicJwk] };
    await expect(verifyPinned(response, jwks)).rejects.toMatchObject({
      code: "catalog_alg_rejected",
    });
  });

  // -------------------------------------------------------------------------
  // The algorithm is checked before any key lookup or network fetch.
  // -------------------------------------------------------------------------

  describe("a catalog refused on its face costs no JWKS request", () => {
    afterEach(() => {
      vi.unstubAllGlobals();
    });

    async function signedCatalog() {
      const key = await makeMerchantKey("merchant-kid");
      return serveCatalog({
        merchantAudience: "https://shop.example.com",
        items: sampleItems(),
        merchantSigningKey: key.privateKey,
        keyid: key.kid,
      });
    }

    test.each([
      ["alg ed25519", (si: string) => si.replace('alg="ml-dsa-65"', 'alg="ed25519"'), "catalog_alg_rejected"],
      ["alg hmac-sha256", (si: string) => si.replace('alg="ml-dsa-65"', 'alg="hmac-sha256"'), "catalog_alg_rejected"],
      ["no alg parameter", (si: string) => si.replace(';alg="ml-dsa-65"', ""), "catalog_signature_malformed"],
    ])("%s: %s", async (_label, tamper, code) => {
      const response = await signedCatalog();
      response.signature_input = tamper(String(response.signature_input));
      const fetchMock = vi.fn(async () => {
        throw new Error("no request is expected");
      });
      vi.stubGlobal("fetch", fetchMock);
      const url = "https://shop.example.com/.well-known/jwks.json";
      await expect(verifyPinned(response, url)).rejects.toMatchObject({
        name: "OfferVerifyError",
        code,
      });
      expect(fetchMock).toHaveBeenCalledTimes(0);
    });

    test("a JWKS cache is not asked either", async () => {
      const response = await signedCatalog();
      response.signature_input = String(response.signature_input).replace(
        'alg="ml-dsa-65"',
        'alg="ed25519"',
      );
      const get = vi.fn(async () => {
        throw new Error("no lookup is expected");
      });
      await expect(
        verifyPinned(response, "https://shop.example.com/.well-known/jwks.json", {
          jwksCache: { get } as never,
        }),
      ).rejects.toMatchObject({ code: "catalog_alg_rejected" });
      expect(get).toHaveBeenCalledTimes(0);
    });

    test("an accepted algorithm does fetch, and a failed fetch keeps its cause", async () => {
      const response = await signedCatalog();
      const fetchMock = vi.fn(async () => {
        throw new TypeError("connection refused");
      });
      vi.stubGlobal("fetch", fetchMock);
      const err = await verifyPinned(
        response,
        "https://shop.example.com/.well-known/jwks.json",
      ).catch((e: unknown) => e);
      expect(err).toMatchObject({ name: "OfferVerifyError", code: "jwks_fetch_failed" });
      expect((err as Error).cause).toBeDefined();
      expect(fetchMock).toHaveBeenCalled();
    });
  });

  // -------------------------------------------------------------------------
  // Pagination.
  // -------------------------------------------------------------------------

  test("test_catalog_pagination", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const items = sampleItems();
    const page1 = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items,
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
      page: 1,
      pageSize: 2,
    });
    const page1Meta = page1.page as Record<string, number>;
    expect(page1Meta.total_pages).toBe(2);
    expect(page1Meta.total_items).toBe(4);
    expect(page1.next).toBe("/.well-known/oid4ac-catalog?page=2");
    expect((page1.items as unknown[]).length).toBe(2);

    const jwks = { keys: [key.publicJwk] };
    const v1 = await verifyPinned(page1, jwks);
    expect(v1.page.number).toBe(1);
    expect(v1.page.totalPages).toBe(2);
    expect(v1.items.map((i) => i.sku)).toEqual([
      "demo-tote",
      "demo-mug-grey",
    ]);

    const page2 = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items,
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
      page: 2,
      pageSize: 2,
    });
    expect(page2.next).toBeNull();
    const v2 = await verifyPinned(page2, jwks);
    expect(v2.page.number).toBe(2);
    expect(v2.items.map((i) => i.sku)).toEqual([
      "demo-mug-black",
      "demo-backpack",
    ]);
  });

  // -------------------------------------------------------------------------
  // pickCheapestMatching.
  // -------------------------------------------------------------------------

  test("test_catalog_pick_cheapest_matching", () => {
    const items = sampleItems();
    const cheapest = pickCheapestMatching(items, "mug");
    expect(cheapest).not.toBeNull();
    expect(cheapest!.sku).toBe("demo-mug-grey");
    expect(cheapest!.amountMinor).toBe(1250);

    const glob = pickCheapestMatching(items, "demo-back*");
    expect(glob).not.toBeNull();
    expect(glob!.sku).toBe("demo-backpack");

    expect(pickCheapestMatching(items, "nonexistent")).toBeNull();

    const inStock = pickInStock(items);
    expect(inStock.length).toBe(3);
    for (const item of inStock) {
      expect(item.inStock).toBe(true);
    }
  });

  // -------------------------------------------------------------------------
  // Expired catalog rejected.
  // -------------------------------------------------------------------------

  test("test_catalog_expired_rejected", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const issuedAt = Math.floor(Date.now() / 1000) - 3600;
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
      ttlSeconds: 300,
      now: issuedAt,
    });
    const jwks = { keys: [key.publicJwk] };
    await expect(() => verifyPinned(response, jwks)).rejects.toMatchObject({
      code: "catalog_expired",
    });
    // Ensure the error is the OfferVerifyError subclass so the
    // structured-code branching pattern works across the SDK.
    try {
      await verifyPinned(response, jwks);
    } catch (err) {
      expect(err).toBeInstanceOf(OfferVerifyError);
    }
  });

  // -------------------------------------------------------------------------
  // ML-DSA-65 only. The signature input says ml-dsa-65, the JWKS may carry
  // other keys, and a classical signing key is refused with
  // the steps to make an ML-DSA-65 key instead of being used.
  // -------------------------------------------------------------------------

  test("catalog signature input names ml-dsa-65 and verifies against a mixed JWKS", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    expect(String(response.signature_input)).toContain('alg="ml-dsa-65"');
    const jwks = { keys: [await makeX25519EncJwk(), key.publicJwk] };
    const verified = await verifyPinned(response, jwks);
    expect(verified.alg).toBe("ml-dsa-65");
  });

  test("a catalog whose keyid resolves to an Ed25519 key is refused", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    const stale = { ...(await exportJWK(generateKeyPairSync("ed25519").publicKey)), kid: key.kid, alg: "EdDSA" };
    await expect(verifyPinned(response, { keys: [stale] })).rejects.toMatchObject({
      code: "catalog_alg_mismatch",
    });
  });

  test.each([
    ["an Ed25519 KeyObject", () => generateKeyPairSync("ed25519").privateKey],
    ["a P-256 KeyObject", () => generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey],
    [
      "an OKP private JWK",
      () => generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" }) as Record<string, unknown>,
    ],
    [
      "an EC private JWK",
      () =>
        generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ format: "jwk" }) as Record<
          string,
          unknown
        >,
    ],
  ])("serveCatalog refuses %s as the signing key", (_label, makeKey) => {
    expect(() =>
      serveCatalog({
        merchantAudience: "https://shop.example.com",
        items: sampleItems(),
        merchantSigningKey: makeKey() as never,
        keyid: "merchant-kid",
      }),
    ).toThrow(MlDsaKeyError);
  });

  test("serveCatalog refuses a public JWK (no seed) as the signing key", async () => {
    const key = await makeMerchantKey("merchant-kid");
    expect(() =>
      serveCatalog({
        merchantAudience: "https://shop.example.com",
        items: sampleItems(),
        merchantSigningKey: key.publicJwk,
        keyid: key.kid,
      }),
    ).toThrow(/generateKeyPair/);
  });

  // -------------------------------------------------------------------------
  // Required options and input hygiene.
  // -------------------------------------------------------------------------
  test("a missing expectedMerchant is refused with invalid_options", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    const jwks = { keys: [key.publicJwk] };
    for (const options of [undefined, {}, { expectedMerchant: "" }]) {
      await expect(verifyCatalog(response, jwks, options as never)).rejects.toMatchObject({
        name: "OfferVerifyError",
        code: "invalid_options",
      });
    }
    await expect(verifyCatalog(response, jwks, {} as never)).rejects.toThrow(/expectedMerchant/);
  });

  test("a catalog for another merchant is refused", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    await expect(
      verifyCatalog(response, { keys: [key.publicJwk] }, { expectedMerchant: "https://other.example.com" }),
    ).rejects.toMatchObject({ code: "catalog_merchant_mismatch" });
  });

  test("the catalog URL the caller fetched is pinned when given", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    const jwks = { keys: [key.publicJwk] };
    const ok = await verifyPinned(response, jwks, {
      catalogUrl: "https://shop.example.com/.well-known/oid4ac-catalog",
    });
    expect(ok.merchant).toBe("https://shop.example.com");
    await expect(
      verifyPinned(response, jwks, { catalogUrl: "https://shop.example.com/elsewhere" }),
    ).rejects.toMatchObject({ code: "catalog_target_uri_mismatch" });
  });

  test.each([
    ["a number", 42],
    ["an empty string", ""],
    ["a relative path", "/.well-known/oid4ac-catalog"],
    ["null", null],
  ])("a catalog_url that is %s raises a typed error, not a TypeError", async (_label, bad) => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    response["catalog_url"] = bad;
    await expect(verifyPinned(response, { keys: [key.publicJwk] })).rejects.toMatchObject({
      name: "OfferVerifyError",
      code: "catalog_signature_malformed",
    });
  });

  test("a JWKS URL over plain http is refused before any request", async () => {
    const key = await makeMerchantKey("merchant-kid");
    const response = serveCatalog({
      merchantAudience: "https://shop.example.com",
      items: sampleItems(),
      merchantSigningKey: key.privateKey,
      keyid: key.kid,
    });
    await expect(
      verifyPinned(response, "http://shop.example.com/jwks.json"),
    ).rejects.toMatchObject({ name: "OfferVerifyError", code: "jwks_fetch_failed" });
  });
});
