// The agent computes the offer digest it binds into the mandate; the
// merchant recomputes it from the offer it signed. The two are separate
// implementations, so the canonical byte shape is the contract: sorted
// keys, no whitespace, raw UTF-8. The vector below pins the digest of a
// body with non-ASCII text.

import { describe, expect, it } from "vitest";

import { canonicalJsonValue } from "../src/lib/canonicalJson.js";
import { computeOfferDigest, offerUrlFor } from "../src/lib/catalog.js";

const NON_ASCII_OFFER_BODY = {
  "@context": "https://schema.org",
  "@type": "Offer",
  merchant: "https://shop.example.com",
  sku: "test-pinata",
  name: "Test Piñata 🎉",
  amount_minor: 1299,
  currency: "EUR",
  price: "12.99",
  priceCurrency: "EUR",
  line_items: [
    {
      sku: "test-pinata",
      qty: 1,
      unit_price_minor: 1299,
      currency: "EUR",
    },
  ],
};

const NON_ASCII_OFFER_DIGEST = "WCanB8xzyyAjQOVHSLDpwNA-8o2a1ADt_P7vGwEn798";

describe("test_offer_digest_non_ascii_vector", () => {
  it("matches the pinned digest of a body with non-ASCII text", () => {
    expect(computeOfferDigest(NON_ASCII_OFFER_BODY)).toBe(
      NON_ASCII_OFFER_DIGEST,
    );
  });

  it("emits non-ASCII as raw UTF-8 rather than an escape", () => {
    const canonical = canonicalJsonValue(NON_ASCII_OFFER_BODY);
    expect(canonical).toContain("Piñata");
    expect(canonical).not.toContain("\\u00f1");
  });

  it("is stable across key insertion order", () => {
    const reordered = {
      line_items: NON_ASCII_OFFER_BODY.line_items,
      currency: "EUR",
      "@type": "Offer",
      priceCurrency: "EUR",
      price: "12.99",
      amount_minor: 1299,
      sku: "test-pinata",
      name: "Test Piñata 🎉",
      merchant: "https://shop.example.com",
      "@context": "https://schema.org",
    };
    expect(computeOfferDigest(reordered)).toBe(NON_ASCII_OFFER_DIGEST);
  });
});

describe("test_offer_url_resolution", () => {
  it("resolves a relative offer_url against the store origin", () => {
    expect(offerUrlFor("/products/test-pinata", "https://shop.example.com")).toBe(
      "https://shop.example.com/products/test-pinata",
    );
  });

  it("leaves an absolute offer_url untouched", () => {
    expect(
      offerUrlFor(
        "https://offers.example.com/o/1",
        "https://shop.example.com",
      ),
    ).toBe("https://offers.example.com/o/1");
  });
});
