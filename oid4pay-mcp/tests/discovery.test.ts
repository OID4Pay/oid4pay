// MCP discovery tools tests.
//
// Four named tests covering the discovery brief:
//
//   - test_discovery_list_merchants_returns_paginated_results
//   - test_discovery_list_merchants_filter_by_country
//   - test_agent_browse_merchant_returns_verified_catalog
//   - test_agent_browse_merchant_rejects_unverified_catalog_signature
//
// All tests run against an injected `fetchImpl` that emulates the
// discovery service responses. We do NOT spin up an HTTP server;
// the discovery library is a thin wrapper around `fetch` and the
// behaviour the tests care about (pagination, filtering, signed-
// field rejection) is observable purely through request inspection
// and response construction.

import { describe, expect, it } from "vitest";

import {
  browseMerchant,
  listMerchants,
  UnverifiedCatalogError,
  type DiscoveryClientConfig,
  type ListMerchantsResponse,
  type SignedCatalog,
} from "../src/lib/discovery.js";

interface CapturedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
}

function stubFetchOk(
  payload: unknown,
  captured?: CapturedRequest[],
  contentType: string = "application/json",
): typeof fetch {
  return ((
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = input instanceof URL ? input.toString() : input.toString();
    const headers: Record<string, string> = {};
    if (init?.headers !== undefined) {
      const h = init.headers;
      if (h instanceof Headers) {
        h.forEach((v, k) => {
          headers[k] = v;
        });
      } else if (Array.isArray(h)) {
        for (const [k, v] of h) {
          headers[k] = v;
        }
      } else {
        for (const [k, v] of Object.entries(h as Record<string, string>)) {
          headers[k] = v;
        }
      }
    }
    if (captured !== undefined) {
      captured.push({ url, method: init?.method ?? "GET", headers });
    }
    return Promise.resolve(
      new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "content-type": contentType },
      }),
    );
  }) as typeof fetch;
}

const BASE_URL = "https://discover.example.test";

function withBaseUrl(fetchImpl: typeof fetch): DiscoveryClientConfig {
  return { baseUrl: BASE_URL, fetchImpl };
}

// -------------------------------------------------------------------------
// 1. test_discovery_list_merchants_returns_paginated_results
// -------------------------------------------------------------------------

describe("test_discovery_list_merchants_returns_paginated_results", () => {
  it("returns the paginated wire shape from the discovery service", async () => {
    const wireResponse: ListMerchantsResponse = {
      merchants: [
        {
          id: "merch_example_store",
          merchant_audience: "https://shop.example.com",
          catalog_url:
            "https://shop.example.com/.well-known/oid4ac-catalog",
          jwks_url: "https://shop.example.com/.well-known/jwks.json",
          contact_email: "ops@example.com",
          business_name: "Example Store",
          kvk_number: "",
          country: "NL",
          accepts_currency: ["EUR"],
          accepts_rail: ["card", "ideal"],
          verification_status: "verified",
          created_at: "2026-05-14T00:00:00Z",
          verified_at: "2026-05-14T00:00:00Z",
        },
        {
          id: "merch_example_boutique",
          merchant_audience: "https://store.example.com",
          catalog_url:
            "https://store.example.com/.well-known/oid4ac-catalog",
          jwks_url: "https://store.example.com/.well-known/jwks.json",
          contact_email: "ops@example.com",
          business_name: "Example Boutique",
          kvk_number: "",
          country: "NL",
          accepts_currency: ["EUR"],
          accepts_rail: ["card", "ideal"],
          verification_status: "verified",
          created_at: "2026-05-14T00:00:00Z",
          verified_at: "2026-05-14T00:00:00Z",
        },
      ],
      total: 2,
      page: 1,
      page_size: 50,
    };
    const captured: CapturedRequest[] = [];
    const fetchImpl = stubFetchOk(wireResponse, captured);
    const result = await listMerchants(
      { page: 1, pageSize: 50 },
      withBaseUrl(fetchImpl),
    );

    expect(result.merchants).toHaveLength(2);
    expect(result.merchants[0]?.id).toBe("merch_example_store");
    expect(result.total).toBe(2);
    expect(result.page).toBe(1);
    expect(result.page_size).toBe(50);

    expect(captured).toHaveLength(1);
    const url = new URL(captured[0]!.url);
    expect(url.pathname).toBe("/merchants");
    expect(url.searchParams.get("page")).toBe("1");
    expect(url.searchParams.get("page_size")).toBe("50");
    expect(captured[0]!.method).toBe("GET");
  });
});

// -------------------------------------------------------------------------
// 2. test_discovery_list_merchants_filter_by_country
// -------------------------------------------------------------------------

describe("test_discovery_list_merchants_filter_by_country", () => {
  it("propagates country / currency / rail / q filters into the query string", async () => {
    const wireResponse: ListMerchantsResponse = {
      merchants: [],
      total: 0,
      page: 1,
      page_size: 50,
    };
    const captured: CapturedRequest[] = [];
    const fetchImpl = stubFetchOk(wireResponse, captured);
    await listMerchants(
      {
        country: "NL",
        currency: "EUR",
        rail: "ideal",
        q: "tote",
      },
      withBaseUrl(fetchImpl),
    );
    expect(captured).toHaveLength(1);
    const url = new URL(captured[0]!.url);
    expect(url.searchParams.get("country")).toBe("NL");
    expect(url.searchParams.get("currency")).toBe("EUR");
    expect(url.searchParams.get("rail")).toBe("ideal");
    expect(url.searchParams.get("q")).toBe("tote");
  });
});

// -------------------------------------------------------------------------
// 3. test_agent_browse_merchant_returns_verified_catalog
// -------------------------------------------------------------------------

describe("test_agent_browse_merchant_returns_verified_catalog", () => {
  it("returns the signed catalog body when all required fields are present", async () => {
    const signedBody: SignedCatalog = {
      "@context": "https://oid4pay.com/contexts/oid4ac-catalog/v1",
      "@type": "OID4ACCatalog",
      merchant: "https://shop.example.com",
      catalog_url: "https://shop.example.com/.well-known/oid4ac-catalog",
      signature: "catalog-sig=:base64sig:",
      signature_input:
        'catalog-sig=("@method" "@target-uri");keyid="kid-1";created=1;expires=999;alg="ml-dsa-65"',
      content_digest: "sha-256=:base64digest:",
      items: [
        {
          "@type": "Offer",
          sku: "demo-throw",
          amount_minor: 8999,
          currency: "EUR",
          in_stock: true,
        },
      ],
    };
    const captured: CapturedRequest[] = [];
    const fetchImpl = stubFetchOk(signedBody, captured);
    const result = await browseMerchant("merch_example_store", withBaseUrl(fetchImpl));

    expect(result.signature).toBe(signedBody.signature);
    expect(result.signature_input).toBe(signedBody.signature_input);
    expect(result.content_digest).toBe(signedBody.content_digest);
    expect(result.items).toHaveLength(1);

    expect(captured).toHaveLength(1);
    const url = new URL(captured[0]!.url);
    expect(url.pathname).toBe("/merchants/merch_example_store/catalog-preview");
    expect(captured[0]!.method).toBe("GET");
  });
});

// -------------------------------------------------------------------------
// 4. test_agent_browse_merchant_rejects_unverified_catalog_signature
// -------------------------------------------------------------------------

describe("test_agent_browse_merchant_rejects_unverified_catalog_signature", () => {
  it("throws UnverifiedCatalogError when the response is missing signature", async () => {
    const unsignedBody = {
      "@context": "https://oid4pay.com/contexts/oid4ac-catalog/v1",
      "@type": "OID4ACCatalog",
      merchant: "https://shop.evil.test",
      catalog_url: "https://shop.evil.test/.well-known/oid4ac-catalog",
      // Note: NO signature, signature_input, or content_digest.
      items: [
        {
          "@type": "Offer",
          sku: "fake-throw",
          amount_minor: 1,
          currency: "EUR",
          in_stock: true,
        },
      ],
    };
    const fetchImpl = stubFetchOk(unsignedBody);
    await expect(
      browseMerchant("merch_evil", withBaseUrl(fetchImpl)),
    ).rejects.toBeInstanceOf(UnverifiedCatalogError);
  });

  it("throws UnverifiedCatalogError when only signature_input is missing", async () => {
    const partiallySigned = {
      "@context": "https://oid4pay.com/contexts/oid4ac-catalog/v1",
      "@type": "OID4ACCatalog",
      merchant: "https://shop.partial.test",
      catalog_url: "https://shop.partial.test/.well-known/oid4ac-catalog",
      signature: "catalog-sig=:abc:",
      // signature_input intentionally missing.
      content_digest: "sha-256=:abc:",
      items: [],
    };
    const fetchImpl = stubFetchOk(partiallySigned);
    let caught: unknown;
    try {
      await browseMerchant("merch_partial", withBaseUrl(fetchImpl));
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(UnverifiedCatalogError);
    expect((caught as UnverifiedCatalogError).missingField).toBe(
      "signature_input",
    );
  });
});
