// Extra branch-coverage tests for `src/lib/discovery.ts`.
//
// `tests/discovery.test.ts` covers the happy path and the
// missing-signature rejection. This file fills the remaining branches:
//
//   - invalid merchant_id regex rejection (defence against path
//     traversal: only [A-Za-z0-9_:-] is allowed)
//   - non-2xx HTTP response surfaces an Error with status text
//   - response body that is not a JSON object (e.g. JSON array, plain
//     string) surfaces a descriptive Error
//   - response body missing the `items` array surfaces
//     UnverifiedCatalogError with missingField = "items"
//   - transport failure (fetchImpl throws) propagates the underlying
//     error rather than swallowing it
//   - listMerchants surfaces non-2xx upstream responses

import { describe, expect, it } from "vitest";

import {
  browseMerchant,
  listMerchants,
  UnverifiedCatalogError,
  type DiscoveryClientConfig,
} from "../src/lib/discovery.js";

const BASE_URL = "https://discover.example.test";

function withFetch(fetchImpl: typeof fetch): DiscoveryClientConfig {
  return { baseUrl: BASE_URL, fetchImpl };
}

function staticResponse(status: number, body: unknown): typeof fetch {
  return (() =>
    Promise.resolve(
      new Response(typeof body === "string" ? body : JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json" },
      }),
    )) as unknown as typeof fetch;
}

describe("test_browse_merchant_rejects_invalid_merchant_id", () => {
  it("refuses ids with path-traversal characters", async () => {
    const fetchImpl = staticResponse(200, {});
    await expect(
      browseMerchant("../etc/passwd", withFetch(fetchImpl)),
    ).rejects.toThrow(/merchant_id must be alphanumeric/);
    await expect(
      browseMerchant("merch with spaces", withFetch(fetchImpl)),
    ).rejects.toThrow(/merchant_id must be alphanumeric/);
    await expect(
      browseMerchant("merch/slash", withFetch(fetchImpl)),
    ).rejects.toThrow(/merchant_id must be alphanumeric/);
  });

  it("accepts ids matching [A-Za-z0-9_:-]+", async () => {
    const fetchImpl = staticResponse(200, {
      "@context": "https://oid4pay.com/contexts/oid4ac-catalog/v1",
      "@type": "OID4ACCatalog",
      merchant: "https://shop.example.com",
      catalog_url: "https://shop.example.com/.well-known/oid4ac-catalog",
      signature: "sig=:abc:",
      signature_input:
        'sig=("@method");keyid="k1";created=1;expires=999;alg="ml-dsa-65"',
      content_digest: "sha-256=:abc:",
      items: [],
    });
    await expect(
      browseMerchant("merch_demo-1:eu", withFetch(fetchImpl)),
    ).resolves.toBeDefined();
  });
});

describe("test_browse_merchant_surfaces_non_2xx", () => {
  it("throws when discovery returns 502", async () => {
    const fetchImpl = staticResponse(502, "bad gateway");
    await expect(
      browseMerchant("merch_x", withFetch(fetchImpl)),
    ).rejects.toThrow(/discovery returned 502/);
  });

  it("throws when discovery returns 429", async () => {
    const fetchImpl = staticResponse(429, { error: "rate_limited" });
    await expect(
      browseMerchant("merch_x", withFetch(fetchImpl)),
    ).rejects.toThrow(/discovery returned 429/);
  });
});

describe("test_browse_merchant_rejects_non_object_body", () => {
  it("rejects a JSON array body (not an object)", async () => {
    const fetchImpl = staticResponse(200, [
      { signature: "abc", signature_input: "abc", content_digest: "abc" },
    ]);
    await expect(
      browseMerchant("merch_x", withFetch(fetchImpl)),
    ).rejects.toThrow(/response body was not a JSON object/);
  });

  it("rejects a JSON null body", async () => {
    const fetchImpl = staticResponse(200, "null");
    await expect(
      browseMerchant("merch_x", withFetch(fetchImpl)),
    ).rejects.toThrow(/response body was not a JSON object/);
  });
});

describe("test_browse_merchant_rejects_non_array_items", () => {
  it("rejects a signed body whose `items` field is not an array", async () => {
    const fetchImpl = staticResponse(200, {
      signature: "sig=:abc:",
      signature_input:
        'sig=("@method");keyid="k1";created=1;expires=999;alg="ml-dsa-65"',
      content_digest: "sha-256=:abc:",
      items: "not an array",
    });
    let caught: unknown;
    try {
      await browseMerchant("merch_x", withFetch(fetchImpl));
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(UnverifiedCatalogError);
    expect((caught as UnverifiedCatalogError).missingField).toBe("items");
  });
});

describe("test_browse_merchant_propagates_transport_errors", () => {
  it("surfaces an Error thrown by fetchImpl rather than swallowing it", async () => {
    const fetchImpl = (() => {
      return Promise.reject(new Error("ECONNRESET"));
    }) as unknown as typeof fetch;
    await expect(
      browseMerchant("merch_x", withFetch(fetchImpl)),
    ).rejects.toThrow(/ECONNRESET/);
  });
});

describe("test_list_merchants_surfaces_non_2xx", () => {
  it("throws a descriptive error when discovery returns 500", async () => {
    const fetchImpl = staticResponse(500, { error: "internal" });
    await expect(
      listMerchants({ country: "NL" }, withFetch(fetchImpl)),
    ).rejects.toThrow(/discovery returned 500/);
  });

  it("propagates transport errors verbatim", async () => {
    const fetchImpl = (() => {
      return Promise.reject(new Error("connection timed out"));
    }) as unknown as typeof fetch;
    await expect(
      listMerchants({}, withFetch(fetchImpl)),
    ).rejects.toThrow(/connection timed out/);
  });
});

describe("test_list_merchants_emits_no_query_params_when_filters_absent", () => {
  it("calls /merchants with no query string when no filter is supplied", async () => {
    let capturedUrl = "";
    const fetchImpl = ((
      input: RequestInfo | URL,
    ): Promise<Response> => {
      capturedUrl = input instanceof URL ? input.toString() : input.toString();
      return Promise.resolve(
        new Response(
          JSON.stringify({
            merchants: [],
            total: 0,
            page: 1,
            page_size: 50,
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        ),
      );
    }) as typeof fetch;
    await listMerchants({}, withFetch(fetchImpl));
    const url = new URL(capturedUrl);
    expect(url.pathname).toBe("/merchants");
    // No query params set.
    expect(Array.from(url.searchParams.keys())).toHaveLength(0);
  });
});
