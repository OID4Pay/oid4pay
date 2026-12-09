// Unit tests for the merchant-side catalog client used by
// `agent_buy_cheapest_from_store`.
//
// Focus areas:
//   - catalogUrl rewrites any pathname / query / hash to the
//     /.well-known/oid4ac-catalog well-known location.
//   - fetchCatalog returns parsed JSON on 2xx; throws a descriptive
//     error on non-2xx.
//   - pickCheapest filters by category, currency, in-stock flag, and
//     the price cap; returns undefined when no candidate qualifies;
//     ties are broken by array order (stable sort).
//
// We never spin up an HTTP server. Every test injects a deterministic
// `fetchImpl` and inspects the request the catalog client emitted.

import { describe, expect, it } from "vitest";

import {
  catalogUrl,
  fetchCatalog,
  pickCheapest,
  type Catalog,
} from "../src/lib/catalog.js";

interface CapturedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
}

function captureFetch(
  response: { status: number; body: unknown } | (() => Response),
  captured?: CapturedRequest[],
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
    captured?.push({ url, method: init?.method ?? "GET", headers });
    if (typeof response === "function") {
      return Promise.resolve(response());
    }
    const body =
      typeof response.body === "string"
        ? response.body
        : JSON.stringify(response.body);
    return Promise.resolve(
      new Response(body, {
        status: response.status,
        headers: { "content-type": "application/json" },
      }),
    );
  }) as typeof fetch;
}

const SAMPLE_CATALOG: Catalog = {
  merchant_id: "merch_example_store",
  items: [
    {
      sku: "demo-blanket",
      name: "Demo throw blanket",
      category: "textiles",
      in_stock: true,
      amount_minor: 8999,
      currency: "EUR",
    },
    {
      sku: "demo-scarf",
      name: "Demo scarf",
      category: "textiles",
      in_stock: true,
      amount_minor: 2599,
      currency: "EUR",
    },
    {
      sku: "demo-mittens",
      name: "Demo mittens",
      category: "textiles",
      in_stock: false,
      amount_minor: 1999,
      currency: "EUR",
    },
    {
      sku: "demo-mug",
      name: "Demo coffee mug",
      category: "homeware",
      in_stock: true,
      amount_minor: 1499,
      currency: "EUR",
    },
    {
      sku: "demo-photo-book",
      name: "Demo photo book",
      category: "books",
      in_stock: true,
      amount_minor: 2599,
      currency: "USD",
    },
  ],
};

// ---------------------------------------------------------------------------
// catalogUrl
// ---------------------------------------------------------------------------

describe("test_catalog_url_normalises_to_well_known", () => {
  it("rewrites pathname, query, and hash to the well-known catalog path", () => {
    expect(catalogUrl("https://shop.example.com")).toBe(
      "https://shop.example.com/.well-known/oid4ac-catalog",
    );
    expect(catalogUrl("https://shop.example.com/")).toBe(
      "https://shop.example.com/.well-known/oid4ac-catalog",
    );
    expect(
      catalogUrl("https://shop.example.com/products?ref=email#anchor"),
    ).toBe("https://shop.example.com/.well-known/oid4ac-catalog");
  });
});

// ---------------------------------------------------------------------------
// fetchCatalog
// ---------------------------------------------------------------------------

describe("test_fetch_catalog_happy_path", () => {
  it("GETs the well-known endpoint with accept=application/json and returns the parsed body", async () => {
    const captured: CapturedRequest[] = [];
    const fetchImpl = captureFetch(
      { status: 200, body: SAMPLE_CATALOG },
      captured,
    );
    const result = await fetchCatalog({
      storeUrl: "https://shop.example.com",
      fetchImpl,
    });
    expect(result.merchant_id).toBe("merch_example_store");
    expect(result.items).toHaveLength(5);

    expect(captured).toHaveLength(1);
    expect(captured[0]!.url).toBe(
      "https://shop.example.com/.well-known/oid4ac-catalog",
    );
    expect(captured[0]!.method).toBe("GET");
    expect(captured[0]!.headers.accept).toBe("application/json");
  });
});

describe("test_fetch_catalog_propagates_http_errors", () => {
  it("throws a descriptive error when the merchant returns 404", async () => {
    const fetchImpl = captureFetch({ status: 404, body: { error: "absent" } });
    await expect(
      fetchCatalog({
        storeUrl: "https://shop.example.com",
        fetchImpl,
      }),
    ).rejects.toThrow(/404/);
  });

  it("throws a descriptive error when the merchant returns 503", async () => {
    const fetchImpl = captureFetch({ status: 503, body: "" });
    await expect(
      fetchCatalog({
        storeUrl: "https://shop.example.com",
        fetchImpl,
      }),
    ).rejects.toThrow(/503/);
  });
});

// ---------------------------------------------------------------------------
// pickCheapest
// ---------------------------------------------------------------------------

describe("test_pick_cheapest_returns_lowest_priced_match", () => {
  it("picks the lowest amount_minor across in-stock items when no filters apply", () => {
    const chosen = pickCheapest({ catalog: SAMPLE_CATALOG });
    expect(chosen?.sku).toBe("demo-mug");
  });

  it("respects the category filter", () => {
    const chosen = pickCheapest({
      catalog: SAMPLE_CATALOG,
      category: "textiles",
    });
    // demo-mittens is cheaper but out of stock, demo-scarf wins.
    expect(chosen?.sku).toBe("demo-scarf");
  });

  it("respects the currency filter (case-insensitive)", () => {
    const chosen = pickCheapest({
      catalog: SAMPLE_CATALOG,
      currency: "usd",
    });
    expect(chosen?.sku).toBe("demo-photo-book");
  });

  it("respects the max_amount_minor cap", () => {
    const chosen = pickCheapest({
      catalog: SAMPLE_CATALOG,
      currency: "EUR",
      maxAmountMinor: 2000,
    });
    expect(chosen?.sku).toBe("demo-mug");
  });

  it("returns undefined when no in-stock item matches the filters", () => {
    const chosen = pickCheapest({
      catalog: SAMPLE_CATALOG,
      category: "weapons",
    });
    expect(chosen).toBeUndefined();
  });

  it("returns undefined when no item is under the cap", () => {
    const chosen = pickCheapest({
      catalog: SAMPLE_CATALOG,
      currency: "EUR",
      maxAmountMinor: 100,
    });
    expect(chosen).toBeUndefined();
  });

  it("excludes items where in_stock is explicitly false", () => {
    const oneItemOnlyOutOfStock: Catalog = {
      merchant_id: "merch_x",
      items: [
        {
          sku: "out-of-stock",
          amount_minor: 100,
          currency: "EUR",
          in_stock: false,
        },
      ],
    };
    expect(pickCheapest({ catalog: oneItemOnlyOutOfStock })).toBeUndefined();
  });

  it("treats an unset in_stock flag as in-stock (default true)", () => {
    const unsetStock: Catalog = {
      merchant_id: "merch_x",
      items: [
        {
          sku: "no-stock-flag",
          amount_minor: 200,
          currency: "EUR",
        },
      ],
    };
    const chosen = pickCheapest({ catalog: unsetStock });
    expect(chosen?.sku).toBe("no-stock-flag");
  });

  it("breaks ties via array order (stable sort)", () => {
    const tied: Catalog = {
      merchant_id: "merch_tied",
      items: [
        {
          sku: "tied-first",
          amount_minor: 1000,
          currency: "EUR",
        },
        {
          sku: "tied-second",
          amount_minor: 1000,
          currency: "EUR",
        },
      ],
    };
    const chosen = pickCheapest({ catalog: tied });
    expect(chosen?.sku).toBe("tied-first");
  });
});
