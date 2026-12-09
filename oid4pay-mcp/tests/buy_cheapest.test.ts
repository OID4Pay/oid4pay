// Unit tests for the MCP tool wrapper `agent_buy_cheapest_from_store`.
//
// The tool picks the cheapest catalog item, then pays that item's signed
// per-order offer through the order-bound flow: verify the offer against
// the merchant's directory JWKS, PAR with an `oid4ac_mandate_v1` entry
// carrying the offer digest, nonce bound to the order, DPoP-bound payment
// to the merchant's payment API. It never takes the verify-only path.
//
// The tests drive the registered tool through an in-memory MCP client
// (tests/orderWorld.ts: the merchant world signs every offer live and
// serves the directory row, the JWKS and the payment API; the fake AS
// plays the authorization server).

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { Catalog } from "../src/lib/catalog.js";
import { orderOfferDigest } from "../src/lib/orderOffer.js";

import {
  startMcpWorld,
  WORLD_CATALOG_URL,
  WORLD_PAYMENT_API_BASE,
  WORLD_REDIRECT_URI,
  WORLD_STORE_URL,
  type McpWorld,
  type McpWorldOptions,
} from "./orderWorld.js";

const HAPPY_CATALOG: Catalog = {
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
      sku: "demo-mug",
      name: "Demo coffee mug",
      category: "homeware",
      in_stock: true,
      amount_minor: 1499,
      currency: "EUR",
    },
  ],
};

function args(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    store_url: WORLD_STORE_URL,
    max_amount_minor: 9999,
    currency: "EUR",
    redirect_uri: WORLD_REDIRECT_URI,
    ...overrides,
  };
}

let mcp: McpWorld | undefined;

async function start(options: McpWorldOptions = {}): Promise<McpWorld> {
  mcp = await startMcpWorld(options);
  return mcp;
}

beforeEach(() => {
  mcp = undefined;
});

afterEach(async () => {
  await mcp?.close();
});

// ---------------------------------------------------------------------------
// 1. Happy path: 3-item catalog, picks the cheapest, pays its order.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_happy_path", () => {
  it("picks the lowest-priced item and answers paid from the settlement status", async () => {
    const { world, callTool } = await start();
    world.setCatalog(HAPPY_CATALOG);
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect((payload.chosen as { sku: string }).sku).toBe("demo-mug");
    expect(payload.status).toBe("paid");
    expect(payload.order_id).toBe("order-world-1");
    expect(payload.settlement_id).toBe("set-world-1");
    expect(typeof payload.receipt).toBe("string");
    expect(payload.offer_id).toBe("ORD-demo-mug");
    expect(world.paymentCalls).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// 2. The order-bound path end to end, and never the verify-only path.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_uses_the_order_bound_path", () => {
  it("verifies the signed offer, binds its digest in a v1 mandate request, and pays the order at the payment API", async () => {
    const { world, as, callTool } = await start();
    world.setCatalog(HAPPY_CATALOG);
    const seen: string[] = [];
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    for (const e of as.state.events) seen.push(e.url);

    // The signed per-order offer of the chosen item was fetched.
    expect(world.offerFetches).toEqual([world.offerUrl("demo-mug")]);
    // The PAR carries the order-bound mandate request built from the
    // signed body, with the offer digest and the settlement scope.
    const entry = as.state.lastParAuthorizationDetails![0]!;
    expect(entry.type).toBe("oid4ac_mandate_v1");
    expect(entry.offer_digest).toBe(orderOfferDigest(world.offerBody("demo-mug")));
    expect(entry.amount_minor).toBe(1499);
    expect(entry.merchant).toBe("https://shop.example.com");
    expect(as.state.lastParScope).toBe("openid oid4ac:payment");
    // The nonce is bound to the order and the payment goes to the
    // merchant's payment API, DPoP-bound.
    expect(world.nonceCalls).toHaveLength(1);
    expect(world.nonceCalls[0]!.body).toEqual({
      merchant_domain: "shop.example.com",
      offer_id: "ORD-demo-mug",
    });
    expect(world.paymentCalls).toHaveLength(1);
    const pay = world.paymentCalls[0]!;
    expect(pay.url).toBe(`${WORLD_PAYMENT_API_BASE}/oid4ac/payment`);
    expect(pay.headers["authorization"]).toMatch(/^DPoP /);
    expect(pay.body.offer_digest).toBe(entry.offer_digest);
    expect(pay.body.nonce).toBe("world-nonce-1");
    // No verify-mandate leg anywhere.
    expect(seen.some((u) => u.includes("verify-mandate"))).toBe(false);
    expect(reply.json().offer_digest).toBe(entry.offer_digest);
  });

  it("no longer accepts merchant_verify_url as an input", async () => {
    const { world, callTool } = await start();
    world.setCatalog(HAPPY_CATALOG);
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ merchant_verify_url: `${WORLD_STORE_URL}/verify-mandate` }),
    );
    // The unknown member is dropped; the payment still runs order-bound.
    expect(reply.isError).toBe(false);
    expect(reply.json().status).toBe("paid");
    expect(world.paymentCalls).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// 3. Empty catalog: isError, no AS contact.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_empty_catalog", () => {
  it("returns isError=true with a descriptive message when items is empty", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog({ merchant_id: "merch_empty", items: [] });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/no in-stock matching items under the cap/);
    expect(parCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 4. Catalog endpoint 502: isError with the upstream status.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_catalog_502", () => {
  it("returns isError=true with the upstream status when the catalog endpoint returns 502", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalogResponse({ status: 502, body: { error: "bad_gateway" } });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/agent_buy_cheapest_from_store failed/);
    expect(reply.text).toContain(WORLD_CATALOG_URL);
    expect(reply.text).toMatch(/502/);
    expect(parCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 5. Every item above the cap: isError, nothing fetched beyond the catalog.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_filter_no_match", () => {
  it("returns isError=true when every item is above max_amount_minor", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog(HAPPY_CATALOG);
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ max_amount_minor: 100 }),
    );
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/under the cap/);
    expect(world.offerFetches).toHaveLength(0);
    expect(parCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 6. Category filter.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_category_filter", () => {
  it("picks the cheapest item in the filtered category", async () => {
    const { world, callTool } = await start();
    world.setCatalog(HAPPY_CATALOG);
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ category: "textiles" }),
    );
    expect(reply.isError).toBe(false);
    expect((reply.json().chosen as { sku: string }).sku).toBe("demo-scarf");
    expect(world.paymentCalls[0]!.body.amount_minor).toBe(2599);
  });
});

// ---------------------------------------------------------------------------
// 7. Currency filter is case-insensitive.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_currency_filter_case_insensitive", () => {
  it("picks the cheapest item in the requested currency regardless of case", async () => {
    const { world, callTool } = await start();
    world.setCatalog({
      merchant_id: "merch_mixed",
      items: [
        { sku: "usd-cheap", in_stock: true, amount_minor: 100, currency: "USD" },
        { sku: "eur-mid", in_stock: true, amount_minor: 700, currency: "eur" },
        { sku: "eur-high", in_stock: true, amount_minor: 900, currency: "EUR" },
      ],
    });
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ currency: "eur" }),
    );
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect((payload.chosen as { sku: string }).sku).toBe("eur-mid");
    expect(payload.status).toBe("paid");
    expect(world.paymentCalls[0]!.body.currency).toBe("EUR");
  });
});

// ---------------------------------------------------------------------------
// 8. PAR refused after the pick: failed with the AS code, no payment.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_mandate_leg_par_fails", () => {
  it("answers failed with the AS error code when /oauth/par returns 400", async () => {
    const { world, callTool } = await start({
      interceptAs: (path) =>
        path === "/oauth/par"
          ? new Response(
              JSON.stringify({
                error: "invalid_authorization_details",
                error_description: "unsupported entry",
              }),
              { status: 400, headers: { "content-type": "application/json" } },
            )
          : undefined,
    });
    world.setCatalog(HAPPY_CATALOG);
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    expect(reply.json()).toMatchObject({
      status: "failed",
      error: { code: "authorization_refused" },
      failure_code: "invalid_authorization_details",
    });
    expect(world.nonceCalls).toHaveLength(0);
    expect(world.paymentCalls).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 9. The payment leg fails with a 5xx: failed transport_error.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_charge_leg_fails", () => {
  it("answers failed transport_error when the merchant payment API returns 502", async () => {
    const { world, callTool } = await start();
    world.setCatalog(HAPPY_CATALOG);
    world.setPaymentResponse({ status: 502, body: { error: "bad_gateway" } });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect(payload.status).toBe("failed");
    expect((payload.error as { code: string }).code).toBe("transport_error");
    expect((payload.error as { description: string }).description).toMatch(
      /merchant payment failed: 502/,
    );
  });
});

// ---------------------------------------------------------------------------
// 10. A catalog item without an offer_url is refused before the AS.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_refuses_item_without_offer_url", () => {
  it("returns isError=true and never reaches the AS", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog({
      merchant_id: "merch_no_offer",
      items: [
        {
          sku: "no-offer",
          in_stock: true,
          amount_minor: 500,
          currency: "EUR",
          offer_url: "",
        },
      ],
    });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/carries no offer_url/);
    expect(parCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 11. The signed offer decides: refuse an offer over the cap, in another
// currency, or for another item.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_checks_the_signed_offer", () => {
  it("refuses when the signed offer total is over the cap", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog(HAPPY_CATALOG);
    world.overrideOffer("demo-mug", { total_minor: 12000 });
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ max_amount_minor: 2000 }),
    );
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/totals 12000, over max_amount_minor 2000/);
    expect(parCount()).toBe(0);
  });

  it("refuses when the signed offer is in another currency", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog(HAPPY_CATALOG);
    world.overrideOffer("demo-mug", { currency: "USD" });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/is in USD, not EUR/);
    expect(parCount()).toBe(0);
  });

  it("refuses when the signed offer is for another item", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog(HAPPY_CATALOG);
    world.overrideOffer("demo-mug", { sku: "demo-blanket" });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/does not contain the chosen item demo-mug/);
    expect(parCount()).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 12. A human approval: approval_pending at once, resume pays the order.
// ---------------------------------------------------------------------------

describe("test_buy_cheapest_approval_pending", () => {
  it("answers approval_pending without waiting, then agent_payment_resume pays", async () => {
    const { world, as, callTool } = await start({
      fake: { scanConsent: "always" },
    });
    world.setCatalog(HAPPY_CATALOG);
    const started = await callTool("agent_buy_cheapest_from_store", args());
    expect(started.isError).toBe(false);
    const pending = started.json();
    expect(pending.status).toBe("approval_pending");
    expect((pending.chosen as { sku: string }).sku).toBe("demo-mug");
    expect(typeof pending.approve_url).toBe("string");
    expect(world.paymentCalls).toHaveLength(0);
    expect(as.state.statusPolls).toBe(0);

    as.approve();
    const done = await callTool("agent_payment_resume", {
      resume_token: pending.resume_token,
    });
    expect(done.json()).toMatchObject({
      status: "paid",
      order_id: "order-world-1",
    });
    expect(world.nonceCalls[0]!.body.offer_id).toBe("ORD-demo-mug");
    expect(world.paymentCalls).toHaveLength(1);
  });
});
