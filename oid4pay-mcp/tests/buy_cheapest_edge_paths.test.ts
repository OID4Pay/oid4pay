// Additional gap coverage for `agent_buy_cheapest_from_store`.
//
// `buy_cheapest.test.ts` and `agent_buy_cheapest_from_store.test.ts`
// lock the happy path, the order-bound wire shape, the empty/filtered
// catalog short-circuits, the catalog 5xx surface, the PAR-leg 400 and
// the payment-leg 402/502. This file covers the legs and code branches
// those two files do NOT exercise:
//
//   1. token-leg refusal: PAR + authorize succeed, /oauth/token
//      answers 400; the tool answers failed token_refused with the AS
//      error code and the merchant payment API is never called.
//   2. authorize-leg fault: /oauth/authorize answers 500; the tool
//      answers failed transport_error and never pays.
//   3. no mandate: the token response omits `mandate_jwt`; the tool
//      answers failed no_mandate (a structured result, not a tool
//      error) and never pays.
//   4. cheapest-selection tie: two in-stock EUR items at the same
//      price; Node's Array.prototype.sort is stable so the first in
//      catalog order wins.
//   5. in_stock:false exclusion at the wrapper level.
//   6. in_stock omitted is treated as available.
//   7. category filter excludes every item -> the no-match error and
//      zero PARs.
//   8. ships_to_country is accepted but NOT a selection filter.

import { afterEach, describe, expect, it } from "vitest";

import type { Catalog } from "../src/lib/catalog.js";

import {
  startMcpWorld,
  WORLD_REDIRECT_URI,
  WORLD_STORE_URL,
  type McpWorld,
  type McpWorldOptions,
} from "./orderWorld.js";

function args(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    store_url: WORLD_STORE_URL,
    max_amount_minor: 9999,
    currency: "EUR",
    redirect_uri: WORLD_REDIRECT_URI,
    ...overrides,
  };
}

const THREE_OFFER_CATALOG: Catalog = {
  merchant_id: "merch_three_offers",
  items: [
    { sku: "offer-ten-eur", in_stock: true, amount_minor: 1000, currency: "EUR" },
    { sku: "offer-five-eur", in_stock: true, amount_minor: 500, currency: "EUR" },
    { sku: "offer-eight-eur", in_stock: true, amount_minor: 800, currency: "EUR" },
  ],
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

let mcp: McpWorld | undefined;

async function start(options: McpWorldOptions = {}): Promise<McpWorld> {
  mcp = await startMcpWorld(options);
  return mcp;
}

afterEach(async () => {
  await mcp?.close();
  mcp = undefined;
});

describe("test_buy_cheapest_token_leg_fails", () => {
  it("answers failed token_refused with the AS code and never pays", async () => {
    const { world, callTool, parCount } = await start({
      interceptAs: (path) =>
        path === "/oauth/token"
          ? jsonResponse(400, {
              error: "invalid_grant",
              error_description: "authorization code expired",
            })
          : undefined,
    });
    world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect(payload).toMatchObject({
      status: "failed",
      error: { code: "token_refused" },
      failure_code: "invalid_grant",
    });
    expect((payload.error as { description: string }).description).toMatch(
      /token failed: 400/,
    );
    expect(world.nonceCalls).toHaveLength(0);
    expect(world.paymentCalls).toHaveLength(0);
    expect(parCount()).toBe(1);
  });
});

describe("test_buy_cheapest_authorize_leg_fails", () => {
  it("answers failed transport_error on an authorize 500 and never pays", async () => {
    const { world, callTool } = await start({
      interceptAs: (path) =>
        path === "/oauth/authorize"
          ? new Response("internal error", { status: 500 })
          : undefined,
    });
    world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect(payload.status).toBe("failed");
    expect((payload.error as { code: string }).code).toBe("transport_error");
    expect((payload.error as { description: string }).description).toMatch(
      /authorize expected a 302\/303 redirect or a pending approval; got 500/,
    );
    expect(world.paymentCalls).toHaveLength(0);
  });
});

describe("test_buy_cheapest_no_mandate_failed", () => {
  it("answers failed no_mandate as a structured result and never pays", async () => {
    const { world, callTool } = await start({
      // Strip mandate_jwt from the fake AS token answer.
      interceptAs: async (path, forward) => {
        if (path !== "/oauth/token") {
          return undefined;
        }
        const res = await forward();
        const body = (await res.json()) as Record<string, unknown>;
        delete body.mandate_jwt;
        return jsonResponse(res.status, body);
      },
    });
    world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect((payload.chosen as { sku: string }).sku).toBe("offer-five-eur");
    expect(payload).toMatchObject({
      status: "failed",
      error: { code: "no_mandate" },
    });
    expect(world.nonceCalls).toHaveLength(0);
    expect(world.paymentCalls).toHaveLength(0);
  });
});

describe("test_buy_cheapest_price_tie_is_deterministic", () => {
  it("breaks a price tie by catalog order (stable sort) and pays the first equal-priced item", async () => {
    const { world, callTool } = await start();
    world.setCatalog({
      merchant_id: "merch_tie",
      items: [
        { sku: "offer-eight", in_stock: true, amount_minor: 800, currency: "EUR" },
        { sku: "offer-five-a", in_stock: true, amount_minor: 500, currency: "EUR" },
        { sku: "offer-five-b", in_stock: true, amount_minor: 500, currency: "EUR" },
      ],
    });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const chosen = reply.json().chosen as { sku: string; amount_minor: number };
    expect(chosen.sku).toBe("offer-five-a");
    expect(chosen.amount_minor).toBe(500);
    expect(world.paymentCalls).toHaveLength(1);
    expect(world.nonceCalls[0]!.body.offer_id).toBe("ORD-offer-five-a");
  });
});

describe("test_buy_cheapest_skips_out_of_stock_via_wrapper", () => {
  it("skips a cheaper in_stock:false item and pays the cheapest in-stock item", async () => {
    const { world, callTool } = await start();
    world.setCatalog({
      merchant_id: "merch_stock",
      items: [
        { sku: "offer-cheap-oos", in_stock: false, amount_minor: 100, currency: "EUR" },
        { sku: "offer-mid-in-stock", in_stock: true, amount_minor: 600, currency: "EUR" },
        { sku: "offer-expensive-in-stock", in_stock: true, amount_minor: 1200, currency: "EUR" },
      ],
    });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const chosen = reply.json().chosen as { sku: string; amount_minor: number };
    expect(chosen.sku).toBe("offer-mid-in-stock");
    expect(chosen.amount_minor).toBe(600);
    expect(world.paymentCalls).toHaveLength(1);
  });
});

describe("test_buy_cheapest_missing_in_stock_is_eligible", () => {
  it("treats an item with no in_stock field as in-stock and pays for it when cheapest", async () => {
    const { world, callTool } = await start();
    world.setCatalog({
      merchant_id: "merch_no_stock_field",
      items: [
        { sku: "offer-no-stock-field-cheapest", amount_minor: 300, currency: "EUR" },
        { sku: "offer-explicit-in-stock", in_stock: true, amount_minor: 900, currency: "EUR" },
      ],
    });
    const reply = await callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const chosen = reply.json().chosen as { sku: string; amount_minor: number };
    expect(chosen.sku).toBe("offer-no-stock-field-cheapest");
    expect(chosen.amount_minor).toBe(300);
    expect(world.paymentCalls).toHaveLength(1);
  });
});

describe("test_buy_cheapest_category_excludes_all", () => {
  it("returns isError when the category filter matches no item and never reaches /oauth/par", async () => {
    const { world, callTool, parCount } = await start();
    world.setCatalog({
      merchant_id: "merch_categories",
      items: [
        { sku: "offer-textiles", category: "textiles", in_stock: true, amount_minor: 500, currency: "EUR" },
        { sku: "offer-homeware", category: "homeware", in_stock: true, amount_minor: 800, currency: "EUR" },
      ],
    });
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ category: "electronics" }),
    );
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/no in-stock matching items/i);
    expect(world.paymentCalls).toHaveLength(0);
    expect(parCount()).toBe(0);
  });
});

describe("test_buy_cheapest_ships_to_country_is_not_a_filter", () => {
  it("ignores ships_to_country (no shipping predicate) and still pays the cheapest item", async () => {
    const { world, callTool } = await start();
    world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await callTool(
      "agent_buy_cheapest_from_store",
      args({ ships_to_country: "ZZ" }),
    );
    expect(reply.isError).toBe(false);
    const chosen = reply.json().chosen as { sku: string; amount_minor: number };
    expect(chosen.sku).toBe("offer-five-eur");
    expect(chosen.amount_minor).toBe(500);
    expect(world.paymentCalls).toHaveLength(1);
  });
});
