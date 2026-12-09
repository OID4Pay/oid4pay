// Coverage for agent_buy_cheapest_from_store happy + error paths.
//
// The wrapper drives the chain:
//   GET /.well-known/oid4ac-catalog -> pickCheapest() -> the chosen
//   item's signed per-order offer -> OID4PayClient.pay() on the
//   order-bound path (PAR -> authorize -> token -> nonce -> payment).
// This file covers eight scenarios next to buy_cheapest.test.ts:
//
//   1. picks the lowest amount across three offers (10/5/8 EUR);
//      the order paid is the 5 EUR item's order.
//   2. answers paid only from the settlement status, with order_id,
//      settlement_id and the receipt.
//   3. currency match: mixed-currency catalog; the tool only ranks
//      within the requested currency.
//   4. metadata pass-through: the signed offer's lines reach the PAR
//      and the payment request; the presentation is bound to the nonce.
//   5. no offers: 0-item catalog; isError and never reaches /oauth/par.
//   6. store unreachable: catalog 503; the status shows in the error.
//   7. inner buy failure: the payment API refuses with 402
//      insufficient_funds; the tool answers failed with that
//      failure_code and does NOT fall back to the next-cheapest item.
//   8. max_amount_minor cap: every offer exceeds the cap; isError and
//      no payment leg.

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { decodeJwt } from "./classical.js";

import type { Catalog } from "../src/lib/catalog.js";
import { splitSdJwtPresentation } from "../src/lib/kbJwt.js";

import {
  startMcpWorld,
  WORLD_REDIRECT_URI,
  WORLD_STORE_URL,
  type McpWorld,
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

// Prices ordered 1000/500/800 minor units so the picker has to compare
// across the array rather than pick the first.
const THREE_OFFER_CATALOG: Catalog = {
  merchant_id: "merch_three_offers",
  items: [
    { sku: "offer-ten-eur", name: "Ten euro item", in_stock: true, amount_minor: 1000, currency: "EUR" },
    { sku: "offer-five-eur", name: "Five euro item", in_stock: true, amount_minor: 500, currency: "EUR" },
    { sku: "offer-eight-eur", name: "Eight euro item", in_stock: true, amount_minor: 800, currency: "EUR" },
  ],
};

let mcp: McpWorld;

beforeEach(async () => {
  mcp = await startMcpWorld();
});

afterEach(async () => {
  await mcp.close();
});

describe("test_agent_buy_cheapest_picks_lowest_amount", () => {
  it("ranks 10/5/8 EUR offers and pays the 5 EUR item's order", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    const chosen = payload.chosen as { sku: string; amount_minor: number; currency: string };
    expect(chosen.sku).toBe("offer-five-eur");
    expect(chosen.amount_minor).toBe(500);
    expect(chosen.currency).toBe("EUR");
    // The order paid is the chosen item's order, never another one.
    expect(mcp.world.offerFetches).toEqual([mcp.world.offerUrl("offer-five-eur")]);
    expect(mcp.world.nonceCalls[0]!.body.offer_id).toBe("ORD-offer-five-eur");
    expect(mcp.world.paymentCalls).toHaveLength(1);
    expect(mcp.world.paymentCalls[0]!.body.amount_minor).toBe(500);
  });
});

describe("test_agent_buy_cheapest_answers_paid_from_the_settlement", () => {
  it("surfaces order_id, settlement_id and the receipt of a succeeded settlement", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    mcp.world.setPaymentResponse({
      status: 200,
      body: {
        order_id: "order-pi",
        settlement: { id: "set-pi", status: "succeeded" },
        receipt: "eyJ.receipt-pi.sig",
      },
    });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.json()).toMatchObject({
      status: "paid",
      order_id: "order-pi",
      settlement_id: "set-pi",
      receipt: "eyJ.receipt-pi.sig",
    });
  });

  it("answers action_required when the card needs its holder", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    mcp.world.setPaymentResponse({
      status: 200,
      body: {
        order_id: "order-3ds",
        settlement: { id: "set-3ds", status: "requires_action" },
        receipt: null,
      },
    });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.json()).toMatchObject({
      status: "action_required",
      order_id: "order-3ds",
      settlement_id: "set-3ds",
    });
  });

  it("answers processing, not paid, for an HTTP 202 processing settlement", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    mcp.world.setPaymentResponse({
      status: 202,
      body: {
        order_id: "order-proc",
        settlement: { id: "set-proc", status: "processing" },
        receipt: null,
      },
    });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.json()).toMatchObject({
      status: "processing",
      order_id: "order-proc",
      settlement_id: "set-proc",
    });
  });
});

describe("test_agent_buy_cheapest_currency_match", () => {
  it("only ranks offers in the requested currency, ignoring cheaper foreign-currency offers", async () => {
    mcp.world.setCatalog({
      merchant_id: "merch_mixed_currency",
      items: [
        { sku: "offer-usd-cheapest", in_stock: true, amount_minor: 100, currency: "USD" },
        { sku: "offer-eur-mid", in_stock: true, amount_minor: 700, currency: "EUR" },
        { sku: "offer-eur-expensive", in_stock: true, amount_minor: 1500, currency: "EUR" },
      ],
    });
    const reply = await mcp.callTool(
      "agent_buy_cheapest_from_store",
      args({ currency: "EUR" }),
    );
    expect(reply.isError).toBe(false);
    const chosen = reply.json().chosen as { sku: string; currency: string; amount_minor: number };
    expect(chosen.sku).toBe("offer-eur-mid");
    expect(chosen.currency).toBe("EUR");
    expect(chosen.amount_minor).toBe(700);
    expect(mcp.world.paymentCalls[0]!.body.currency).toBe("EUR");
  });
});

describe("test_agent_buy_cheapest_passes_metadata", () => {
  it("threads the signed offer's lines into the PAR and the payment request", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const expectedLines = [
      { sku: "offer-five-eur", qty: 1, unit_price_minor: 500, currency: "EUR" },
    ];
    expect(mcp.as.state.lastParAuthorizationDetails![0]!.line_items).toEqual(
      expectedLines,
    );
    const body = mcp.world.paymentCalls[0]!.body;
    expect(body.line_items).toEqual(expectedLines);
    // The presentation is present and its KB-JWT carries the merchant's
    // single-use nonce.
    expect(typeof body.presentation).toBe("string");
    const kb = decodeJwt(
      splitSdJwtPresentation(body.presentation as string).kbJwt,
    ) as Record<string, unknown>;
    expect(kb.nonce).toBe(body.nonce);
  });
});

describe("test_agent_buy_cheapest_no_offers_404_handling", () => {
  it("returns isError on a zero-item catalog and never reaches /oauth/par", async () => {
    mcp.world.setCatalog({ merchant_id: "merch_no_offers", items: [] });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/no.*(offers|matching items|in.stock)/i);
    expect(mcp.parCount()).toBe(0);
  });
});

describe("test_agent_buy_cheapest_store_unreachable", () => {
  it("surfaces the store-side status when the catalog endpoint is 503", async () => {
    mcp.world.setCatalogResponse({
      status: 503,
      body: {
        error: "service_unavailable",
        error_description: "catalog backend draining; retry-after 30 seconds",
      },
    });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/agent_buy_cheapest_from_store failed/);
    expect(reply.text).toMatch(/503/);
    expect(mcp.parCount()).toBe(0);
  });
});

describe("test_agent_buy_cheapest_inner_buy_failure", () => {
  it("answers failed with the 402 failure_code and never tries the next-cheapest offer", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    mcp.world.setPaymentResponse({
      status: 402,
      body: {
        error: "insufficient_funds",
        error_description:
          "the funding instrument does not have enough balance to cover this charge",
      },
    });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", args());
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect(payload.status).toBe("failed");
    expect(payload.failure_code).toBe("insufficient_funds");
    expect((payload.error as { code: string }).code).toBe("payment_refused");
    // Exactly one payment request, for the chosen (cheapest) order.
    expect(mcp.world.paymentCalls).toHaveLength(1);
    expect(mcp.world.paymentCalls[0]!.body.amount_minor).toBe(500);
    expect(mcp.world.offerFetches).toHaveLength(1);
    // The mandate was issued before the payment leg failed.
    expect(mcp.as.state.lastIssuedMandateJwt).toBeDefined();
  });
});

describe("test_agent_buy_cheapest_max_amount_limit", () => {
  it("returns isError when every offer exceeds max_amount_minor and never calls pay()", async () => {
    mcp.world.setCatalog(THREE_OFFER_CATALOG);
    const reply = await mcp.callTool(
      "agent_buy_cheapest_from_store",
      args({ max_amount_minor: 100 }),
    );
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(
      /(no_affordable_offers|no in.stock matching items|under the cap)/i,
    );
    expect(mcp.world.paymentCalls).toHaveLength(0);
    expect(mcp.parCount()).toBe(0);
  });
});
