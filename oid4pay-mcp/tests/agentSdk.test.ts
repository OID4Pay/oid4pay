// Unit tests for the agent-payments SDK facade (src/agent-sdk.ts).
//
// The facade adds NO wire shapes; it composes the existing
// OID4PayClient + discovery + catalog helpers. These tests cover:
//   - AgentPaymentsClient.fromConfig + pay(): the order-bound chain
//     (signed per-order offer -> PAR -> authorize -> token -> nonce ->
//     payment), answering the agent payment result statuses.
//   - resume(): the non-blocking human approval.
//   - discoverMerchants / fetchStoreCatalog / pickCheapest:
//     injected-fetch wiring.
//   - buyCheapest: browse + pick + pay the chosen item's signed order,
//     including the no_match branch and the signed-offer checks.
//   - the typed bootstrap guards (no client_id -> AgentNotRegisteredError).

import { afterEach, describe, expect, it } from "vitest";

import {
  AgentPaymentsClient,
  AgentNotRegisteredError,
} from "../src/agent-sdk.js";
import { generateMlDsaKey } from "../src/lib/jwk.js";
import { __setResolverForTest } from "../src/lib/netGuard.js";
import { __clearPendingApprovalsForTest } from "../src/server/state.js";

import { buildFakeAs } from "./fakeAs.js";
import { buildOrderWorld, WORLD_STORE_URL } from "./orderWorld.js";

afterEach(() => {
  __clearPendingApprovalsForTest();
});

const AS_URL = "https://as.oid4pay.com";
const DISCOVERY_URL = "https://discover.oid4pay.com";
const MERCHANT_URL = "https://shop.example.com";

// ---------------------------------------------------------------------------
// Composed fetch: fakeAs for AS URLs, custom handlers for discovery +
// the merchant store.
// ---------------------------------------------------------------------------

interface Handlers {
  asFetch: typeof fetch;
  catalog?: () => Response;
  merchants?: () => Response;
}

function composeFetch(h: Handlers): typeof fetch {
  return (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.startsWith(AS_URL)) {
      return h.asFetch(input as never, init);
    }
    if (url.startsWith(`${DISCOVERY_URL}/merchants/`) && h.catalog) {
      return h.catalog();
    }
    if (url.startsWith(`${DISCOVERY_URL}/merchants`) && h.merchants) {
      return h.merchants();
    }
    if (url === `${MERCHANT_URL}/.well-known/oid4ac-catalog` && h.catalog) {
      return h.catalog();
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function registeredClient(fetchImpl: typeof fetch) {
  const dpopKey = await generateMlDsaKey();
  const clientAssertionKey = await generateMlDsaKey();
  // The fakeAs mints client-id `client-<setup_token>`; we wire the
  // SDK with an explicit clientId so we exercise pay() directly
  // without the on-disk registration record.
  return AgentPaymentsClient.fromConfig({
    asUrl: AS_URL,
    clientId: "client-test",
    keys: { dpopKey, clientAssertionKey },
    discoveryBaseUrl: DISCOVERY_URL,
    fetchImpl,
  });
}

// ---------------------------------------------------------------------------
// pay(): full happy-path chain through the existing fakeAs.
// ---------------------------------------------------------------------------

describe("AgentPaymentsClient.pay request defaults", () => {
  it("asks for the payment scope the AS supports and a scan step-up by default", async () => {
    const { fake, world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    await client.pay({ offerUrl: world.offerUrl("CHEAP") });
    expect(fake.state.lastParScope).toBe("openid oid4ac:payment");
    expect(fake.state.lastParAuthorizationDetails?.[0]?.consent_mode_hint).toBe("scan");
  });

  it("keeps an explicit consent mode hint and extra scope", async () => {
    const { fake, world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    await client.pay({
      offerUrl: world.offerUrl("CHEAP"),
      consentModeHint: "auto",
      extraScope: "payment:read",
    });
    expect(fake.state.lastParScope).toBe("openid oid4ac:payment payment:read");
    expect(fake.state.lastParAuthorizationDetails?.[0]?.consent_mode_hint).toBe("auto");
  });

  it("maps a merchant 5xx to a failed transport_error outcome", async () => {
    const { world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    world.setPaymentResponse({ status: 502, body: { error: "upstream boom" } });
    const outcome = await client.pay({ offerUrl: world.offerUrl("CHEAP") });
    expect(outcome.status).toBe("failed");
    if (outcome.status === "failed") {
      expect(outcome.error.code).toBe("transport_error");
    }
  });

  it("answers failed url_refused, with no request, when the offer host resolves to a private address", async () => {
    const { world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    __setResolverForTest(async () => ["10.1.2.3"]);
    const outcome = await client.pay({ offerUrl: world.offerUrl("CHEAP") });
    expect(outcome).toMatchObject({
      status: "failed",
      error: { code: "url_refused" },
    });
    expect(world.offerFetches).toEqual([]);
    expect(world.paymentCalls).toEqual([]);
  });

  it("throws AgentNotRegisteredError when no client_id is set", async () => {
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const client = AgentPaymentsClient.fromConfig({
      asUrl: AS_URL,
      keys: { dpopKey, clientAssertionKey },
      fetchImpl: composeFetch({
        asFetch: (await buildFakeAs({ asUrl: AS_URL })).fetchImpl,
      }),
    });
    await expect(
      client.pay({ offerUrl: `${MERCHANT_URL}/oid4ac/offer/x` }),
    ).rejects.toBeInstanceOf(AgentNotRegisteredError);
  });
});

// ---------------------------------------------------------------------------
// discovery + catalog wiring.
// ---------------------------------------------------------------------------

describe("AgentPaymentsClient discovery / catalog", () => {
  it("discoverMerchants returns the directory merchant list", async () => {
    const composed = composeFetch({
      asFetch: (await buildFakeAs({ asUrl: AS_URL })).fetchImpl,
      merchants: () =>
        jsonResponse({
          merchants: [
            {
              id: "example_store",
              merchant_audience: MERCHANT_URL,
              catalog_url: `${MERCHANT_URL}/.well-known/oid4ac-catalog`,
              jwks_url: `${MERCHANT_URL}/.well-known/jwks.json`,
              contact_email: "ops@example.com",
              business_name: "Example Store",
              kvk_number: "12345678",
              country: "NL",
              accepts_currency: ["EUR"],
              accepts_rail: ["card"],
              verification_status: "verified",
              created_at: "2026-05-01T00:00:00Z",
            },
          ],
          total: 1,
          page: 1,
          page_size: 50,
        }),
    });
    const client = await registeredClient(composed);
    const merchants = await client.discoverMerchants({ country: "NL" });
    expect(merchants).toHaveLength(1);
    expect(merchants[0]!.id).toBe("example_store");
  });

  it("fetchStoreCatalog + pickCheapest selects the cheapest in-stock match", async () => {
    const composed = composeFetch({
      asFetch: (await buildFakeAs({ asUrl: AS_URL })).fetchImpl,
      catalog: () =>
        jsonResponse({
          merchant_id: "example_store",
          items: [
            { sku: "A", category: "tea", in_stock: true, amount_minor: 900, currency: "EUR" },
            { sku: "B", category: "tea", in_stock: true, amount_minor: 500, currency: "EUR" },
            { sku: "C", category: "tea", in_stock: false, amount_minor: 100, currency: "EUR" },
          ],
        }),
    });
    const client = await registeredClient(composed);
    const catalog = await client.fetchStoreCatalog(MERCHANT_URL);
    const chosen = client.pickCheapest(catalog, {
      category: "tea",
      maxAmountMinor: 1000,
      currency: "EUR",
    });
    expect(chosen?.sku).toBe("B");
  });
});

// ---------------------------------------------------------------------------
// Order-bound pay() and resume().
// ---------------------------------------------------------------------------

async function orderBoundClient(fakeConfig: { scanConsent?: "on_hint" | "always" } = {}) {
  const fake = await buildFakeAs({ asUrl: AS_URL, ...fakeConfig });
  const world = buildOrderWorld();
  const client = await registeredClient(world.fetchFor(fake.fetchImpl));
  return { fake, world, client };
}

const TEA_CATALOG = {
  merchant_id: "example_store",
  items: [
    { sku: "CHEAP", category: "tea", in_stock: true, amount_minor: 750, currency: "EUR" },
    { sku: "PRICEY", category: "tea", in_stock: true, amount_minor: 9000, currency: "EUR" },
  ],
};

describe("AgentPaymentsClient.pay (order-bound)", () => {
  it("pays a signed per-order offer and answers paid from the settlement status", async () => {
    const { world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    const outcome = await client.pay({ offerUrl: world.offerUrl("CHEAP") });
    expect(outcome).toEqual({
      status: "paid",
      order_id: "order-world-1",
      settlement_id: "set-world-1",
      receipt: "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJvcmRlciI6MX0.c2ln",
    });
    expect(world.nonceCalls[0]!.body.offer_id).toBe("ORD-CHEAP");
  });

  it("answers approval_pending at once, then resume() pays after the approval", async () => {
    const { fake, world, client } = await orderBoundClient({
      scanConsent: "on_hint",
    });
    world.setCatalog(TEA_CATALOG);
    const started = await client.pay({
      offerUrl: world.offerUrl("CHEAP"),
      consentModeHint: "scan",
    });
    expect(started.status).toBe("approval_pending");
    if (started.status !== "approval_pending") return;
    expect(world.paymentCalls).toHaveLength(0);
    expect((await client.resume(started.resume_token)).status).toBe(
      "approval_pending",
    );
    fake.approve();
    const done = await client.resume(started.resume_token);
    expect(done.status).toBe("paid");
    expect(world.paymentCalls).toHaveLength(1);
  });

  it("answers failed with the offer error code when the offer cannot be verified", async () => {
    const { client } = await orderBoundClient();
    const outcome = await client.pay({
      offerUrl: "https://unknown.example.com/oid4ac/offer/1",
    });
    expect(outcome).toMatchObject({
      status: "failed",
      error: { code: "offer_fetch_failed" },
    });
  });
});

// ---------------------------------------------------------------------------
// buyCheapest: the canonical browse + pick + pay act.
// ---------------------------------------------------------------------------

describe("AgentPaymentsClient.buyCheapest", () => {
  it("returns no_match when nothing satisfies the filter", async () => {
    const composed = composeFetch({
      asFetch: (await buildFakeAs({ asUrl: AS_URL })).fetchImpl,
      catalog: () =>
        jsonResponse({
          merchant_id: "example_store",
          items: [
            { sku: "A", category: "wine", in_stock: true, amount_minor: 5000, currency: "EUR" },
          ],
        }),
    });
    const client = await registeredClient(composed);
    const result = await client.buyCheapest({
      storeUrl: MERCHANT_URL,
      category: "tea",
      maxAmountMinor: 1000,
      currency: "EUR",
    });
    expect(result.status).toBe("no_match");
  });

  it("browses, picks the cheapest, and pays its signed order end-to-end", async () => {
    const { world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    const result = await client.buyCheapest({
      storeUrl: WORLD_STORE_URL,
      category: "tea",
      maxAmountMinor: 1000,
      currency: "EUR",
    });
    expect(result.status).toBe("paid");
    if (result.status === "paid") {
      expect(result.chosen.sku).toBe("CHEAP");
      expect(result.order_id).toBe("order-world-1");
    }
    expect(world.offerFetches).toEqual([world.offerUrl("CHEAP")]);
  });

  it("refuses a signed offer over the cap with failed offer_mismatch and pays nothing", async () => {
    const { world, client } = await orderBoundClient();
    world.setCatalog(TEA_CATALOG);
    world.overrideOffer("CHEAP", { total_minor: 5000 });
    const result = await client.buyCheapest({
      storeUrl: WORLD_STORE_URL,
      category: "tea",
      maxAmountMinor: 1000,
      currency: "EUR",
    });
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "offer_mismatch" },
    });
    if (result.status === "failed") {
      expect(result.chosen.sku).toBe("CHEAP");
    }
    expect(world.paymentCalls).toHaveLength(0);
  });
});
