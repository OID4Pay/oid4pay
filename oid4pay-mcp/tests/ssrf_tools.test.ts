// URLs the model names are checked before any request, and the approve
// link is checked before it is shown. Driven through the registered tools.

import { afterEach, describe, expect, it } from "vitest";

import { __setResolverForTest } from "../src/lib/netGuard.js";

import {
  startMcpWorld,
  WORLD_REDIRECT_URI,
  WORLD_STORE_URL,
  type McpWorld,
} from "./orderWorld.js";

let mcp: McpWorld | undefined;

afterEach(async () => {
  delete process.env.OID4PAY_DISCOVERY_URL;
  await mcp?.close();
  mcp = undefined;
});

// Count every request the world's fetch sees, by wrapping it.
function watchFetch(): { urls: string[] } {
  const urls: string[] = [];
  const inner = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    urls.push(typeof input === "string" ? input : input.toString());
    return inner(input, init);
  }) as typeof fetch;
  return { urls };
}

describe("offer_url", () => {
  it.each([
    "https://127.0.0.1/offer",
    "https://169.254.169.254/latest/meta-data/",
    "https://10.0.0.5/offer",
    "https://192.168.1.1/offer",
    "https://[::1]/offer",
    "https://[fd00::1]/offer",
    "https://localhost/offer",
  ])("refuses %s before any request", async (offerUrl) => {
    mcp = await startMcpWorld();
    const watch = watchFetch();
    const reply = await mcp.callTool("agent_payment_initiate", {
      offer_url: offerUrl,
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/url_refused|offer_url/);
    expect(watch.urls).toEqual([]);
    expect(mcp.parCount()).toBe(0);
  });

  it("refuses a name that resolves to a private address", async () => {
    mcp = await startMcpWorld();
    const watch = watchFetch();
    __setResolverForTest(async (host) =>
      host === "internal.example.com" ? ["10.2.3.4"] : ["93.184.216.34"],
    );
    const reply = await mcp.callTool("agent_pay_uri", {
      uri:
        "oid4ac://pay?offer_url=" +
        encodeURIComponent("https://internal.example.com/offer") +
        "&offer_id=o1&amount=100&currency=EUR&merchant=" +
        encodeURIComponent("https://shop.example.com"),
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/non-public address \(10\.2\.3\.4/);
    expect(watch.urls).toEqual([]);
  });

  it("refuses an http offer_url", async () => {
    mcp = await startMcpWorld();
    const watch = watchFetch();
    const reply = await mcp.callTool("agent_payment_initiate", {
      offer_url: "http://shop.example.com/oid4ac/offer/x",
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/https/);
    expect(watch.urls).toEqual([]);
  });
});

describe("store_url", () => {
  it.each([
    "http://shop.example.com",
    "https://127.0.0.1",
    "https://10.0.0.1:8443",
    "https://169.254.169.254",
  ])("refuses %s before any request", async (storeUrl) => {
    mcp = await startMcpWorld();
    const watch = watchFetch();
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", {
      store_url: storeUrl,
      max_amount_minor: 5000,
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(watch.urls).toEqual([]);
  });

  it("refuses a catalog offer_url that points at a private host", async () => {
    mcp = await startMcpWorld();
    mcp.world.setCatalog({
      merchant_id: "world-store",
      items: [
        {
          sku: "mug",
          name: "Mug",
          in_stock: true,
          amount_minor: 1499,
          currency: "EUR",
          offer_url: "https://192.168.0.9/offer",
        },
      ],
    });
    const reply = await mcp.callTool("agent_buy_cheapest_from_store", {
      store_url: WORLD_STORE_URL,
      max_amount_minor: 5000,
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/non-public/);
    expect(mcp.parCount()).toBe(0);
  });
});

describe("the directory URL", () => {
  it("OID4PAY_DISCOVERY_URL must be https", async () => {
    mcp = await startMcpWorld();
    process.env.OID4PAY_DISCOVERY_URL = "http://discover.example.org";
    const watch = watchFetch();
    const reply = await mcp.callTool("discovery_list_merchants", {});
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/the discovery URL must be an https URL/);
    expect(watch.urls).toEqual([]);
  });
});

describe("merchant payment API", () => {
  it("refuses an http payment base and a private one before sending the token", async () => {
    mcp = await startMcpWorld();
    // The directory registration of the world is https; an override on
    // another origin is refused before the PAR is sent.
    for (const base of ["http://shop.example.com/agent", "https://10.0.0.1/agent"]) {
      const reply = await mcp.callTool("agent_payment_initiate", {
        offer_url: mcp.world.offerUrl("none"),
        redirect_uri: WORLD_REDIRECT_URI,
        payment_api_base: base,
      });
      expect(reply.isError).toBe(true);
    }
    expect(mcp.parCount()).toBe(0);
  });
});

describe("approve_url", () => {
  async function pendingWith(approveUrl: string): Promise<{
    isError: boolean;
    text: string;
    json: () => Record<string, unknown>;
  }> {
    mcp = await startMcpWorld({
      fake: { scanConsent: "on_hint" },
      interceptAs: async (path, forward) => {
        if (path !== "/oauth/authorize") {
          return undefined;
        }
        const res = await forward();
        const text = await res.text();
        try {
          const body = JSON.parse(text) as Record<string, unknown>;
          if (body.status === "pending") {
            body.approve_url = approveUrl;
            return new Response(JSON.stringify(body), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
        } catch {
          // not JSON: pass through
        }
        return new Response(text, { status: res.status, headers: res.headers });
      },
    });
    mcp.world.setCatalog({
      merchant_id: "world-store",
      items: [
        { sku: "mug", name: "Mug", in_stock: true, amount_minor: 1499, currency: "EUR" },
      ],
    });
    return mcp.callTool("agent_payment_initiate", {
      offer_url: mcp.world.offerUrl("mug"),
      redirect_uri: WORLD_REDIRECT_URI,
      consent_mode_hint: "scan",
    });
  }

  it("is returned when it is on the registered AS or its wallet portal", async () => {
    const reply = await pendingWith("https://wallet.oid4pay.com/approve?authorization_id=1");
    expect(reply.isError).toBe(false);
    expect(reply.json()).toMatchObject({
      status: "approval_pending",
      approve_url: "https://wallet.oid4pay.com/approve?authorization_id=1",
    });
  });

  it.each([
    "https://evil.example/approve?authorization_id=1",
    "http://wallet.oid4pay.com/approve?authorization_id=1",
    "https://wallet.oid4pay.com.evil.example/approve",
  ])("is refused, never shown, when it is %s", async (url) => {
    const reply = await pendingWith(url);
    const payload = reply.json();
    expect(payload.status).toBe("failed");
    expect(payload.approve_url).toBeUndefined();
    expect(JSON.stringify(payload)).toMatch(/approve_url/);
    expect(reply.text).not.toContain("evil.example/approve?authorization_id");
    expect(payload.resume_token).toBeUndefined();
  });
});
