// Contract tests for `agent_payment_initiate`.
//
// The tool pays one merchant-signed per-order offer. These tests pin:
//   1. The offer digest of the signed offer is bound into the PAR
//      authorization_details. The AS mints it into the mandate from there;
//      if it is absent the merchant rejects the settlement with
//      offer_digest_mismatch.
//   2. The DEFAULT scope is "openid oid4ac:payment". The merchant payment
//      endpoint gates the bearer on the oid4ac:payment scope. The default
//      only applies when the tool parses its input, so the tests drive the
//      registered tool (in-memory MCP client), not OID4PayClient.pay.
//   3. The merchant, amount and lines come from the signed offer. The tool
//      has no input for them and no verify-only or merchant_base_api path.
//   4. A payment_api_base on another origin than the directory registration
//      is refused.
//
// tests/orderWorld.ts plays the merchant (signed offers, directory, JWKS,
// payment API); the fake AS plays the authorization server.

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { decodeJwt } from "./classical.js";

import { splitSdJwtPresentation } from "../src/lib/kbJwt.js";
import {
  startMcpWorld,
  WORLD_PAYMENT_API_BASE,
  WORLD_REDIRECT_URI,
  type McpWorld,
  type McpWorldOptions,
} from "./orderWorld.js";

let mcp: McpWorld | undefined;

async function start(options: McpWorldOptions = {}): Promise<McpWorld> {
  mcp = await startMcpWorld(options);
  mcp.world.setCatalog({
    merchant_id: "world-store",
    items: [
      {
        sku: "demo-blanket",
        name: "Demo blanket",
        in_stock: true,
        amount_minor: 2599,
        currency: "EUR",
      },
    ],
  });
  return mcp;
}

function initiateArgs(
  world: McpWorld,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    offer_url: world.world.offerUrl("demo-blanket"),
    redirect_uri: WORLD_REDIRECT_URI,
    ...overrides,
  };
}

beforeEach(() => {
  mcp = undefined;
});

afterEach(async () => {
  await mcp?.close();
});

describe("test_payment_initiate_binds_offer_digest_and_defaults_payment_scope", () => {
  it("binds the signed offer's digest into PAR authorization_details[0] and requests the oid4ac:payment scope by default", async () => {
    const m = await start();
    // No `scope` argument: the tool's Zod default must apply.
    const reply = await m.callTool("agent_payment_initiate", initiateArgs(m));
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect(payload.status).toBe("paid");

    const details = m.as.state.lastParAuthorizationDetails;
    expect(details).toBeDefined();
    expect(details![0]!.type).toBe("oid4ac_mandate_v1");
    expect(details![0]!.offer_digest).toBe(payload.offer_digest);
    expect(details![0]!.amount_minor).toBe(2599);
    expect(details![0]!.merchant).toBe("https://shop.example.com");

    const scopes = new Set((m.as.state.lastParScope ?? "").split(" "));
    expect(scopes.has("oid4ac:payment")).toBe(true);
    expect(scopes.has("openid")).toBe(true);
    expect(scopes.has("payment:initiate")).toBe(false);

    const atScope = (
      decodeJwt(m.as.state.lastIssuedAccessToken!) as { scope?: string }
    ).scope;
    expect((atScope ?? "").split(" ")).toContain("oid4ac:payment");
  });

  it("honours an explicit scope override instead of the default", async () => {
    const m = await start();
    const reply = await m.callTool(
      "agent_payment_initiate",
      initiateArgs(m, { scope: "openid oid4ac:payment extra:scope" }),
    );
    expect(reply.isError).toBe(false);
    expect(m.as.state.lastParScope).toBe("openid oid4ac:payment extra:scope");
  });
});

describe("test_payment_initiate_order_bound_path", () => {
  it("POSTs the payment to the payment API of the directory registration with the offer digest in the body", async () => {
    const m = await start();
    const reply = await m.callTool("agent_payment_initiate", initiateArgs(m));
    expect(reply.isError).toBe(false);
    const payload = reply.json();
    expect(payload).toMatchObject({
      status: "paid",
      order_id: "order-world-1",
      settlement_id: "set-world-1",
    });

    expect(m.world.paymentCalls).toHaveLength(1);
    const call = m.world.paymentCalls[0]!;
    expect(call.url).toBe(`${WORLD_PAYMENT_API_BASE}/oid4ac/payment`);
    expect(call.body.offer_digest).toBe(payload.offer_digest);
    expect(call.body.amount_minor).toBe(2599);
    expect(call.body.currency).toBe("EUR");
    expect(call.body.merchant_domain).toBe("shop.example.com");
    const nonce = m.world.nonceCalls[0]!;
    expect(nonce.body.offer_id).toBe(payload.offer_id);
    const parts = splitSdJwtPresentation(call.body.presentation as string);
    const kb = decodeJwt(parts.kbJwt) as Record<string, unknown>;
    expect(kb.nonce).toBe(call.body.nonce);
  });

  it("has no input for the merchant, amount, lines or a verify-only or live-API route", async () => {
    const m = await start();
    // The model cannot supply a figure: unknown keys are dropped by the
    // schema and the figures still come from the signed offer.
    const reply = await m.callTool(
      "agent_payment_initiate",
      initiateArgs(m, {
        merchant_url: "https://attacker.example",
        amount: { currency: "EUR", amount_minor: 1 },
        merchant_base_api: "https://attacker.example",
        merchant_verify_url: "https://attacker.example/verify-mandate",
      }),
    );
    expect(reply.isError).toBe(false);
    expect(m.world.paymentCalls[0]!.url).toBe(
      `${WORLD_PAYMENT_API_BASE}/oid4ac/payment`,
    );
    expect(m.world.paymentCalls[0]!.body.amount_minor).toBe(2599);
  });

  it("is a tool error without an offer_url", async () => {
    const m = await start();
    const reply = await m.callTool("agent_payment_initiate", {
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/offer_url/);
    expect(m.world.paymentCalls).toHaveLength(0);
  });

  it("refuses a payment_api_base on another origin than the directory registration", async () => {
    const m = await start();
    const reply = await m.callTool(
      "agent_payment_initiate",
      initiateArgs(m, { payment_api_base: "https://attacker.example/agent" }),
    );
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/payment_api_origin_mismatch/);
    expect(m.parCount()).toBe(0);
    expect(m.world.paymentCalls).toHaveLength(0);
  });

  it("accepts a payment_api_base on the registered origin", async () => {
    const m = await start();
    const reply = await m.callTool(
      "agent_payment_initiate",
      initiateArgs(m, { payment_api_base: WORLD_PAYMENT_API_BASE }),
    );
    expect(reply.isError).toBe(false);
    expect(reply.json().status).toBe("paid");
  });

  it("reports a merchant 5xx as failed transport_error, not a thrown tool error", async () => {
    const m = await start();
    m.world.setPaymentResponse({ status: 502, body: { error: "bad_gateway" } });
    const reply = await m.callTool("agent_payment_initiate", initiateArgs(m));
    expect(reply.isError).toBe(false);
    expect(reply.json()).toMatchObject({
      status: "failed",
      error: { code: "transport_error" },
    });
  });
});

describe("test_payment_initiate_approval_pending_and_resume", () => {
  it("answers approval_pending with approve_url and resume_token, then agent_payment_resume pays", async () => {
    const m = await start({ fake: { scanConsent: "on_hint" } });
    const started = await m.callTool(
      "agent_payment_initiate",
      initiateArgs(m, { consent_mode_hint: "scan" }),
    );
    expect(started.isError).toBe(false);
    const pending = started.json();
    expect(pending.status).toBe("approval_pending");
    expect(String(pending.approve_url)).toMatch(/authorization_id=/);
    expect(typeof pending.resume_token).toBe("string");
    expect(pending.request_uri).toBe(m.as.state.lastParRequestUri);
    expect(pending.expires_in).toBe(900);
    expect(m.as.state.statusPolls).toBe(0);
    expect(m.world.paymentCalls).toHaveLength(0);

    const stillPending = await m.callTool("agent_payment_resume", {
      resume_token: pending.resume_token,
    });
    expect(stillPending.json().status).toBe("approval_pending");
    expect(m.as.state.statusPolls).toBe(1);

    m.as.approve();
    const done = await m.callTool("agent_payment_resume", {
      resume_token: pending.resume_token,
    });
    expect(done.isError).toBe(false);
    expect(done.json()).toMatchObject({
      status: "paid",
      order_id: "order-world-1",
      settlement_id: "set-world-1",
    });
    expect(m.world.paymentCalls).toHaveLength(1);
  });

  it("agent_payment_resume answers failed resume_token_unknown for a foreign token", async () => {
    const m = await start();
    const done = await m.callTool("agent_payment_resume", {
      resume_token: "foreign",
    });
    expect(done.isError).toBe(false);
    expect(done.json()).toMatchObject({
      status: "failed",
      error: { code: "resume_token_unknown" },
    });
  });
});
