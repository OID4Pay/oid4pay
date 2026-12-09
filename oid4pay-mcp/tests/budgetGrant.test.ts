// Budget grants, agent side: the agent asks the human once for a
// standing, bounded spend authority (an oid4pay_budget_grant_v1
// authorization request). Covered here:
//
//   - the budget rules the client checks before sending anything;
//   - the PAR the client sends (one grant entry, scan consent hint);
//   - the non-blocking approval: approval_pending, then resume() answers
//     granted with the grant_id the AS assigned (from the token response,
//     else from the JWT access token claim);
//   - refusals: the AS refusing the request, the human declining, a token
//     without a grant;
//   - the MCP tool agent_budget_request and the agent SDK requestBudget().
//
// The AS side is mocked by the fake AS with the pinned shapes; no running
// AS is needed.

import { afterEach, describe, expect, it } from "vitest";
import { decodeJwt } from "./classical.js";

import { AgentPaymentsClient } from "../src/agent-sdk.js";
import { generateMlDsaKey } from "../src/lib/jwk.js";
import {
  buildBudgetGrantRequest,
  BUDGET_GRANT_MAX_SECONDS,
  OID4PayClient,
} from "../src/lib/oid4ac.js";
import { __clearPendingApprovalsForTest } from "../src/server/state.js";

import { buildFakeAs, type FakeAsConfig } from "./fakeAs.js";
import { startMcpWorld, type McpWorld } from "./orderWorld.js";

const AS_URL = "https://as.oid4pay.com";
const REDIRECT_URI = "https://agent.oid4pay.local/oid4ac/callback";
const NOW = 1_800_000_000;

afterEach(() => {
  __clearPendingApprovalsForTest();
});

function rules(overrides: Record<string, unknown> = {}) {
  return {
    currency: "EUR",
    maxTotalMinor: 50_000,
    maxPerPaymentMinor: 5_000,
    validDays: 7,
    ...overrides,
  } as Parameters<typeof buildBudgetGrantRequest>[0];
}

// ---------------------------------------------------------------------------
// The budget rules, checked before anything is sent.
// ---------------------------------------------------------------------------

describe("buildBudgetGrantRequest", () => {
  it("builds the pinned entry with the scan consent hint", () => {
    const built = buildBudgetGrantRequest(
      rules({
        payees: ["https://shop.example.com", "https://pay.example.org:8443"],
        maxPayments: 10,
        label: "Groceries for October",
      }),
      NOW,
    );
    expect(built).toEqual({
      ok: true,
      entry: {
        type: "oid4pay_budget_grant_v1",
        currency: "EUR",
        max_total_minor: 50_000,
        max_per_payment_minor: 5_000,
        valid_until: NOW + 7 * 86400,
        payees: ["https://shop.example.com", "https://pay.example.org:8443"],
        max_payments: 10,
        label: "Groceries for October",
        consent_mode_hint: "scan",
      },
    });
  });

  it("leaves the optional members out when they are not given", () => {
    const built = buildBudgetGrantRequest(rules({ validDays: undefined, validUntil: NOW + 60 }), NOW);
    expect(built.ok).toBe(true);
    if (built.ok) {
      expect(Object.keys(built.entry).sort()).toEqual(
        [
          "consent_mode_hint",
          "currency",
          "max_per_payment_minor",
          "max_total_minor",
          "type",
          "valid_until",
        ].sort(),
      );
    }
  });

  it("keeps a 30 day budget inside the 30 day ceiling", () => {
    const built = buildBudgetGrantRequest(rules({ validDays: 30 }), NOW);
    expect(built.ok).toBe(true);
    if (built.ok) {
      const validUntil = built.entry.valid_until as number;
      expect(validUntil).toBeLessThanOrEqual(NOW + BUDGET_GRANT_MAX_SECONDS);
      expect(validUntil).toBeGreaterThan(NOW + 29 * 86400);
    }
  });

  it("accepts a valid_until of exactly 30 days and a dashboard hint", () => {
    const built = buildBudgetGrantRequest(
      rules({
        validDays: undefined,
        validUntil: NOW + BUDGET_GRANT_MAX_SECONDS,
        consentModeHint: "dashboard",
      }),
      NOW,
    );
    expect(built.ok && built.entry.consent_mode_hint).toBe("dashboard");
  });

  it("counts the label in characters, not UTF-16 units", () => {
    const eighty = "\u{1F6D2}".repeat(80);
    expect(buildBudgetGrantRequest(rules({ label: eighty }), NOW).ok).toBe(true);
    expect(buildBudgetGrantRequest(rules({ label: `${eighty}x` }), NOW).ok).toBe(false);
  });

  it.each([
    ["a fractional total", { maxTotalMinor: 100.5 }, /integers/],
    ["a string per-payment cap", { maxPerPaymentMinor: "500" }, /integers/],
    ["a zero per-payment cap", { maxPerPaymentMinor: 0 }, /0 < max_per_payment_minor/],
    ["a per-payment cap over the total", { maxPerPaymentMinor: 60_000 }, /<= max_total_minor/],
    ["a lowercase currency", { currency: "eur" }, /ISO 4217/],
    ["both valid_until and valid_days", { validUntil: NOW + 60 }, /exactly one/],
    ["neither valid_until nor valid_days", { validDays: undefined }, /exactly one/],
    ["31 days", { validDays: 31 }, /1 to 30/],
    ["zero days", { validDays: 0 }, /1 to 30/],
    ["a valid_until over 30 days", { validDays: undefined, validUntil: NOW + BUDGET_GRANT_MAX_SECONDS + 1 }, /at most 30 days/],
    ["a valid_until in the past", { validDays: undefined, validUntil: NOW }, /in the future/],
    ["an empty payee list", { payees: [] }, /non-empty/],
    ["21 payees", { payees: Array.from({ length: 21 }, (_, i) => `https://m${i}.example.com`) }, /at most 20/],
    ["an http payee", { payees: ["http://shop.example.com"] }, /https origin/],
    ["a payee with a path", { payees: ["https://shop.example.com/agent"] }, /https origin/],
    ["a payee with a trailing slash", { payees: ["https://shop.example.com/"] }, /https origin/],
    ["a zero max_payments", { maxPayments: 0 }, /positive integer/],
    ["an 81 character label", { label: "x".repeat(81) }, /at most 80/],
    ["the auto consent mode", { consentModeHint: "auto" }, /always needs a human/],
  ])("refuses %s", (_name, override, reason) => {
    const built = buildBudgetGrantRequest(rules(override), NOW);
    expect(built.ok).toBe(false);
    if (!built.ok) {
      expect(built.reason).toMatch(reason);
    }
  });
});

// ---------------------------------------------------------------------------
// requestBudgetGrant against the fake AS.
// ---------------------------------------------------------------------------

async function grantClient(config: Partial<FakeAsConfig> = {}) {
  const fake = await buildFakeAs({ asUrl: AS_URL, scanConsent: "on_hint", ...config });
  const client = new OID4PayClient({
    asUrl: AS_URL,
    clientId: "agent-budget",
    dpopKey: await generateMlDsaKey(),
    clientAssertionKey: await generateMlDsaKey(),
    fetchImpl: fake.fetchImpl,
  });
  return { fake, client };
}

function parForm(fake: Awaited<ReturnType<typeof buildFakeAs>>): URLSearchParams {
  const par = fake.state.events.find((e) => e.url.endsWith("/oauth/par"));
  return new URLSearchParams(par?.body ?? "");
}

function budget(overrides: Record<string, unknown> = {}) {
  return {
    redirectUri: REDIRECT_URI,
    currency: "EUR",
    maxTotalMinor: 20_000,
    maxPerPaymentMinor: 2_500,
    validDays: 14,
    payees: ["https://shop.example.com"],
    maxPayments: 8,
    label: "Office supplies",
    ...overrides,
  } as Parameters<OID4PayClient["requestBudgetGrant"]>[0];
}

describe("OID4PayClient.requestBudgetGrant", () => {
  it("sends one grant entry with the scan hint and answers approval_pending at once", async () => {
    const { fake, client } = await grantClient();
    const before = Math.floor(Date.now() / 1000);
    const result = await client.requestBudgetGrant(budget());
    expect(result.status).toBe("approval_pending");
    if (result.status !== "approval_pending") return;
    expect(result.approve_url).toMatch(/authorization_id=/);
    expect(result.request_uri).toBe(fake.state.lastParRequestUri);
    // The pending approval's lifetime from the AS pending answer.
    expect(result.expires_in).toBe(900);
    expect(typeof result.resume_token).toBe("string");

    const form = parForm(fake);
    const details = JSON.parse(form.get("authorization_details")!) as Array<Record<string, unknown>>;
    expect(details).toHaveLength(1);
    const entry = details[0]!;
    expect(entry).toMatchObject({
      type: "oid4pay_budget_grant_v1",
      currency: "EUR",
      max_total_minor: 20_000,
      max_per_payment_minor: 2_500,
      payees: ["https://shop.example.com"],
      max_payments: 8,
      label: "Office supplies",
      consent_mode_hint: "scan",
    });
    expect(entry.valid_until).toBeGreaterThanOrEqual(before + 14 * 86400);
    expect(form.get("resource")).toBe(AS_URL);
    expect(form.get("scope")).toBe("oid4ac:payment");
    expect(form.get("redirect_uri")).toBe(REDIRECT_URI);
    // No waiting: no poll and no token yet.
    expect(fake.state.statusPolls).toBe(0);
    expect(fake.state.tokenCalls).toBe(0);
  });

  it("resume answers approval_pending, then granted with the grant_id from the token response", async () => {
    const { fake, client } = await grantClient();
    const started = await client.requestBudgetGrant(budget());
    if (started.status !== "approval_pending") throw new Error(started.status);
    expect((await client.resume(started.resume_token)).status).toBe("approval_pending");
    fake.approve();
    const done = await client.resume(started.resume_token);
    const entry = JSON.parse(parForm(fake).get("authorization_details")!)[0];
    expect(done).toEqual({
      status: "granted",
      grant_id: fake.state.lastGrantId,
      currency: "EUR",
      max_total_minor: 20_000,
      max_per_payment_minor: 2_500,
      valid_until: entry.valid_until,
      payees: ["https://shop.example.com"],
      max_payments: 8,
      label: "Office supplies",
    });
    expect(typeof fake.state.lastGrantId).toBe("string");
  });

  it("reads the grant from the JWT access token when the token response has no authorization_details", async () => {
    const { fake, client } = await grantClient({ grantDetailsInTokenResponse: false });
    const started = await client.requestBudgetGrant(
      budget({ payees: undefined, maxPayments: undefined, label: undefined }),
    );
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.approve();
    const done = await client.resume(started.resume_token);
    expect(done.status).toBe("granted");
    if (done.status === "granted") {
      expect(done.grant_id).toBe(fake.state.lastGrantId);
      expect(done).not.toHaveProperty("payees");
      expect(done).not.toHaveProperty("max_payments");
      expect(done).not.toHaveProperty("label");
    }
    const claims = decodeJwt(fake.state.lastIssuedAccessToken!) as {
      authorization_details?: Array<Record<string, unknown>>;
    };
    expect(claims.authorization_details?.[0]?.grant_id).toBe(fake.state.lastGrantId);
  });

  it("answers failed grant_missing when the token carries no grant", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL, scanConsent: "on_hint", grantDetailsInTokenResponse: false });
    // A token endpoint that drops the grant from the access token too.
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/oauth/token")) {
        const res = await fake.fetchImpl(input, init);
        const body = (await res.json()) as Record<string, unknown>;
        body.access_token = "opaque-token";
        return new Response(JSON.stringify(body), { status: 200 });
      }
      return fake.fetchImpl(input, init);
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-budget",
      dpopKey: await generateMlDsaKey(),
      clientAssertionKey: await generateMlDsaKey(),
      fetchImpl,
    });
    const started = await client.requestBudgetGrant(budget());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.approve();
    expect(await client.resume(started.resume_token)).toMatchObject({
      status: "failed",
      error: { code: "grant_missing" },
    });
  });

  it("answers failed consent_denied when the human declines", async () => {
    const { fake, client } = await grantClient();
    const started = await client.requestBudgetGrant(budget());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.deny();
    expect(await client.resume(started.resume_token)).toMatchObject({
      status: "failed",
      error: { code: "consent_denied" },
    });
    expect(fake.state.tokenCalls).toBe(0);
  });

  it("never sends a request that breaks a budget rule", async () => {
    const { fake, client } = await grantClient();
    const result = await client.requestBudgetGrant(
      budget({ maxPerPaymentMinor: 30_000 }),
    );
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "invalid_authorization_details" },
    });
    expect(fake.state.events).toHaveLength(0);
  });

  it("answers failed with the AS code when the AS refuses the request", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/oauth/par")) {
        return new Response(
          JSON.stringify({
            error: "invalid_authorization_details",
            error_description: "budget grants disabled",
          }),
          { status: 400, headers: { "content-type": "application/json" } },
        );
      }
      return fake.fetchImpl(input, init);
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-budget",
      dpopKey: await generateMlDsaKey(),
      clientAssertionKey: await generateMlDsaKey(),
      fetchImpl,
    });
    const result = await client.requestBudgetGrant(budget());
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "authorization_refused" },
      failure_code: "invalid_authorization_details",
    });
    if (result.status === "failed") {
      expect(result.error.description).toMatch(/budget grants disabled/);
    }
  });
});

// ---------------------------------------------------------------------------
// The MCP tool and the agent SDK.
// ---------------------------------------------------------------------------

describe("agent_budget_request (MCP)", () => {
  let mcp: McpWorld | undefined;
  afterEach(async () => {
    await mcp?.close();
    mcp = undefined;
  });

  it("answers approval_pending, then agent_payment_resume answers granted", async () => {
    mcp = await startMcpWorld({ fake: { scanConsent: "on_hint" } });
    const started = await mcp.callTool("agent_budget_request", {
      currency: "EUR",
      max_total_minor: 10_000,
      max_per_payment_minor: 1_000,
      valid_days: 30,
      label: "Weekly groceries",
    });
    expect(started.isError).toBe(false);
    const pending = started.json();
    expect(pending.status).toBe("approval_pending");
    const form = new URLSearchParams(
      mcp.as.state.events.find((e) => e.url.endsWith("/oauth/par"))!.body ?? "",
    );
    // The default redirect URI is the registered loopback one.
    expect(form.get("redirect_uri")).toBe("http://127.0.0.1:8765/oid4ac/callback");

    mcp.as.approve();
    const done = await mcp.callTool("agent_payment_resume", {
      resume_token: pending.resume_token,
    });
    expect(done.json()).toMatchObject({
      status: "granted",
      grant_id: mcp.as.state.lastGrantId,
      currency: "EUR",
      max_total_minor: 10_000,
      max_per_payment_minor: 1_000,
      label: "Weekly groceries",
    });
  });

  it("answers failed invalid_authorization_details without contacting the AS", async () => {
    mcp = await startMcpWorld();
    const reply = await mcp.callTool("agent_budget_request", {
      currency: "EUR",
      max_total_minor: 10_000,
      max_per_payment_minor: 1_000,
      payees: ["https://shop.example.com/path"],
      valid_days: 3,
    });
    expect(reply.isError).toBe(false);
    expect(reply.json()).toMatchObject({
      status: "failed",
      error: { code: "invalid_authorization_details" },
    });
    expect(mcp.parCount()).toBe(0);
  });
});

describe("AgentPaymentsClient.requestBudget", () => {
  it("asks once, then resume() answers granted", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL, scanConsent: "on_hint" });
    const sdk = AgentPaymentsClient.fromConfig({
      asUrl: AS_URL,
      clientId: "agent-sdk-budget",
      keys: {
        dpopKey: await generateMlDsaKey(),
        clientAssertionKey: await generateMlDsaKey(),
      },
      fetchImpl: fake.fetchImpl,
    });
    const started = await sdk.requestBudget({
      currency: "EUR",
      maxTotalMinor: 3_000,
      maxPerPaymentMinor: 3_000,
      validDays: 1,
    });
    expect(started.status).toBe("approval_pending");
    if (started.status !== "approval_pending") return;
    fake.approve();
    const done = await sdk.resume(started.resume_token);
    expect(done).toMatchObject({ status: "granted", grant_id: fake.state.lastGrantId });
  });
});
