// Unit coverage for the live merchant payment contract of
// OID4PayClient: fetchMerchantNonce, payMerchant (DPoP-bound request
// shape and the settlement-status result), the KB-JWT nonce binding,
// the non-blocking human approval with resume(), and the settle kit.
//
// These mock fetch directly so the wire shape is asserted byte-for-byte
// without a live AS or merchant.

import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { decodeJwt, decodeProtectedHeader } from "./classical.js";

import { generateMlDsaKey } from "../src/lib/jwk.js";
import { OID4PayClient, type PayArgs } from "../src/lib/oid4ac.js";
import {
  buildSdJwtPresentation,
  splitSdJwtPresentation,
} from "../src/lib/kbJwt.js";
import { __clearPendingApprovalsForTest } from "../src/server/state.js";
import { mintSettleKit } from "../scripts/settle-kit.js";

import { buildFakeAs } from "./fakeAs.js";

afterEach(() => {
  __clearPendingApprovalsForTest();
});

const AS_URL = "https://as.oid4pay.com";
const MERCHANT_DOMAIN = "shop.example.com";
const MERCHANT_RESOURCE = "https://shop.example.com";
const MERCHANT_BASE_API = "https://api.merchant.example";
const REDIRECT_URI = "https://agent.oid4pay.local/oid4ac/callback";

interface MerchantCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

function headerMap(init?: RequestInit): Record<string, string> {
  const out: Record<string, string> = {};
  const h = init?.headers;
  if (h instanceof Headers) {
    h.forEach((v, k) => (out[k.toLowerCase()] = v));
  } else if (Array.isArray(h)) {
    for (const [k, v] of h) out[k.toLowerCase()] = v;
  } else if (h && typeof h === "object") {
    for (const [k, v] of Object.entries(h as Record<string, string>)) {
      out[k.toLowerCase()] = v;
    }
  }
  return out;
}

function jsonResponse(status: number, payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// ---------------------------------------------------------------------------
// fetchMerchantNonce
// ---------------------------------------------------------------------------

describe("fetchMerchantNonce", () => {
  it("POSTs /v1/oid4ac/nonce with the merchant domain and returns the nonce", async () => {
    let captured: MerchantCall | undefined;
    const dpopKey = await generateMlDsaKey();
    const fetchImpl = (async (
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      const url = typeof input === "string" ? input : input.toString();
      captured = {
        url,
        method: (init?.method ?? "GET").toUpperCase(),
        headers: headerMap(init),
        body: typeof init?.body === "string" ? init.body : undefined,
      };
      return jsonResponse(200, { nonce: "nonce-abc-123", ttl_seconds: 120 });
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      fetchImpl,
    });
    const nonce = await client.fetchMerchantNonce(
      MERCHANT_BASE_API,
      MERCHANT_DOMAIN,
    );
    expect(nonce).toBe("nonce-abc-123");
    expect(captured?.url).toBe(`${MERCHANT_BASE_API}/v1/oid4ac/nonce`);
    expect(captured?.method).toBe("POST");
    const body = JSON.parse(captured!.body!) as Record<string, unknown>;
    expect(body.merchant_domain).toBe(MERCHANT_DOMAIN);
  });

  it("throws when the nonce response is missing the nonce field", async () => {
    const dpopKey = await generateMlDsaKey();
    const fetchImpl = (async (): Promise<Response> =>
      jsonResponse(200, { ttl_seconds: 60 })) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      fetchImpl,
    });
    await expect(
      client.fetchMerchantNonce(MERCHANT_BASE_API, MERCHANT_DOMAIN),
    ).rejects.toThrow(/missing a non-empty `nonce`/);
  });

  it("throws with status + body on a non-2xx", async () => {
    const dpopKey = await generateMlDsaKey();
    const fetchImpl = (async (): Promise<Response> =>
      jsonResponse(429, { error: "rate_limited" })) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      fetchImpl,
    });
    await expect(
      client.fetchMerchantNonce(MERCHANT_BASE_API, MERCHANT_DOMAIN),
    ).rejects.toThrow(/merchant nonce request failed: 429/);
  });
});

// ---------------------------------------------------------------------------
// payMerchant request shape and result
// ---------------------------------------------------------------------------

// The merchant payment answer (the reference merchant's shape).
function settledBody(status: string, extra: Record<string, unknown> = {}) {
  return {
    order_id: "order-1",
    settlement: { id: "set-1", status, ...extra },
    receipt: status === "succeeded" ? "eyJ.receipt.sig" : null,
  };
}

function payMerchantArgs() {
  return {
    merchantBaseApi: MERCHANT_BASE_API,
    merchantDomain: MERCHANT_DOMAIN,
    presentation: "m~k",
    nonce: "n",
    amountMinor: 100,
    currency: "EUR",
    accessToken: "at",
  };
}

async function clientAnswering(
  status: number,
  body: unknown,
): Promise<OID4PayClient> {
  const dpopKey = await generateMlDsaKey();
  const fetchImpl = (async (): Promise<Response> =>
    jsonResponse(status, body)) as typeof fetch;
  return new OID4PayClient({
    asUrl: AS_URL,
    clientId: "agent-test",
    dpopKey,
    fetchImpl,
  });
}

describe("payMerchant", () => {
  it("sends Authorization: DPoP + a DPoP proof bound to the token (ath) + the full body", async () => {
    let captured: MerchantCall | undefined;
    const dpopKey = await generateMlDsaKey();
    const accessToken = "fake.jwt.at";
    const fetchImpl = (async (
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      const url = typeof input === "string" ? input : input.toString();
      captured = {
        url,
        method: (init?.method ?? "GET").toUpperCase(),
        headers: headerMap(init),
        body: typeof init?.body === "string" ? init.body : undefined,
      };
      return jsonResponse(200, settledBody("succeeded"));
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      fetchImpl,
    });
    const resp = await client.payMerchant({
      merchantBaseApi: MERCHANT_BASE_API,
      merchantDomain: MERCHANT_DOMAIN,
      presentation: "mandate~kbjwt",
      nonce: "nonce-abc-123",
      amountMinor: 499,
      currency: "USD",
      accessToken,
      lineItems: [{ sku: "demo-mug", qty: 1 }],
      offerDigest: "sha256-deadbeef",
    });
    expect(resp).toEqual({
      status: "paid",
      order_id: "order-1",
      settlement_id: "set-1",
      receipt: "eyJ.receipt.sig",
    });

    expect(captured?.url).toBe(`${MERCHANT_BASE_API}/v1/oid4ac/payment`);
    expect(captured?.method).toBe("POST");
    // Authorization: DPoP <access token>.
    expect(captured?.headers["authorization"]).toBe(`DPoP ${accessToken}`);
    // DPoP proof header present, typ dpop+jwt, ath = base64url(sha256(at)).
    const proof = captured?.headers["dpop"];
    expect(typeof proof).toBe("string");
    const proofHeader = decodeProtectedHeader(proof!);
    expect(proofHeader.typ).toBe("dpop+jwt");
    const proofPayload = decodeJwt(proof!) as Record<string, unknown>;
    expect(proofPayload.htm).toBe("POST");
    expect(proofPayload.htu).toBe(`${MERCHANT_BASE_API}/v1/oid4ac/payment`);
    const expectedAth = createHash("sha256")
      .update(accessToken, "utf-8")
      .digest("base64url");
    expect(proofPayload.ath).toBe(expectedAth);

    // Body carries the merchant payment contract fields.
    const body = JSON.parse(captured!.body!) as Record<string, unknown>;
    expect(body.merchant_domain).toBe(MERCHANT_DOMAIN);
    expect(body.presentation).toBe("mandate~kbjwt");
    expect(body.nonce).toBe("nonce-abc-123");
    expect(body.amount_minor).toBe(499);
    expect(body.currency).toBe("USD");
    expect(body.offer_digest).toBe("sha256-deadbeef");
    expect(Array.isArray(body.line_items)).toBe(true);
  });

  it("retries once with the DPoP nonce on a 401 use_dpop_nonce challenge", async () => {
    const dpopKey = await generateMlDsaKey();
    const proofs: Array<Record<string, unknown>> = [];
    let calls = 0;
    const fetchImpl = (async (
      _input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      calls += 1;
      const h = headerMap(init);
      proofs.push(decodeJwt(h["dpop"]!) as Record<string, unknown>);
      if (calls === 1) {
        return new Response(JSON.stringify({ error: "use_dpop_nonce" }), {
          status: 401,
          headers: {
            "content-type": "application/json",
            "www-authenticate": 'DPoP error="use_dpop_nonce"',
            "dpop-nonce": "srv-nonce-xyz",
          },
        });
      }
      return jsonResponse(200, {
        ...settledBody("succeeded"),
        order_id: "order-retry",
      });
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      fetchImpl,
    });
    const resp = await client.payMerchant({
      merchantBaseApi: MERCHANT_BASE_API,
      merchantDomain: MERCHANT_DOMAIN,
      presentation: "m~k",
      nonce: "nonce-1",
      amountMinor: 100,
      currency: "EUR",
      accessToken: "at",
    });
    expect(resp.status).toBe("paid");
    expect(resp.status === "paid" && resp.order_id).toBe("order-retry");
    expect(calls).toBe(2);
    // First proof has no server nonce; the retry proof carries it.
    expect(proofs[0]!.nonce).toBeUndefined();
    expect(proofs[1]!.nonce).toBe("srv-nonce-xyz");
  });

  it("parses a 402 body into failed with the failure_code (not a thrown string)", async () => {
    const client = await clientAnswering(402, {
      error: "payment_failed",
      error_description: "the card was declined",
      failure_code: "card_declined",
    });
    const resp = await client.payMerchant(payMerchantArgs());
    expect(resp.status).toBe("failed");
    if (resp.status === "failed") {
      expect(resp.failure_code).toBe("card_declined");
      expect(resp.error.code).toBe("payment_refused");
      expect(resp.error.description).toMatch(/402/);
    }
  });

  it("takes the failure_code from the error member when the 4xx body has no failure_code", async () => {
    const client = await clientAnswering(402, { error: "wallet_not_ready" });
    const resp = await client.payMerchant(payMerchantArgs());
    expect(resp).toMatchObject({
      status: "failed",
      failure_code: "wallet_not_ready",
    });
  });

  it("reads a FastAPI detail wrapper on other 4xx answers", async () => {
    const client = await clientAnswering(409, {
      detail: { error: "order_already_paid", error_description: "paid" },
    });
    const resp = await client.payMerchant(payMerchantArgs());
    expect(resp).toMatchObject({
      status: "failed",
      failure_code: "order_already_paid",
    });
  });

  it("answers failed without a failure_code when the 4xx body is not JSON", async () => {
    const client = await clientAnswering(400, "bad request");
    const resp = await client.payMerchant(payMerchantArgs());
    expect(resp.status).toBe("failed");
    expect("failure_code" in resp).toBe(false);
  });

  it("throws on a 5xx answer (a fault, not a refusal)", async () => {
    const client = await clientAnswering(502, { error: "upstream" });
    await expect(client.payMerchant(payMerchantArgs())).rejects.toThrow(
      /merchant payment failed: 502/,
    );
  });
});

// ---------------------------------------------------------------------------
// The result comes from settlement.status, never from the HTTP status.
// ---------------------------------------------------------------------------

describe("payMerchant settlement status mapping", () => {
  it.each([
    [200, "succeeded", "paid"],
    [202, "succeeded", "paid"],
    [200, "processing", "processing"],
    [202, "processing", "processing"],
    [200, "requires_action", "action_required"],
    [200, "failed", "failed"],
  ])("HTTP %i with settlement.status %s answers %s", async (http, settlement, want) => {
    const client = await clientAnswering(
      http,
      settledBody(settlement, settlement === "failed" ? { failure_code: "card_declined" } : {}),
    );
    const resp = await client.payMerchant(payMerchantArgs());
    expect(resp.status).toBe(want);
    if (resp.status === "processing" || resp.status === "action_required") {
      expect(resp.order_id).toBe("order-1");
      expect(resp.settlement_id).toBe("set-1");
    }
    if (resp.status === "failed") {
      expect(resp.error.code).toBe("settlement_failed");
      expect(resp.failure_code).toBe("card_declined");
    }
  });

  it.each([
    ["a 200 without a settlement", 200, { order_id: "order-1", receipt: "jws" }],
    ["a 202 without a settlement", 202, { order_id: "order-1" }],
    ["a 200 settlement without a status", 200, { order_id: "o", settlement: { id: "s" } }],
    ["a 200 with an unknown settlement status", 200, settledBody("charged")],
    ["a 200 that is not JSON", 200, "OK"],
  ])("never answers paid for %s", async (_name, http, body) => {
    const client = await clientAnswering(http, body);
    const resp = await client.payMerchant(payMerchantArgs());
    expect(resp.status).not.toBe("paid");
    expect(resp.status).toBe("failed");
    if (resp.status === "failed") {
      expect(resp.error.code).toBe("unknown_settlement_status");
    }
  });
});

// ---------------------------------------------------------------------------
// KB-JWT nonce binding: a caller-supplied nonce MUST land verbatim in
// the KB-JWT payload (the merchant recomputes and matches it).
// ---------------------------------------------------------------------------

describe("KB-JWT nonce binding", () => {
  it("forwards the caller nonce into the KB-JWT (not a random one)", async () => {
    const agentKey = await generateMlDsaKey();
    const presentation = await buildSdJwtPresentation({
      audience: MERCHANT_RESOURCE,
      mandateJwt:
        // A minimal opaque mandate JWT string; the KB-JWT only hashes it.
        "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJzdWIiOiJwcmluY2lwYWwifQ.sig",
      key: agentKey,
      nonce: "merchant-issued-nonce-777",
    });
    const parts = splitSdJwtPresentation(presentation);
    const kbPayload = decodeJwt(parts.kbJwt) as Record<string, unknown>;
    expect(kbPayload.nonce).toBe("merchant-issued-nonce-777");
    expect(kbPayload.aud).toBe(MERCHANT_RESOURCE);
  });
});

// ---------------------------------------------------------------------------
// Human approval: pay() never waits. The AS answers the authorize request
// with its 200 JSON pending envelope; pay() returns approval_pending with a
// resume token at once, and each resume() reads the approval state once.
// ---------------------------------------------------------------------------

function defaultMerchantPayArgs(): PayArgs {
  return {
    redirectUri: REDIRECT_URI,
    merchantResource: MERCHANT_RESOURCE,
    merchantBaseApi: MERCHANT_BASE_API,
    merchantDomain: MERCHANT_DOMAIN,
    amountMinor: 499,
    currency: "USD",
    authorizationDetails: [
      {
        type: "oid4ac_mandate",
        amount_minor: 499,
        currency: "USD",
        merchant: MERCHANT_RESOURCE,
        consent_mode_hint: "scan",
        line_items: [{ sku: "demo-blanket", qty: 1 }],
      },
    ],
    scope: "openid oid4ac:payment",
    lineItems: [{ sku: "demo-blanket", qty: 1 }],
  };
}

interface MerchantScript {
  nonceCalls: number;
  paymentCalls: number;
  payment: { status: number; body: unknown };
}

// The fake AS (scan consent on) plus the legacy merchant payment API.
async function approvalWorld(
  options: { pendingExpiresIn?: number | "omit" | "invalid" } = {},
): Promise<{
  client: OID4PayClient;
  fake: Awaited<ReturnType<typeof buildFakeAs>>;
  merchant: MerchantScript;
  fetchImpl: typeof fetch;
}> {
  const fake = await buildFakeAs({
    asUrl: AS_URL,
    scanConsent: "on_hint",
    ...(options.pendingExpiresIn !== undefined
      ? { pendingExpiresIn: options.pendingExpiresIn }
      : {}),
  });
  const merchant: MerchantScript = {
    nonceCalls: 0,
    paymentCalls: 0,
    payment: { status: 200, body: settledBody("succeeded") },
  };
  const fetchImpl = (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === `${MERCHANT_BASE_API}/v1/oid4ac/nonce`) {
      merchant.nonceCalls += 1;
      return jsonResponse(200, { nonce: "merchant-nonce-1", ttl_seconds: 120 });
    }
    if (url === `${MERCHANT_BASE_API}/v1/oid4ac/payment`) {
      merchant.paymentCalls += 1;
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      const kb = decodeJwt(
        splitSdJwtPresentation(body.presentation as string).kbJwt,
      ) as Record<string, unknown>;
      // The presentation's KB-JWT carries the merchant nonce.
      expect(kb.nonce).toBe("merchant-nonce-1");
      return jsonResponse(merchant.payment.status, merchant.payment.body);
    }
    return fake.fetchImpl(input, init);
  }) as typeof fetch;
  const client = new OID4PayClient({
    asUrl: AS_URL,
    clientId: "agent-test",
    dpopKey: await generateMlDsaKey(),
    clientAssertionKey: await generateMlDsaKey(),
    fetchImpl,
  });
  return { client, fake, merchant, fetchImpl };
}

describe("pay() with a human approval", () => {
  it("returns approval_pending at once with approve_url, request_uri, expires_in and resume_token", async () => {
    const { client, fake, merchant } = await approvalWorld({
      pendingExpiresIn: 600,
    });
    const result = await client.pay(defaultMerchantPayArgs());
    expect(result.status).toBe("approval_pending");
    if (result.status !== "approval_pending") return;
    expect(result.approve_url).toMatch(
      /^https:\/\/wallet\.oid4pay\.com\/approve\?authorization_id=authz-/,
    );
    expect(typeof result.approval_code).toBe("string");
    expect(result.request_uri).toBe(fake.state.lastParRequestUri);
    // expires_in repeats the pending approval's lifetime, not the PAR's 60 s.
    expect(result.expires_in).toBe(600);
    expect(result.resume_token.length).toBeGreaterThanOrEqual(43);
    // No blocking wait: no status poll, no token, no merchant call yet.
    expect(fake.state.statusPolls).toBe(0);
    expect(fake.state.tokenCalls).toBe(0);
    expect(merchant.paymentCalls).toBe(0);
  });

  it("resume polls once per call: pending, then paid after the approval", async () => {
    const { client, fake, merchant } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);

    const first = await client.resume(started.resume_token);
    expect(first.status).toBe("approval_pending");
    if (first.status === "approval_pending") {
      expect(first.resume_token).toBe(started.resume_token);
      expect(first.approve_url).toBe(started.approve_url);
    }
    expect(fake.state.statusPolls).toBe(1);
    expect(fake.state.tokenCalls).toBe(0);

    fake.approve();
    const second = await client.resume(started.resume_token);
    expect(fake.state.statusPolls).toBe(2);
    expect(second).toEqual({
      status: "paid",
      order_id: "order-1",
      settlement_id: "set-1",
      receipt: "eyJ.receipt.sig",
    });
    expect(merchant.nonceCalls).toBe(1);
    expect(merchant.paymentCalls).toBe(1);
  });

  it("resume through the static entry point uses the parked keys and client", async () => {
    const { client, fake, fetchImpl } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.approve();
    const done = await OID4PayClient.resumeApproval(started.resume_token, {
      fetchImpl,
    });
    expect(done.status).toBe("paid");
    // The token request proved the DPoP key that signed the PAR.
    const parEvent = fake.state.events.find((e) => e.url.endsWith("/oauth/par"))!;
    const tokenEvent = fake.state.events.find((e) => e.url.endsWith("/oauth/token"))!;
    const parJwk = decodeProtectedHeader(parEvent.headers["dpop"]!).jwk;
    const tokenJwk = decodeProtectedHeader(tokenEvent.headers["dpop"]!).jwk;
    expect(tokenJwk).toEqual(parJwk);
  });

  it("maps a processing settlement after approval to processing, not paid", async () => {
    const { client, fake, merchant } = await approvalWorld();
    merchant.payment = { status: 202, body: settledBody("processing") };
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.approve();
    const done = await client.resume(started.resume_token);
    expect(done).toEqual({
      status: "processing",
      order_id: "order-1",
      settlement_id: "set-1",
    });
  });

  it("answers failed consent_denied when the human declines", async () => {
    const { client, fake, merchant } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.deny();
    const done = await client.resume(started.resume_token);
    expect(done).toMatchObject({
      status: "failed",
      error: { code: "consent_denied" },
    });
    expect(fake.state.tokenCalls).toBe(0);
    expect(merchant.paymentCalls).toBe(0);
  });

  it("a resume token is single use once the request is decided", async () => {
    const { client, fake } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.approve();
    expect((await client.resume(started.resume_token)).status).toBe("paid");
    const again = await client.resume(started.resume_token);
    expect(again).toMatchObject({
      status: "failed",
      error: { code: "resume_token_unknown" },
    });
    expect(fake.state.tokenCalls).toBe(1);
  });

  it("answers resume_token_unknown for a token this process never issued", async () => {
    const { client } = await approvalWorld();
    const done = await client.resume("not-a-token");
    expect(done).toMatchObject({
      status: "failed",
      error: { code: "resume_token_unknown" },
    });
  });

  // Resume once at `offsetMs` after the payment parked, with Date.now
  // moved forward; the PAR record itself lives only 60 s.
  async function resumeAfter(
    client: OID4PayClient,
    token: string,
    parkedAt: number,
    offsetMs: number,
  ) {
    const spy = vi.spyOn(Date, "now").mockReturnValue(parkedAt + offsetMs);
    try {
      return await client.resume(token);
    } finally {
      spy.mockRestore();
    }
  }

  it("a resume token lives as long as the pending approval the AS announced, not the PAR", async () => {
    const { client, fake } = await approvalWorld({ pendingExpiresIn: 600 });
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    const parkedAt = Date.now();
    expect(started.expires_in).toBe(600);

    // 61 s later the PAR is long gone, the approval is still pending.
    const later = await resumeAfter(client, started.resume_token, parkedAt, 61_000);
    expect(later.status).toBe("approval_pending");
    if (later.status === "approval_pending") {
      expect(later.expires_in).toBeGreaterThanOrEqual(538);
      expect(later.expires_in).toBeLessThanOrEqual(539);
    }
    expect(fake.state.statusPolls).toBe(1);

    // Past the 600 s the AS gave, the token has expired: no poll.
    const expired = await resumeAfter(client, started.resume_token, parkedAt, 601_000);
    expect(expired).toMatchObject({
      status: "failed",
      error: { code: "approval_expired" },
    });
    expect(fake.state.statusPolls).toBe(1);
  });

  it("assumes 900 s when the AS pending answer has no expires_in", async () => {
    const { client, fake } = await approvalWorld({ pendingExpiresIn: "omit" });
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    const parkedAt = Date.now();
    expect(started.expires_in).toBe(900);

    const later = await resumeAfter(client, started.resume_token, parkedAt, 899_000);
    expect(later.status).toBe("approval_pending");
    expect(fake.state.statusPolls).toBe(1);

    const expired = await resumeAfter(client, started.resume_token, parkedAt, 901_000);
    expect(expired).toMatchObject({
      status: "failed",
      error: { code: "approval_expired" },
    });
    expect(fake.state.statusPolls).toBe(1);
  });

  it("assumes 900 s when the AS expires_in is not a seconds count", async () => {
    const { client } = await approvalWorld({ pendingExpiresIn: "invalid" });
    const started = await client.pay(defaultMerchantPayArgs());
    expect(started.status === "approval_pending" && started.expires_in).toBe(900);
  });

  it("a pending approval the AS gives 0 s is expired at the first resume", async () => {
    const { client, fake } = await approvalWorld({ pendingExpiresIn: 0 });
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    expect(started.expires_in).toBe(0);
    const parkedAt = Date.now();
    const done = await resumeAfter(client, started.resume_token, parkedAt, 1);
    expect(done).toMatchObject({
      status: "failed",
      error: { code: "approval_expired" },
    });
    expect(fake.state.statusPolls).toBe(0);
  });

  it("answers approval_expired when the AS no longer knows the request (404)", async () => {
    const { client, fake } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.state.pendingApprovals.clear();
    const done = await client.resume(started.resume_token);
    expect(done).toMatchObject({
      status: "failed",
      error: { code: "approval_expired" },
      failure_code: "not_found",
    });
  });

  it("keeps the request resumable after a transport fault on the status poll", async () => {
    const { client, fake, fetchImpl } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    const flaky = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/status")) {
        return jsonResponse(503, { error: "service_unavailable" });
      }
      return fetchImpl(input, init);
    }) as typeof fetch;
    await expect(
      OID4PayClient.resumeApproval(started.resume_token, { fetchImpl: flaky }),
    ).rejects.toThrow(/par status poll failed: 503/);
    fake.approve();
    expect((await client.resume(started.resume_token)).status).toBe("paid");
  });

  it("a concurrent resume of the same token never redeems the code twice", async () => {
    const { client, fake } = await approvalWorld();
    const started = await client.pay(defaultMerchantPayArgs());
    if (started.status !== "approval_pending") throw new Error(started.status);
    fake.approve();
    const [a, b] = await Promise.all([
      client.resume(started.resume_token),
      client.resume(started.resume_token),
    ]);
    expect([a.status, b.status].sort()).toEqual(["approval_pending", "paid"]);
    expect(fake.state.tokenCalls).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Auto-consent (non-scan) merchant-pay path: authorize() returns a code
// directly, no poll, and the merchant /v1/oid4ac/payment is driven.
// ---------------------------------------------------------------------------

describe("pay() auto-consent merchant path", () => {
  it("skips the approval when authorize returns a code and pays the merchant", async () => {
    const { client, fake, merchant } = await approvalWorld();
    const args = defaultMerchantPayArgs();
    delete (args.authorizationDetails[0] as Record<string, unknown>)[
      "consent_mode_hint"
    ];
    const result = await client.pay(args);
    expect(result.status).toBe("paid");
    expect(fake.state.statusPolls).toBe(0);
    expect(merchant.nonceCalls).toBe(1);
    expect(merchant.paymentCalls).toBe(1);
  });

  it("never answers paid when the merchant only says HTTP 200", async () => {
    const { client, merchant } = await approvalWorld();
    merchant.payment = { status: 200, body: { order_id: "order-auto" } };
    const args = defaultMerchantPayArgs();
    delete (args.authorizationDetails[0] as Record<string, unknown>)[
      "consent_mode_hint"
    ];
    const result = await client.pay(args);
    expect(result.status).toBe("failed");
    expect(result.status === "failed" && result.error.code).toBe(
      "unknown_settlement_status",
    );
  });

  it("answers failed with the AS error code when authorize refuses (400)", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      if (new URL(url).pathname === "/oauth/authorize") {
        return jsonResponse(400, {
          error: "consent_required",
          error_description: "auto-consent mode is disabled",
        });
      }
      return fake.fetchImpl(input, init);
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey: await generateMlDsaKey(),
      clientAssertionKey: await generateMlDsaKey(),
      fetchImpl,
    });
    const result = await client.pay(defaultMerchantPayArgs());
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "authorization_refused" },
      failure_code: "consent_required",
    });
  });
});

// ---------------------------------------------------------------------------
// order-bound payments: paymentApiBase endpoints + offer_id on the nonce
// ---------------------------------------------------------------------------

describe("order-bound merchant endpoints", () => {
  it("POSTs {paymentApiBase}/oid4ac/nonce with the offer_id", async () => {
    let url = "";
    let body: Record<string, unknown> = {};
    const dpopKey = await generateMlDsaKey();
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      url = typeof input === "string" ? input : input.toString();
      body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return jsonResponse(200, { nonce: "n-1", ttl_seconds: 300 });
    }) as typeof fetch;
    const client = new OID4PayClient({ asUrl: AS_URL, clientId: "agent-test", dpopKey, fetchImpl });
    const nonce = await client.fetchMerchantNonce("", "shop.example.com", {
      offerId: "ORD-1001",
      paymentApiBase: "https://shop.example.com/agent/store-1/",
    });
    expect(nonce).toBe("n-1");
    expect(url).toBe("https://shop.example.com/agent/store-1/oid4ac/nonce");
    expect(body).toEqual({ merchant_domain: "shop.example.com", offer_id: "ORD-1001" });
  });

  it("keeps the legacy /v1/oid4ac/nonce body unchanged when no offer is given", async () => {
    let body: Record<string, unknown> = {};
    const dpopKey = await generateMlDsaKey();
    const fetchImpl = (async (_i: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return jsonResponse(200, { nonce: "n-2" });
    }) as typeof fetch;
    const client = new OID4PayClient({ asUrl: AS_URL, clientId: "agent-test", dpopKey, fetchImpl });
    await client.fetchMerchantNonce(MERCHANT_BASE_API, "shop.example.com");
    expect(body).toEqual({ merchant_domain: "shop.example.com" });
  });

  it("POSTs the DPoP-bound payment to {paymentApiBase}/oid4ac/payment", async () => {
    let url = "";
    const dpopKey = await generateMlDsaKey();
    const fetchImpl = (async (input: RequestInfo | URL): Promise<Response> => {
      url = typeof input === "string" ? input : input.toString();
      return jsonResponse(200, { order_id: "o-1", settlement: { id: "s-1", status: "succeeded" }, receipt: "jws" });
    }) as typeof fetch;
    const client = new OID4PayClient({ asUrl: AS_URL, clientId: "agent-test", dpopKey, fetchImpl });
    const out = await client.payMerchant({
      paymentApiBase: "https://shop.example.com/agent/store-1",
      merchantDomain: "shop.example.com",
      presentation: "p~",
      nonce: "n",
      amountMinor: 4995,
      currency: "EUR",
      accessToken: "at",
      offerDigest: "dg",
    });
    expect(url).toBe("https://shop.example.com/agent/store-1/oid4ac/payment");
    expect(out).toEqual({
      status: "paid",
      order_id: "o-1",
      settlement_id: "s-1",
      receipt: "jws",
    });
  });
});

// ---------------------------------------------------------------------------
// conformance: the settle kit stops before the payment
// ---------------------------------------------------------------------------

describe("mintSettleKit", () => {
  function kitPayArgs(): PayArgs {
    return {
      redirectUri: REDIRECT_URI,
      merchantResource: MERCHANT_RESOURCE,
      paymentApiBase: "https://shop.example.com/agent/store-1",
      merchantDomain: MERCHANT_DOMAIN,
      amountMinor: 4995,
      currency: "EUR",
      authorizationDetails: [
        {
          type: "oid4ac_mandate_v1",
          amount_minor: 4995,
          currency: "EUR",
          merchant: MERCHANT_RESOURCE,
          offer_digest: "digest-1",
          consent_mode_hint: "scan",
          line_items: [{ sku: "A", qty: 1 }],
        },
      ],
      scope: "openid oid4ac:payment",
      lineItems: [{ sku: "A", qty: 1 }],
      offerId: "ORD-1",
      offerDigest: "digest-1",
    };
  }

  async function kitWorld() {
    const fake = await buildFakeAs({ asUrl: AS_URL, scanConsent: "on_hint" });
    const urls: string[] = [];
    const wrapped = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input.toString();
      urls.push(url);
      if (url === "https://shop.example.com/agent/store-1/oid4ac/nonce") {
        return jsonResponse(200, { nonce: "n-kit", ttl_seconds: 300 });
      }
      return fake.fetchImpl(input, init);
    }) as typeof fetch;
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-kit",
      dpopKey: await generateMlDsaKey(),
      clientAssertionKey: await generateMlDsaKey(),
      fetchImpl: wrapped,
    });
    return { fake, urls, client };
  }

  it("waits for the approval, then returns the presentation, nonce, token and DPoP key without paying", async () => {
    const { fake, urls, client } = await kitWorld();
    let sleeps = 0;
    const kit = await mintSettleKit({
      client,
      payArgs: kitPayArgs(),
      pollIntervalMs: 1,
      onApprovalPending: () => undefined,
      sleep: async () => {
        sleeps += 1;
        fake.approve();
      },
    });
    expect(sleeps).toBe(1);
    expect(kit["nonce"]).toBe("n-kit");
    expect(kit["merchant_domain"]).toBe(MERCHANT_DOMAIN);
    expect(kit["amount_minor"]).toBe(4995);
    expect(kit["offer_digest"]).toBe("digest-1");
    expect(typeof kit["access_token"]).toBe("string");
    expect(typeof kit["presentation"]).toBe("string");
    // The DPoP key travels as its ML-DSA-65 AKP private JWK (seed in priv).
    const dpopJwk = kit["dpop_private_jwk"] as Record<string, string>;
    expect(dpopJwk["kty"]).toBe("AKP");
    expect(dpopJwk["alg"]).toBe("ML-DSA-65");
    expect(Buffer.from(dpopJwk["priv"]!, "base64url").length).toBe(32);
    expect(dpopJwk["d"]).toBeUndefined();
    // no payment was posted
    expect(urls.some((u) => u.endsWith("/oid4ac/payment"))).toBe(false);
  });

  it("stops when the approval is denied", async () => {
    const { fake, client } = await kitWorld();
    await expect(
      mintSettleKit({
        client,
        payArgs: kitPayArgs(),
        pollIntervalMs: 1,
      onApprovalPending: () => undefined,
        sleep: async () => {
          fake.deny();
        },
      }),
    ).rejects.toThrow(/denied/);
  });
});
