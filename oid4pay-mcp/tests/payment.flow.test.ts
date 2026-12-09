// End-to-end unit tests for `OID4PayClient.pay()` and
// `OID4PayClient.verifyMandate()`.
//
// These tests cover the PAR to cascade-revoke chain at the client-library
// seam (i.e. the same seam the MCP tools `agent_payment_initiate` and
// `agent_verify_mandate` call). The MCP tool wrappers are thin
// try/catch shells over these methods, so library-level coverage is
// where this behaviour is primarily exercised.
//
// Strategy: build the existing `fakeAs.fetchImpl` for AS endpoints,
// then layer a merchant-side `/verify-mandate` handler on top via a
// dispatching wrapper fetch. The wrapper:
//   - delegates AS URLs to fakeAs
//   - serves merchant /verify-mandate from a per-test configurable
//     response (happy path / 400 path / 5xx path / nonce-retry path)
//
// We never add internal helpers to the MCP server source.

import { describe, expect, it } from "vitest";

import { generateMlDsaKey } from "../src/lib/jwk.js";
import { OID4PayClient, type PayArgs } from "../src/lib/oid4ac.js";

import { buildFakeAs } from "./fakeAs.js";

const AS_URL = "https://as.oid4pay.com";
const MERCHANT_URL = "https://shop.example.com";
const MERCHANT_VERIFY_URL = `${MERCHANT_URL}/verify-mandate`;
const REDIRECT_URI = "https://agent.oid4pay.local/oid4ac/callback";

interface MerchantHandler {
  (req: { url: string; method: string; body: string | undefined }): Response;
}

function composeFetch(
  asFetch: typeof fetch,
  merchantUrl: string,
  merchantHandler: MerchantHandler,
): typeof fetch {
  return (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url =
      input instanceof URL
        ? input.toString()
        : typeof input === "string"
          ? input
          : (input as Request).url;
    if (url.startsWith(merchantUrl)) {
      const body = typeof init?.body === "string" ? init.body : undefined;
      return merchantHandler({
        url,
        method: (init?.method ?? "GET").toUpperCase(),
        body,
      });
    }
    return asFetch(input, init);
  }) as typeof fetch;
}

function jsonResponse(status: number, payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function buildClientWithFakeAs(
  merchantHandler: MerchantHandler,
  options: { requireDpopNonce?: boolean } = {},
): Promise<{
  client: OID4PayClient;
  merchantCalls: Array<{
    url: string;
    method: string;
    body: string | undefined;
  }>;
}> {
  const dpopKey = await generateMlDsaKey();
  const clientAssertionKey = await generateMlDsaKey();
  const fakeOpts: Parameters<typeof buildFakeAs>[0] = { asUrl: AS_URL };
  if (options.requireDpopNonce !== undefined) {
    fakeOpts.requireDpopNonce = options.requireDpopNonce;
  }
  const fake = await buildFakeAs(fakeOpts);
  const merchantCalls: Array<{
    url: string;
    method: string;
    body: string | undefined;
  }> = [];
  const wrapped: MerchantHandler = (req) => {
    merchantCalls.push({ url: req.url, method: req.method, body: req.body });
    return merchantHandler(req);
  };
  const fetchImpl = composeFetch(fake.fetchImpl, MERCHANT_URL, wrapped);
  const client = new OID4PayClient({
    asUrl: AS_URL,
    clientId: "agent-test",
    dpopKey,
    clientAssertionKey,
    fetchImpl,
  });
  return { client, merchantCalls };
}

function defaultPayArgs(): PayArgs {
  return {
    redirectUri: REDIRECT_URI,
    merchantResource: MERCHANT_URL,
    merchantVerifyUrl: MERCHANT_VERIFY_URL,
    authorizationDetails: [
      {
        type: "oid4ac_mandate",
        amount_minor: 2599,
        currency: "EUR",
        merchant: MERCHANT_URL,
        line_items: [{ sku: "demo-blanket", qty: 1 }],
      },
    ],
    scope: "openid payment:initiate",
    lineItems: [{ sku: "demo-blanket", qty: 1 }],
  };
}

// ---------------------------------------------------------------------------
// test_pay_happy_path: PAR -> authorize -> token -> verifyMandate
// returns status="verified" and a mandate_id: the verify-only path
// charges nothing, so it never answers "paid".
// ---------------------------------------------------------------------------

describe("test_pay_happy_path", () => {
  it("drives the full verify-only chain and returns verified + mandate_id", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(200, {
        ok: true,
        mandate_id: "mandate-test-1",
        receipt_jws: "fake-receipt-jws",
        payment_provider_ref: "pay_test_123",
      });
    const { client, merchantCalls } = await buildClientWithFakeAs(handler);
    const result = await client.pay(defaultPayArgs());

    // Even a merchant reply that mentions a receipt and a provider
    // reference is a verification, not a payment.
    expect(result).toEqual({ status: "verified", mandate_id: "mandate-test-1" });

    // The merchant verify endpoint received the SD-JWT VC presentation
    // (mandate + KB-JWT joined by "~").
    expect(merchantCalls).toHaveLength(1);
    const call = merchantCalls[0]!;
    expect(call.method).toBe("POST");
    expect(call.url).toBe(MERCHANT_VERIFY_URL);
    expect(call.body).toBeDefined();
    const body = JSON.parse(call.body!) as Record<string, unknown>;
    expect(typeof body.mandate_presentation).toBe("string");
    expect((body.mandate_presentation as string).includes("~")).toBe(true);
    expect(Array.isArray(body.line_items)).toBe(true);
  });

  it("propagates offer_id and idempotency_key into the verify-mandate body", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(200, { ok: true, mandate_id: "mandate-test-2" });
    const { client, merchantCalls } = await buildClientWithFakeAs(handler);
    const args: PayArgs = {
      ...defaultPayArgs(),
      offerId: "offer-abc",
      idempotencyKey: "idem-key-xyz",
    };
    const result = await client.pay(args);
    expect(result.status).toBe("verified");
    expect(merchantCalls).toHaveLength(1);
    const body = JSON.parse(merchantCalls[0]!.body!) as Record<string, unknown>;
    expect(body.offer_id).toBe("offer-abc");
    expect(body.idempotency_key).toBe("idem-key-xyz");
  });
});

// ---------------------------------------------------------------------------
// test_pay_handles_dpop_nonce_retry: when the AS requires a DPoP
// nonce on the first PAR call, the client retries once with the
// AS-supplied nonce and completes the rest of the chain.
// ---------------------------------------------------------------------------

describe("test_pay_handles_dpop_nonce_retry", () => {
  it("retries PAR with the DPoP nonce and completes the payment chain", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(200, { ok: true, mandate_id: "mandate-nonce-retry" });
    const { client } = await buildClientWithFakeAs(handler, {
      requireDpopNonce: true,
    });
    const result = await client.pay(defaultPayArgs());
    expect(result).toEqual({
      status: "verified",
      mandate_id: "mandate-nonce-retry",
    });
  });
});

// ---------------------------------------------------------------------------
// test_pay_returns_failed_when_no_mandate_issued
//
// To exercise this path we swap the AS token endpoint to return
// `mandate_jwt: ""`. We do that by layering an extra wrapper around
// the fake AS fetch that intercepts /oauth/token responses.
// ---------------------------------------------------------------------------

describe("test_pay_returns_failed_when_no_mandate_issued", () => {
  it("returns status='failed' with code='no_mandate' when the token response omits mandate_jwt", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    // Wrap the fake AS fetch to strip mandate_jwt from the token
    // endpoint response (simulating an AS that issued an AT but
    // declined to mint a mandate, e.g. step_up not completed).
    const wrappedAs: typeof fetch = (async (
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === "string"
            ? input
            : (input as Request).url;
      const res = await fake.fetchImpl(input, init);
      if (url.endsWith("/oauth/token") && res.status === 200) {
        const body = (await res.json()) as Record<string, unknown>;
        const stripped = { ...body };
        delete stripped.mandate_jwt;
        return jsonResponse(200, stripped);
      }
      return res;
    }) as typeof fetch;

    let merchantHits = 0;
    const merchantHandler: MerchantHandler = () => {
      merchantHits += 1;
      return jsonResponse(200, { ok: true, mandate_id: "should-not-reach" });
    };
    const fetchImpl = composeFetch(wrappedAs, MERCHANT_URL, merchantHandler);
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl,
    });
    const result = await client.pay(defaultPayArgs());
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "no_mandate" },
    });
    // We MUST NOT have called the merchant verify endpoint when there
    // is no mandate to present.
    expect(merchantHits).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// test_pay_surfaces_merchant_400: the merchant /verify-mandate refuses
// with 400 and an error body; pay() answers `failed` with the code the
// merchant named. A 5xx is a fault and throws.
// ---------------------------------------------------------------------------

describe("test_pay_surfaces_merchant_400", () => {
  it("answers failed with the merchant's failure_code when the merchant returns 400", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(400, {
        error: "line_items_amount_mismatch",
        error_description:
          "submitted line_items total does not match the mandate amount",
      });
    const { client } = await buildClientWithFakeAs(handler);
    const result = await client.pay(defaultPayArgs());
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "verification_refused" },
      failure_code: "line_items_amount_mismatch",
    });
    if (result.status === "failed") {
      expect(result.error.description).toMatch(/verify-mandate failed: 400/);
    }
  });

  it("answers failed when the merchant reply says ok=false", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(200, { ok: false, mandate_id: "m-no" });
    const { client } = await buildClientWithFakeAs(handler);
    const result = await client.pay(defaultPayArgs());
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "verification_refused" },
    });
  });

  it("throws a descriptive Error when the merchant returns 500", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(500, { error: "internal" });
    const { client } = await buildClientWithFakeAs(handler);
    await expect(client.pay(defaultPayArgs())).rejects.toThrow(
      /verify-mandate failed: 500/,
    );
  });
});

// ---------------------------------------------------------------------------
// test_verify_mandate_direct_call: the `agent_verify_mandate` tool
// hands a pre-built presentation directly to the merchant; verify
// happy + error mapping at that seam.
// ---------------------------------------------------------------------------

describe("test_verify_mandate_direct_call", () => {
  it("posts the supplied presentation and returns the merchant reply on 200", async () => {
    const handler: MerchantHandler = (req) => {
      const body = JSON.parse(req.body ?? "{}") as Record<string, unknown>;
      expect(body.mandate_presentation).toBe("pre-built-presentation~kb");
      expect(body.offer_id).toBe("offer-direct");
      return jsonResponse(200, {
        ok: true,
        mandate_id: "mandate-direct",
        payment_provider_ref: "pay_direct",
      });
    };
    const { client } = await buildClientWithFakeAs(handler);
    const reply = await client.verifyMandate({
      merchantVerifyUrl: MERCHANT_VERIFY_URL,
      presentation: "pre-built-presentation~kb",
      lineItems: [{ sku: "demo-scarf", qty: 1 }],
      offerId: "offer-direct",
    });
    expect(reply.ok).toBe(true);
    expect(reply.mandate_id).toBe("mandate-direct");
  });

  it("throws when the merchant returns 422", async () => {
    const handler: MerchantHandler = () =>
      jsonResponse(422, {
        error: "kb_jwt_audience_mismatch",
        error_description: "kb_jwt.aud does not match merchant resource",
      });
    const { client } = await buildClientWithFakeAs(handler);
    await expect(
      client.verifyMandate({
        merchantVerifyUrl: MERCHANT_VERIFY_URL,
        presentation: "p~k",
        lineItems: [],
      }),
    ).rejects.toThrow(/verify-mandate failed: 422/);
  });

  it("includes the idempotency_key on the wire when supplied", async () => {
    let captured: Record<string, unknown> = {};
    const handler: MerchantHandler = (req) => {
      captured = JSON.parse(req.body ?? "{}") as Record<string, unknown>;
      return jsonResponse(200, { ok: true, mandate_id: "m-idem" });
    };
    const { client } = await buildClientWithFakeAs(handler);
    await client.verifyMandate({
      merchantVerifyUrl: MERCHANT_VERIFY_URL,
      presentation: "p~k",
      lineItems: [{ sku: "demo-mug", qty: 2 }],
      idempotencyKey: "client-supplied-idem",
    });
    expect(captured.idempotency_key).toBe("client-supplied-idem");
    expect(captured.offer_id).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// test_pay_surfaces_par_failure: when the AS rejects PAR (400) the
// client answers `failed` with the AS error code rather than
// continuing to /token.
// ---------------------------------------------------------------------------

describe("test_pay_surfaces_par_failure", () => {
  it("answers failed with the AS error code when /oauth/par returns 400", async () => {
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const fake = await buildFakeAs({ asUrl: AS_URL });
    // Wrap the fake AS to fail PAR with a 400.
    const wrappedAs: typeof fetch = (async (
      input: RequestInfo | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === "string"
            ? input
            : (input as Request).url;
      if (url.endsWith("/oauth/par")) {
        return jsonResponse(400, {
          error: "invalid_request",
          error_description: "authorization_details type is unsupported",
        });
      }
      return fake.fetchImpl(input, init);
    }) as typeof fetch;
    const merchantHandler: MerchantHandler = () =>
      jsonResponse(200, { ok: true, mandate_id: "should-not-reach" });
    const fetchImpl = composeFetch(wrappedAs, MERCHANT_URL, merchantHandler);
    const client = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl,
    });
    const result = await client.pay(defaultPayArgs());
    expect(result).toMatchObject({
      status: "failed",
      error: { code: "authorization_refused" },
      failure_code: "invalid_request",
    });
    if (result.status === "failed") {
      expect(result.error.description).toMatch(/PAR failed: 400/);
    }
  });

  it("refuses before any request when the payment has no merchant leg", async () => {
    const { client, merchantCalls } = await buildClientWithFakeAs(() =>
      jsonResponse(200, { ok: true, mandate_id: "unused" }),
    );
    const args = defaultPayArgs();
    delete args.merchantVerifyUrl;
    await expect(client.pay(args)).rejects.toThrow(
      /one of paymentApiBase, merchantBaseApi or merchantVerifyUrl is required/,
    );
    expect(merchantCalls).toHaveLength(0);
  });
});
