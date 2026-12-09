// test_par_request_shape: mocked AS returns 201; client receives
// request_uri. Verifies the wire-level shape:
//   - POST /oauth/par with form-encoded body
//   - DPoP header present, typ=dpop+jwt, htm=POST, htu=as.oid4pay.com/oauth/par
//   - client_assertion + client_assertion_type form fields
//   - code_challenge_method=S256
//   - response: {request_uri, expires_in}
// Also verifies the use_dpop_nonce retry path.

import { describe, expect, it } from "vitest";
import { decodeJwt, decodeProtectedHeader } from "./classical.js";

import { generateMlDsaKey, publicJwkOnly } from "../src/lib/jwk.js";
import { OID4PayClient } from "../src/lib/oid4ac.js";
import { generatePkcePair } from "../src/lib/pkce.js";

import { buildFakeAs } from "./fakeAs.js";

describe("test_par_request_shape", () => {
  it("PAR request carries DPoP + private_key_jwt + S256 PKCE; 201 returns request_uri", async () => {
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const fake = await buildFakeAs({ asUrl: "https://as.oid4pay.com" });
    const client = new OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const pkce = generatePkcePair();
    const resp = await client.par({
      redirectUri: "https://agent.oid4pay.local/oid4ac/callback",
      resource: "https://shop.example.com",
      scope: "openid payment:initiate",
      state: "abc",
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: pkce.codeChallengeMethod,
      authorizationDetails: [
        {
          type: "oid4ac_mandate",
          amount_minor: 2599,
          currency: "EUR",
          merchant: "https://shop.example.com",
          line_items: [{ sku: "demo-blanket", qty: 1 }],
        },
      ],
    });
    expect(resp.request_uri).toMatch(/^urn:ietf:params:oauth:request_uri:/);
    expect(resp.expires_in).toBeGreaterThan(0);
    expect(resp.request_uri).toBe(fake.state.lastParRequestUri);

    const parEvent = fake.state.events.find(
      (e) => e.url.endsWith("/oauth/par") && e.method === "POST",
    );
    expect(parEvent).toBeDefined();
    if (parEvent === undefined) throw new Error("unreachable");

    // DPoP header is present, shape matches the RFC 9449 DPoP shape.
    const dpopProof = parEvent.headers["dpop"];
    expect(typeof dpopProof).toBe("string");
    const dpopHeader = decodeProtectedHeader(dpopProof!);
    expect(dpopHeader.typ).toBe("dpop+jwt");
    expect(dpopHeader.alg).toBe("ML-DSA-65");
    // RFC 9449 section 4.2 with an AKP key: the header jwk is exactly
    // the public {kty, alg, pub}, never the seed.
    expect(dpopHeader.jwk).toEqual({
      kty: "AKP",
      alg: "ML-DSA-65",
      pub: publicJwkOnly(dpopKey).pub,
    });
    const dpopPayload = decodeJwt(dpopProof!) as Record<string, unknown>;
    expect(dpopPayload.htm).toBe("POST");
    expect(dpopPayload.htu).toBe("https://as.oid4pay.com/oauth/par");

    // Form body parses, has the right fields.
    expect(parEvent.body).toBeDefined();
    const form = new URLSearchParams(parEvent.body!);
    expect(form.get("response_type")).toBe("code");
    expect(form.get("client_id")).toBe("agent-test");
    expect(form.get("code_challenge_method")).toBe("S256");
    expect(form.get("code_challenge")).toBe(pkce.codeChallenge);
    expect(form.get("client_assertion_type")).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(typeof form.get("client_assertion")).toBe("string");
    const assertionPayload = decodeJwt(form.get("client_assertion")!) as Record<
      string,
      unknown
    >;
    expect(assertionPayload.aud).toBe("https://as.oid4pay.com/oauth/par");
    expect(assertionPayload.iss).toBe("agent-test");
    expect(assertionPayload.sub).toBe("agent-test");

    // authorization_details round-trips as JSON.
    const ad = JSON.parse(form.get("authorization_details") ?? "[]");
    expect(Array.isArray(ad)).toBe(true);
    expect(ad[0].type).toBe("oid4ac_mandate");
  });

  it("retries with the AS-supplied nonce on use_dpop_nonce 401", async () => {
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const fake = await buildFakeAs({
      asUrl: "https://as.oid4pay.com",
      requireDpopNonce: true,
    });
    const client = new OID4PayClient({
      asUrl: "https://as.oid4pay.com",
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const pkce = generatePkcePair();
    const resp = await client.par({
      redirectUri: "https://agent.oid4pay.local/oid4ac/callback",
      resource: "https://shop.example.com",
      scope: "openid payment:initiate",
      state: "abc",
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: pkce.codeChallengeMethod,
      authorizationDetails: [
        {
          type: "oid4ac_mandate",
          amount_minor: 100,
          currency: "EUR",
          merchant: "https://shop.example.com",
          line_items: [{ sku: "demo-blanket", qty: 1 }],
        },
      ],
    });
    expect(resp.request_uri).toMatch(/^urn:ietf:params:oauth:request_uri:/);
    const parEvents = fake.state.events.filter((e) =>
      e.url.endsWith("/oauth/par"),
    );
    expect(parEvents.length).toBe(2);
    const retryProof = parEvents[1]!.headers["dpop"];
    const retryPayload = decodeJwt(retryProof!) as Record<string, unknown>;
    expect(typeof retryPayload.nonce).toBe("string");
    expect((retryPayload.nonce as string).length).toBeGreaterThan(0);
  });
});
