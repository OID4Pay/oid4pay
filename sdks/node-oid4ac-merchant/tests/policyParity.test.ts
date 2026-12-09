/**
 * Behaviour the merchant SDKs share, pinned so the Node, Python, Go and
 * CDN packages do not drift: the JWKS cache honours Cache-Control, a
 * failed JWKS fetch reaches the caller as jwks_fetch_failed with the
 * specific network code as the cause, a signature lifetime has a
 * ceiling, and a malformed KB-JWT payload has one code.
 */

import { afterEach, describe, expect, test, vi } from "vitest";

import {
  JWKSCache,
  MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
  MAX_OFFER_SIGNATURE_LIFETIME_SECONDS,
  NetworkError,
  OfferVerifyError,
  serveCatalog,
  verifyCatalog,
  verifyMandate,
  verifyOffer,
} from "../src/index.js";
import { parseCacheControl } from "../src/jwks.js";
import { resolveTrustedIssuers } from "../src/trustedIssuers.js";
import { b64urlEncode } from "../src/jwk.js";
import { signCompact } from "../src/mldsa.js";
import {
  DEFAULT_AS_ISSUER,
  DEFAULT_MERCHANT_AUDIENCE,
  DEFAULT_OFFER_BODY,
  buildPresentation,
  buildSignedOffer,
  holderHeaderJwk,
  issueMandate,
  makeMlDsaKey,
} from "./fixtures.js";

const JWKS_URL = "https://as.oid4pay.com/.well-known/jwks.json";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function countingFetch(headers: Record<string, string>): { fetchImpl: typeof fetch; calls: () => number } {
  let count = 0;
  const fetchImpl = (async () => {
    count += 1;
    return new Response('{"keys":[]}', { status: 200, headers });
  }) as unknown as typeof fetch;
  return { fetchImpl, calls: () => count };
}

describe("Cache-Control", () => {
  test.each([
    [null, null, false],
    ["", null, false],
    ["max-age=60", 60, false],
    ["public, max-age=60", 60, false],
    ["max-age=99999", 300, false],
    ['max-age="30"', 30, false],
    ["MAX-AGE=45", 45, false],
    ["no-store", null, true],
    ["no-store, max-age=60", 60, true],
    ["max-age=abc", null, false],
    ["max-age=-5", null, false],
  ])("%j is read as maxAge=%j noStore=%j", (header, maxAge, noStore) => {
    expect(parseCacheControl(header)).toEqual({ maxAge, noStore });
  });

  test("no header caches for the default window, then refetches", async () => {
    vi.useFakeTimers();
    const { fetchImpl, calls } = countingFetch({});
    const cache = new JWKSCache({ fetchImpl });
    await cache.get(JWKS_URL);
    await cache.get(JWKS_URL);
    expect(calls()).toBe(1);
    vi.advanceTimersByTime(299_000);
    await cache.get(JWKS_URL);
    expect(calls()).toBe(1);
    vi.advanceTimersByTime(2_000);
    await cache.get(JWKS_URL);
    expect(calls()).toBe(2);
  });

  test("no-store and max-age=0 are not cached", async () => {
    for (const header of ["no-store", "max-age=0"]) {
      const { fetchImpl, calls } = countingFetch({ "cache-control": header });
      const cache = new JWKSCache({ fetchImpl });
      await cache.get(JWKS_URL);
      await cache.get(JWKS_URL);
      expect(calls()).toBe(2);
    }
  });

  test("a shorter max-age shortens the entry", async () => {
    vi.useFakeTimers();
    const { fetchImpl, calls } = countingFetch({ "cache-control": "max-age=30" });
    const cache = new JWKSCache({ fetchImpl });
    await cache.get(JWKS_URL);
    vi.advanceTimersByTime(29_000);
    await cache.get(JWKS_URL);
    expect(calls()).toBe(1);
    vi.advanceTimersByTime(2_000);
    await cache.get(JWKS_URL);
    expect(calls()).toBe(2);
  });

  test("a longer max-age or ttlSeconds is clamped to 300 s", async () => {
    vi.useFakeTimers();
    const { fetchImpl, calls } = countingFetch({ "cache-control": "max-age=99999" });
    const cache = new JWKSCache({ fetchImpl, ttlSeconds: 99999 });
    await cache.get(JWKS_URL);
    vi.advanceTimersByTime(301_000);
    await cache.get(JWKS_URL);
    expect(calls()).toBe(2);
  });
});

describe("a failed JWKS fetch", () => {
  const cases: Array<[string, string, () => Response | null]> = [
    ["http://jwks.example.invalid/jwks.json", "jwks_url_insecure", () => null],
    ["ftp://127.0.0.1/jwks.json", "jwks_url_insecure", () => null],
    ["not a url", "jwks_url_invalid", () => null],
    [JWKS_URL, "jwks_redirect_refused", () => new Response(null, { status: 302, headers: { location: "https://other.example/" } })],
    [JWKS_URL, "jwks_body_too_large", () => new Response("x".repeat(1024 * 1024 + 1), { status: 200 })],
  ];

  test.each(cases)("verifyMandate on %s reports jwks_fetch_failed caused by %s", async (url, cause, respond) => {
    const asKey = await makeMlDsaKey("as-kid");
    const holder = await makeMlDsaKey("holder-kid");
    const nonce = b64urlEncode(Buffer.alloc(16, 7));
    const built = await buildPresentation({ asKey, holderKey: holder, nonce });
    const fetchMock = vi.fn(async () => {
      const response = respond();
      if (response === null) {
        throw new Error("no request is expected");
      }
      return response;
    });
    vi.stubGlobal("fetch", fetchMock);
    const err = await verifyMandate(built.presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwksUrl: url,
      expectedIssuer: DEFAULT_AS_ISSUER,
      expectedNonce: nonce,
    }).catch((e: unknown) => e);
    expect(err).toMatchObject({ name: "MandateVerifyError", code: "jwks_fetch_failed" });
    expect((err as Error).cause).toBeInstanceOf(NetworkError);
    expect((err as Error).cause).toMatchObject({ code: cause, retryable: false });
    expect(fetchMock).toHaveBeenCalledTimes(respond() === null ? 0 : 1);
  });

  test.each(cases)("verifyCatalog on %s reports jwks_fetch_failed caused by %s", async (url, cause, respond) => {
    const key = await makeMlDsaKey("merchant-kid");
    const catalog = serveCatalog({
      merchantAudience: DEFAULT_MERCHANT_AUDIENCE,
      items: [
        { sku: "a", name: "A", amountMinor: 100, currency: "EUR", inStock: true, offerUrl: "/a" },
      ],
      merchantSigningKey: key.privateJwk,
      keyid: key.kid,
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        const response = respond();
        if (response === null) {
          throw new Error("no request is expected");
        }
        return response;
      }),
    );
    const err = await verifyCatalog(catalog, url, {
      expectedMerchant: DEFAULT_MERCHANT_AUDIENCE,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OfferVerifyError);
    expect(err).toMatchObject({ code: "jwks_fetch_failed" });
    expect((err as Error).cause).toMatchObject({ code: cause });
  });
});

describe("signature lifetime", () => {
  test("an offer may live 300 s and not 301 s", async () => {
    const key = await makeMlDsaKey("merchant-kid");
    const jwks = { keys: [key.publicJwk] };
    const now = Math.floor(Date.now() / 1000);
    expect(MAX_OFFER_SIGNATURE_LIFETIME_SECONDS).toBe(300);
    expect(MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS).toBe(600);
    for (const [lifetime, code] of [
      [300, null],
      [301, "offer_signature_lifetime_exceeded"],
    ] as const) {
      const signed = buildSignedOffer({
        key,
        body: DEFAULT_OFFER_BODY,
        created: now,
        expires: now + lifetime,
      });
      const run = verifyOffer(
        signed.body,
        {
          signatureInput: signed.signatureInput,
          signature: signed.signature,
          contentDigest: signed.contentDigest,
          contentType: signed.contentType,
          method: signed.method,
          targetUri: signed.targetUri,
        },
        jwks,
        { expectedTargetUri: signed.targetUri, now },
      );
      if (code === null) {
        await expect(run).resolves.toMatchObject({ keyid: key.kid });
      } else {
        await expect(run).rejects.toMatchObject({ name: "OfferVerifyError", code });
      }
    }
  });
});

describe("a malformed KB-JWT payload", () => {
  test.each(["null", "[]", "7", '"text"', "not json"])("%s is kb_jwt_payload_invalid", async (payload) => {
    const asKey = await makeMlDsaKey("as-kid");
    const holder = await makeMlDsaKey("holder-kid");
    const nonce = b64urlEncode(Buffer.alloc(16, 9));
    const issued = await issueMandate({ asKey, holderKey: holder });
    // A really signed KB-JWT whose payload is the given bytes: the payload
    // is the only thing wrong with it.
    const kb = signCompact(
      { typ: "kb+jwt", alg: "ML-DSA-65", jwk: holderHeaderJwk(holder) },
      new TextEncoder().encode(payload),
      holder.pair.secretKey,
    );
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        expectedNonce: nonce,
      }),
    ).rejects.toMatchObject({ name: "MandateVerifyError", code: "kb_jwt_payload_invalid" });
  });
});

describe("a trusted issuer jwksUrl", () => {
  const resolve = (jwksUrl: string) =>
    resolveTrustedIssuers({
      expectedIssuer: DEFAULT_AS_ISSUER,
      expectedNonce: "n",
      jwks: { keys: [] },
      trustedIssuers: [{ issuer: "https://issuer.example", jwksUrl }],
    });

  test.each(["https://issuer.example/jwks.json", "http://127.0.0.1:9/jwks.json", "http://localhost/jwks.json", "http://[::1]:9/jwks.json"])(
    "%s is accepted",
    (url) => {
      expect(() => resolve(url)).not.toThrow();
    },
  );

  test.each(["http://issuer.example/jwks.json", "ftp://issuer.example/jwks.json", "jwks.json"])("%s is issuer_config_invalid", (url) => {
    expect(() => resolve(url)).toThrowError(expect.objectContaining({ code: "issuer_config_invalid" }));
  });
});
