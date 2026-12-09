// Order-bound payments: the pay URI, the per-order offer body, the
// offer_digest, and verification of the RFC 9421 offer signature, which
// is ML-DSA-65 only (alg="ml-dsa-65", the keyid an AKP JWK with
// "alg":"ML-DSA-65").
//
// Fixtures:
//   - order-offer-mldsa65.json: an offer signed with ML-DSA-65 by Python
//     cryptography, so
//     the TypeScript verifier (noble) checks a signature it did not make;
//   - order-offer-digest-kat.json: the known-answer vector for the
//     offer_digest.

import {
  generateKeyPairSync,
  sign as nodeSign,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import {
  fetchVerifiedOrderOffer,
  OrderOfferError,
  orderOfferDigest,
  parseOrderOffer,
  parsePayUri,
  verifyOrderOffer,
} from "../src/lib/orderOffer.js";
import { canonicalJsonBytes } from "../src/lib/canonicalJson.js";
import { prepareOrderPayment } from "../src/lib/orderPayment.js";
import { generateKeyPair, publicJwk, sign as mlDsaSign } from "../src/lib/mldsa.js";

interface OfferFixture {
  jwk: Record<string, string>;
  body: Record<string, unknown>;
  canonical: string;
  target_uri: string;
  now: number;
  signature_input: string;
  signature: string;
  content_digest: string;
  content_type: string;
}

const here = dirname(fileURLToPath(import.meta.url));
function fixture(name: string): OfferFixture {
  return JSON.parse(readFileSync(join(here, "fixtures", name), "utf-8")) as OfferFixture;
}
// Signed with ML-DSA-65 by Python cryptography: the positive contract.
const ML = fixture("order-offer-mldsa65.json");

const headers = {
  signatureInput: ML.signature_input,
  signature: ML.signature,
  contentDigest: ML.content_digest,
  contentType: ML.content_type,
};
const jwks = { keys: [ML.jwk] };

// An X25519 encryption key as the AS JWKS carries it for the audit
// export: not a signing key, so a verifier skips it.
function x25519EncJwk(kid: string): Record<string, unknown> {
  const { publicKey } = generateKeyPairSync("x25519");
  return { ...publicKey.export({ format: "jwk" }), use: "enc", kid };
}

// The RFC 9421 signature base the verifier rebuilds, for
// offers this test signs itself.
function signatureBase(f: OfferFixture, signatureInput: string): Buffer {
  const paramsText = signatureInput.slice(signatureInput.indexOf("=") + 1);
  return Buffer.from(
    [
      `"@method": GET`,
      `"@target-uri": ${f.target_uri}`,
      `"@authority": ${new URL(f.target_uri).host.toLowerCase()}`,
      `"content-type": ${f.content_type}`,
      `"content-digest": ${f.content_digest}`,
      `"@signature-params": ${paramsText}`,
    ].join("\n"),
    "utf-8",
  );
}

const URI =
  "oid4ac://pay?offer_url=" +
  encodeURIComponent(ML.target_uri) +
  "&offer_id=ORD-1001&amount=4995&currency=EUR&merchant=" +
  encodeURIComponent("https://shop.example.com") +
  "&nonce=abc_DEF-123";

describe("parsePayUri", () => {
  it("parses the pinned grammar", () => {
    expect(parsePayUri(URI)).toEqual({
      offerUrl: ML.target_uri,
      offerId: "ORD-1001",
      amountMinor: 4995,
      currency: "EUR",
      merchant: "https://shop.example.com",
      nonce: "abc_DEF-123",
    });
  });
  it("treats nonce as optional and ignores unknown parameters", () => {
    const u = parsePayUri(URI.replace("&nonce=abc_DEF-123", "") + "&future=1");
    expect(u.nonce).toBeUndefined();
  });
  it.each([
    ["wrong scheme", URI.replace("oid4ac://", "https://")],
    ["wrong host", URI.replace("oid4ac://pay", "oid4ac://other")],
    ["http offer_url", URI.replace("https%3A", "http%3A")],
    ["float amount", URI.replace("amount=4995", "amount=49.95")],
    ["zero amount", URI.replace("amount=4995", "amount=0")],
    ["bad currency", URI.replace("currency=EUR", "currency=eur")],
    ["repeated parameter", URI + "&amount=1"],
    ["missing merchant", URI.replace(/&merchant=[^&]+/, "")],
    ["not a url", "pay now"],
  ])("refuses %s", (_name, uri) => {
    expect(() => parsePayUri(uri)).toThrow(OrderOfferError);
  });
});

describe("orderOfferDigest", () => {
  it("matches the KAT: valid_until is excluded", () => {
    const kat = JSON.parse(
      readFileSync(join(here, "fixtures", "order-offer-digest-kat.json"), "utf-8"),
    ) as Record<string, unknown>;
    const body = kat["input_offer_body"] as Record<string, unknown>;
    expect(orderOfferDigest(body)).toBe(kat["expected_offer_digest"]);
    expect(orderOfferDigest({ ...body, valid_until: kat["input_later_valid_until"] })).toBe(
      kat["expected_offer_digest"],
    );
  });
  it("covers every other member", () => {
    const a = orderOfferDigest(ML.body);
    expect(orderOfferDigest({ ...ML.body, total_minor: 1 })).not.toBe(a);
  });
  it("canonicalises the signed body to the fixture's canonical bytes", () => {
    expect(Buffer.from(canonicalJsonBytes(ML.body)).toString("utf-8")).toBe(ML.canonical);
  });
});

describe("parseOrderOffer", () => {
  it("accepts the signed body", () => {
    expect(parseOrderOffer(ML.body).total_minor).toBe(4995);
  });
  it.each([
    ["float total", { ...ML.body, total_minor: 49.95 }],
    ["zero total", { ...ML.body, total_minor: 0 }],
    ["no lines", { ...ML.body, line_items: [] }],
    ["float quantity", { ...ML.body, line_items: [{ sku: "a", title: "b", quantity: 1.5, unit_minor: 1 }] }],
    ["bad valid_until", { ...ML.body, valid_until: "tomorrow" }],
  ])("refuses %s", (_n, body) => {
    expect(() => parseOrderOffer(body)).toThrow(OrderOfferError);
  });
});

describe("verifyOrderOffer (ML-DSA-65, signed by Python cryptography)", () => {
  const ok = { body: ML.body, headers, targetUri: ML.target_uri, jwks, now: ML.now + 10 };

  it("verifies an ML-DSA-65 per-order offer and derives the digest", () => {
    expect(ML.signature_input).toContain('alg="ml-dsa-65"');
    expect(ML.jwk["kty"]).toBe("AKP");
    expect(ML.jwk["alg"]).toBe("ML-DSA-65");
    // sf-binary: padded standard base64 of the 3309 raw signature bytes.
    expect(Buffer.from(ML.signature.slice("sig1=:".length, -1), "base64").length).toBe(3309);
    const v = verifyOrderOffer(ok);
    expect(v.keyId).toBe("merchant-kid-1");
    expect(v.offer.offer_id).toBe("ORD-1001");
    expect(v.offerDigest).toBe(orderOfferDigest(ML.body));
    // the body carries "&" in a title: it is signed and digested as raw UTF-8
    expect(JSON.stringify(v.offer.line_items)).toContain("Salt & Pepper mug");
  });
  it("verifies an offer the TypeScript side signs too (hedged: verified, never byte-compared)", () => {
    const pair = generateKeyPair("ts-kid");
    const input = ML.signature_input.replace('keyid="merchant-kid-1"', 'keyid="ts-kid"');
    const sig = mlDsaSign(signatureBase(ML, input), pair.secretKey);
    const v = verifyOrderOffer({
      ...ok,
      headers: { ...headers, signatureInput: input, signature: `sig1=:${Buffer.from(sig).toString("base64")}:` },
      jwks: { keys: [publicJwk(pair, "sig")] },
    });
    expect(v.keyId).toBe("ts-kid");
  });
  it("refuses a tampered body", () => {
    const body = { ...ML.body, total_minor: 1 };
    expect(() => verifyOrderOffer({ ...ok, body })).toThrow(/offer_body_digest_mismatch/);
  });
  it("refuses an expired signature", () => {
    expect(() => verifyOrderOffer({ ...ok, now: ML.now + 301 })).toThrow(/offer_signature_expired/);
  });
  it("refuses another target URI", () => {
    expect(() =>
      verifyOrderOffer({
        ...ok,
        targetUri: ML.target_uri.replace("ORD-1001", "ORD-9999"),
      }),
    ).toThrow(/offer_signature_invalid/);
  });
  it("refuses an unknown key id and a swapped key", () => {
    expect(() => verifyOrderOffer({ ...ok, jwks: { keys: [{ ...ML.jwk, kid: "other" }] } })).toThrow(
      /offer_keyid_unknown/,
    );
    const swapped = { ...ML.jwk, pub: publicJwk(generateKeyPair()).pub };
    expect(() => verifyOrderOffer({ ...ok, jwks: { keys: [swapped] } })).toThrow(
      /offer_signature_invalid/,
    );
  });
  it("refuses a signature of the wrong length and one bit flipped", () => {
    const raw = Buffer.from(ML.signature.slice("sig1=:".length, -1), "base64");
    const short = `sig1=:${raw.subarray(0, 64).toString("base64")}:`;
    expect(() => verifyOrderOffer({ ...ok, headers: { ...headers, signature: short } })).toThrow(
      /3309/,
    );
    const flipped = Buffer.from(raw);
    flipped[10] = flipped[10]! ^ 0x01;
    expect(() =>
      verifyOrderOffer({ ...ok, headers: { ...headers, signature: `sig1=:${flipped.toString("base64")}:` } }),
    ).toThrow(/ML-DSA-65 signature did not verify/);
  });
  it("refuses every alg but ml-dsa-65, and a long-lived signature", () => {
    for (const alg of ["hmac-sha256", "ed25519", "ecdsa-p256-sha256", "ML-DSA-65", "rsa-pss-sha512"]) {
      expect(() =>
        verifyOrderOffer({
          ...ok,
          headers: { ...headers, signatureInput: headers.signatureInput.replace('alg="ml-dsa-65"', `alg="${alg}"`) },
        }),
      ).toThrow(/offer_alg_rejected/);
    }
    const longer = headers.signatureInput.replace(/expires=\d+/, `expires=${ML.now + 301}`);
    expect(() => verifyOrderOffer({ ...ok, headers: { ...headers, signatureInput: longer } })).toThrow(
      /lifetime_exceeded/,
    );
  });
  it("requires the exact covered components", () => {
    const fewer = headers.signatureInput.replace(' "content-type"', "");
    expect(() => verifyOrderOffer({ ...ok, headers: { ...headers, signatureInput: fewer } })).toThrow(
      /covered components/,
    );
  });

  it("refuses a real ES256 (ecdsa-p256-sha256) offer at the alg check", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const input = ML.signature_input
      .replace('alg="ml-dsa-65"', 'alg="ecdsa-p256-sha256"')
      .replace('keyid="merchant-kid-1"', 'keyid="ec-kid"');
    const sig = nodeSign("sha256", signatureBase(ML, input), { key: privateKey, dsaEncoding: "ieee-p1363" });
    expect(() =>
      verifyOrderOffer({
        ...ok,
        headers: { ...headers, signatureInput: input, signature: `sig1=:${sig.toString("base64")}:` },
        jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), alg: "ES256", kid: "ec-kid" }] },
      }),
    ).toThrow(/offer_alg_rejected/);
  });

  it("refuses a real EdDSA offer signed now, at the alg check", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const input = ML.signature_input
      .replace('alg="ml-dsa-65"', 'alg="ed25519"')
      .replace('keyid="merchant-kid-1"', 'keyid="ed-kid"');
    const sig = nodeSign(null, signatureBase(ML, input), privateKey);
    expect(() =>
      verifyOrderOffer({
        ...ok,
        headers: { ...headers, signatureInput: input, signature: `sig1=:${sig.toString("base64")}:` },
        jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "ed-kid" }] },
      }),
    ).toThrow(/offer_alg_rejected/);
  });

  it.each(["OKP", "EC"] as const)(
    "refuses an ml-dsa-65 offer whose keyid resolves to a kty %s key",
    (kty) => {
      const { publicKey } =
        kty === "OKP" ? generateKeyPairSync("ed25519") : generateKeyPairSync("ec", { namedCurve: "P-256" });
      const classical = { ...publicKey.export({ format: "jwk" }), kid: "merchant-kid-1", use: "sig" };
      expect(() => verifyOrderOffer({ ...ok, jwks: { keys: [classical] } })).toThrow(
        new RegExp(`^offer_signature_invalid: key merchant-kid-1 is kty "${kty}"`),
      );
    },
  );

  it("refuses an AKP key with the RFC 9421 spelling or no alg, and one that carries priv", () => {
    expect(() => verifyOrderOffer({ ...ok, jwks: { keys: [{ ...ML.jwk, alg: "ml-dsa-65" }] } })).toThrow(
      /offer_alg_mismatch/,
    );
    const { alg: _alg, ...noAlg } = ML.jwk;
    expect(() => verifyOrderOffer({ ...ok, jwks: { keys: [noAlg] } })).toThrow(/offer_alg_mismatch/);
    expect(() =>
      verifyOrderOffer({ ...ok, jwks: { keys: [{ ...ML.jwk, priv: "A".repeat(43) }] } }),
    ).toThrow(/offer_signature_invalid/);
  });

  it("verifies against a JWKS that mixes an X25519 enc key (and other non-signing entries) with the AKP signing key", () => {
    // The AS JWKS carries an X25519 "use":"enc" entry for the audit
    // export; a merchant JWKS may hold more. Only the entry the keyid
    // resolves to decides, and enc entries are skipped even under the
    // same kid.
    const mixed = {
      keys: [
        x25519EncJwk("audit-export-1"),
        x25519EncJwk("merchant-kid-1"),
        { ...generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }), kid: "old-ed25519" },
        "not a key",
        null,
        ML.jwk,
      ],
    };
    expect(verifyOrderOffer({ ...ok, jwks: mixed }).keyId).toBe("merchant-kid-1");
    // With only the enc key under that kid there is no signing key.
    expect(() =>
      verifyOrderOffer({ ...ok, jwks: { keys: [x25519EncJwk("merchant-kid-1")] } }),
    ).toThrow(/offer_keyid_unknown/);
  });
});

// ---------------------------------------------------------------------------
// fetch + directory + the arguments handed to pay()
// ---------------------------------------------------------------------------

function directoryAndMerchantFetch(overrides: { registration?: Record<string, unknown>; body?: unknown } = {}) {
  const calls: string[] = [];
  const impl = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input.toString();
    calls.push(`${init?.method ?? "GET"} ${url} redirect=${String(init?.redirect)}`);
    if (url === ML.target_uri) {
      return new Response(JSON.stringify(overrides.body ?? ML.body), {
        status: 200,
        headers: {
          "content-type": ML.content_type,
          "signature-input": ML.signature_input,
          signature: ML.signature,
          "content-digest": ML.content_digest,
        },
      });
    }
    if (url.startsWith("https://discover.oid4pay.com/merchants?")) {
      return new Response(
        JSON.stringify({
          merchants: [
            {
              id: "m1",
              merchant_audience: "https://shop.example.com",
              jwks_url: "https://shop.example.com/.well-known/jwks.json",
              verification_status: "verified",
              payment_api_base: "https://shop.example.com/agent/store-1",
              ...overrides.registration,
            },
          ],
          total: 1,
          page: 1,
          page_size: 1,
        }),
        { status: 200 },
      );
    }
    if (url === "https://shop.example.com/.well-known/jwks.json") {
      // The served set mixes an X25519 enc key with the signing key.
      return new Response(JSON.stringify({ keys: [x25519EncJwk("enc-1"), ML.jwk] }), { status: 200 });
    }
    return new Response("nope", { status: 404 });
  }) as typeof fetch;
  return { impl, calls };
}

describe("fetchVerifiedOrderOffer / prepareOrderPayment", () => {
  it("fetches, verifies against the directory JWKS, and refuses redirects", async () => {
    const { impl, calls } = directoryAndMerchantFetch();
    const got = await fetchVerifiedOrderOffer({
      offerUrl: ML.target_uri,
      fetchImpl: impl,
      now: ML.now + 5,
    });
    expect(got.offer.total_minor).toBe(4995);
    expect(calls[0]).toContain("redirect=error");
    expect(calls.some((c) => c.includes("merchant_audience=https%3A%2F%2Fshop.example.com"))).toBe(true);
  });

  it("refuses a merchant that is not a verified directory registration", async () => {
    const { impl } = directoryAndMerchantFetch({ registration: { verification_status: "pending" } });
    await expect(
      fetchVerifiedOrderOffer({ offerUrl: ML.target_uri, fetchImpl: impl, now: ML.now + 5 }),
    ).rejects.toThrow(/merchant_not_in_directory/);
  });

  it("refuses when the URI hints differ from the signed offer", async () => {
    const { impl } = directoryAndMerchantFetch();
    const hints = parsePayUri(URI.replace("amount=4995", "amount=100"));
    await expect(
      prepareOrderPayment({
        offerUrl: ML.target_uri,
        redirectUri: "https://agent.example/cb",
        scope: "openid oid4ac:payment",
        expect: hints,
        fetchImpl: impl,
        now: ML.now + 5,
      }),
    ).rejects.toThrow(/offer_mismatch.*amount/);
  });

  it("builds the PAR entry from the SIGNED body: v1 type, digest, merchant, payment_api_base", async () => {
    const { impl } = directoryAndMerchantFetch();
    const { payArgs, fetched } = await prepareOrderPayment({
      offerUrl: ML.target_uri,
      redirectUri: "https://agent.example/cb",
      scope: "openid oid4ac:payment",
      expect: parsePayUri(URI),
      fetchImpl: impl,
      now: ML.now + 5,
    });
    const entry = payArgs.authorizationDetails[0]!;
    expect(entry["type"]).toBe("oid4ac_mandate_v1");
    expect(entry["amount_minor"]).toBe(4995);
    expect(entry["currency"]).toBe("EUR");
    expect(entry["merchant"]).toBe("https://shop.example.com");
    expect(entry["offer_digest"]).toBe(fetched.offerDigest);
    expect(payArgs.merchantResource).toBe("https://shop.example.com");
    expect(payArgs.paymentApiBase).toBe("https://shop.example.com/agent/store-1");
    expect(payArgs.offerId).toBe("ORD-1001");
    expect(payArgs.lineItems).toEqual([
      { sku: "MUG-1", qty: 2, unit_price_minor: 1500, currency: "EUR" },
      { sku: "TOTE-1", qty: 1, unit_price_minor: 1995, currency: "EUR" },
    ]);
  });

  it("needs a payment_api_base from the directory or the caller", async () => {
    const { impl } = directoryAndMerchantFetch({ registration: { payment_api_base: undefined } });
    const args = {
      offerUrl: ML.target_uri,
      redirectUri: "https://agent.example/cb",
      scope: "s",
      fetchImpl: impl,
      now: ML.now + 5,
    };
    await expect(prepareOrderPayment(args)).rejects.toThrow(/payment_api_unknown/);
    // With no directory entry the caller's base must be on the merchant's own origin.
    await expect(
      prepareOrderPayment({ ...args, paymentApiBase: "https://pay.example/base" }),
    ).rejects.toThrow(/payment_api_origin_mismatch/);
    const ok = await prepareOrderPayment({ ...args, paymentApiBase: "https://shop.example.com/base" });
    expect(ok.payArgs.paymentApiBase).toBe("https://shop.example.com/base");
  });
});
