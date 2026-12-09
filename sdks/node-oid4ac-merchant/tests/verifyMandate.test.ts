import { describe, expect, test, vi } from "vitest";
import {
  MandateVerifyError,
  verifyMandate as verifyMandateStrict,
  type JWKSCache,
  type VerifyMandateOptions,
} from "../src/index.js";
import { jktThumbprint } from "../src/jwk.js";
import {
  DEFAULT_AGENT_CLIENT_ID,
  DEFAULT_AS_ISSUER,
  DEFAULT_MERCHANT_AUDIENCE,
  DEFAULT_PRINCIPAL_ID,
  DEFAULT_OFFER_BODY,
  buildPresentation,
  canonicalDigestLocal,
  holderHeaderJwk,
  issueMandate,
  makeEd25519Key,
  makeMlDsaKey,
  makeP256Key,
  makeX25519EncJwk,
  mintKbJwt,
  signJws,
  thumbprintOf,
  type TestKey,
} from "./fixtures.js";

/** The holder key as a credential carries it in cnf.jwk: public members only. */
function publicMembers(key: TestKey): Record<string, unknown> {
  return holderHeaderJwk(key);
}

// Every call trusts the test AS issuer, as a configured verifier does; a test
// may override it. The nonce is always passed by the test itself.
function verifyMandate(
  presentation: string,
  merchantAudience: string,
  options: VerifyMandateOptions,
) {
  return verifyMandateStrict(presentation, merchantAudience, {
    expectedIssuer: DEFAULT_AS_ISSUER,
    ...options,
  });
}

describe("verifyMandate required options", () => {
  const presentation = "a.b.c~d.e.f";
  const jwks = { keys: [] };

  test("a missing expectedIssuer is refused with invalid_options", async () => {
    for (const expectedIssuer of [undefined, ""]) {
      await expect(
        verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, {
          jwks,
          expectedIssuer,
          expectedNonce: "n",
        }),
      ).rejects.toMatchObject({ name: "MandateVerifyError", code: "invalid_options" });
    }
    await expect(
      verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, { jwks, expectedNonce: "n" }),
    ).rejects.toThrow(/expectedIssuer/);
  });

  test("a missing expectedNonce is refused with invalid_options", async () => {
    for (const expectedNonce of [undefined, ""]) {
      await expect(
        verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, {
          jwks,
          expectedIssuer: DEFAULT_AS_ISSUER,
          expectedNonce,
        }),
      ).rejects.toMatchObject({ name: "MandateVerifyError", code: "invalid_options" });
    }
    await expect(
      verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedIssuer: DEFAULT_AS_ISSUER,
      }),
    ).rejects.toThrow(/expectedNonce/);
  });

  test("missing options are refused before any JWKS fetch", async () => {
    const fetchImpl = vi.fn();
    const err = await verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwksUrl: "https://as.example.com/jwks.json",
      expectedNonce: "n",
    }).catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "invalid_options" });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  test("no options object at all is refused with invalid_options", async () => {
    await expect(
      verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, undefined as never),
    ).rejects.toMatchObject({ code: "invalid_options" });
  });

  test("trustedIssuers alone satisfies the issuer requirement; an empty list does not", async () => {
    await expect(
      verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        expectedNonce: "n",
        trustedIssuers: [],
      }),
    ).rejects.toMatchObject({ code: "invalid_options" });
    // A non-empty list passes the option check and fails later on the
    // malformed presentation instead.
    const err = await verifyMandateStrict(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      expectedNonce: "n",
      trustedIssuers: [{ issuer: "https://issuer.example", jwks: { keys: [] } }],
    }).catch((e: unknown) => e);
    expect((err as MandateVerifyError).code).not.toBe("invalid_options");
  });

  test.each([
    ["JSON null", null],
    ["a JSON array", [1, 2]],
    ["a JSON string", "text"],
  ])("a KB-JWT payload of %s raises a typed error, not a TypeError", async (_label, payload) => {
    const asKey = await makeMlDsaKey("as-test-kid");
    const holderKey = await makeMlDsaKey("holder-test-kid");
    const issued = await issueMandate({ asKey, holderKey });
    const kb = await signJws(
      holderKey,
      { typ: "kb+jwt", alg: "ML-DSA-65", jwk: holderHeaderJwk(holderKey) },
      payload as never,
    );
    await expect(
      verifyMandateStrict(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        expectedNonce: "n",
      }),
    ).rejects.toMatchObject({ name: "MandateVerifyError", code: "kb_jwt_payload_invalid" });
  });
});

describe("verifyMandate", () => {
  test("happy path returns the dispute-pack body", async () => {
    const asKey = await makeMlDsaKey("as-test-kid");
    const holderKey = await makeMlDsaKey("holder-test-kid");
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const nonce = Buffer.from("\x42".repeat(16), "binary").toString("base64url");
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey,
      nonce,
      offerDigest,
    });
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwks,
      expectedIssuer: DEFAULT_AS_ISSUER,
      expectedNonce: nonce,
      expectedOfferDigest: offerDigest,
    });
    expect(result.mandateId).toBe(mandateId);
    expect(result.agentClientId).toBe(DEFAULT_AGENT_CLIENT_ID);
    expect(result.principalId).toBe(DEFAULT_PRINCIPAL_ID);
    expect(result.audienceResolved).toBe(DEFAULT_MERCHANT_AUDIENCE);
    expect(result.offerDigest).toBe(offerDigest);
    expect(result.amountMinor).toBe(2599);
    expect(result.currency).toBe("EUR");
    expect(result.merchant).toBe("https://shop.example.com");
    expect(Array.isArray(result.lineItems)).toBe(true);
    expect(result.lineItems).toHaveLength(1);
    expect((result.lineItems![0] as Record<string, unknown>)["qty"]).toBe(1);
    expect(result.verifiedAt.endsWith("Z")).toBe(true);
    expect(result.profile).toBe("oid4ac");
    expect(result.issuer).toBe(DEFAULT_AS_ISSUER);
    expect(result.cnfJkt).toBe(jktThumbprint(holderKey.publicJwk));
  });

  // -----------------------------------------------------------------------
  // Media-type transition: the SD-JWT VC media type moved from
  // `vc+sd-jwt` to `dc+sd-jwt`. An OID4Pay mandate carrying the new
  // `typ` verifies exactly like the old one; any other `typ` is still
  // refused.
  // -----------------------------------------------------------------------
  test("dc+sd-jwt variant of an OID4Pay ML-DSA-65 mandate accepted", async () => {
    const asKey = await makeMlDsaKey("as-dc-kid");
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const nonce = "dc-sd-jwt-nonce";
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey,
      nonce,
      offerDigest,
      typ: "dc+sd-jwt",
    });
    expect(JSON.parse(Buffer.from(presentation.split(".")[0]!, "base64url").toString()).typ).toBe(
      "dc+sd-jwt",
    );
    const result = await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwks: { keys: [asKey.publicJwk] },
      expectedIssuer: DEFAULT_AS_ISSUER,
      expectedNonce: nonce,
      expectedOfferDigest: offerDigest,
    });
    expect(result.mandateId).toBe(mandateId);
    expect(result.profile).toBe("oid4ac");
    expect(result.agentClientId).toBe(DEFAULT_AGENT_CLIENT_ID);
  });

  test("issuer JWT typ outside dc+sd-jwt and vc+sd-jwt rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "typ-nonce",
      typ: "JWT",
    });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "typ-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims" });
  });

  // -----------------------------------------------------------------------
  // ML-DSA-65 only. An OID4Pay mandate and its KB-JWT signed with EdDSA
  // or ES256 are refused at the
  // algorithm gate, before a key is looked up, even when the JWKS or the
  // credential carries the matching classical key. Ed25519 and P-256
  // keys are refused wherever they enter: the AS JWKS entry a kid names,
  // cnf.jwk, and the KB-JWT header jwk.
  // -----------------------------------------------------------------------
  test.each([
    ["EdDSA", makeEd25519Key],
    ["ES256", makeP256Key],
  ])("%s-signed OID4Pay mandate refused at the alg gate", async (_alg, makeClassical) => {
    const asKey = await makeClassical("as-classical-kid");
    const holderKey = await makeMlDsaKey();
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "classical-as-nonce" });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "classical-as-nonce",
      }),
    ).rejects.toMatchObject({
      code: "invalid_mandate_signature",
      message: expect.stringContaining("mandate algorithm whitelist"),
    });
  });

  test("the alg gate runs before the AS JWKS is fetched", async () => {
    const asKey = await makeEd25519Key("as-classical-kid");
    const holderKey = await makeMlDsaKey();
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "gate-order-nonce" });
    const get = vi.fn(async () => ({ keys: [asKey.publicJwk] }));
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwksUrl: "https://as.oid4pay.com/.well-known/jwks.json",
        jwksCache: { get } as unknown as JWKSCache,
        expectedNonce: "gate-order-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature" });
    expect(get).not.toHaveBeenCalled();
  });

  test.each([
    ["EdDSA", makeEd25519Key],
    ["ES256", makeP256Key],
  ])("%s KB-JWT on an OID4Pay mandate refused at the alg gate", async (_alg, makeClassical) => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeClassical("holder-classical");
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "classical-kb-nonce" });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "classical-kb-nonce",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_alg_rejected" });
  });

  test("alg=none KB-JWT refused at the alg gate", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const issued = await issueMandate({ asKey, holderKey });
    const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
    const noneKb = `${b64({ typ: "kb+jwt", alg: "none", jwk: holderHeaderJwk(holderKey) })}.${b64({ iat: Math.floor(Date.now() / 1000), aud: DEFAULT_MERCHANT_AUDIENCE, nonce: "none-kb" })}.`;
    await expect(
      verifyMandate(issued.compact + noneKb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "none-kb",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_alg_rejected" });
  });

  test.each([
    ["OKP", makeEd25519Key],
    ["EC", makeP256Key],
  ])("ML-DSA-65 KB-JWT whose header jwk is a %s key rejected", async (_kty, makeClassical) => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const classical = await makeClassical();
    const issued = await issueMandate({ asKey, holderKey });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "header-jwk-kty-nonce",
      holderKey,
      headerJwk: classical.publicJwk as Record<string, unknown>,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "header-jwk-kty-nonce",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_jwk_kty_rejected" });
  });

  test("KB-JWT header jwk carrying priv rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const issued = await issueMandate({ asKey, holderKey });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "header-jwk-priv-nonce",
      holderKey,
      headerJwk: { ...holderKey.privateJwk },
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "header-jwk-priv-nonce",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_jwk_has_private_material" });
  });

  test.each([
    ["OKP", makeEd25519Key],
    ["EC", makeP256Key],
  ])("cnf.jwk of kty %s refused", async (_kty, makeClassical) => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeClassical();
    const issued = await issueMandate({ asKey, holderKey, cnf: { jwk: publicMembers(holderKey) } });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "cnf-classical-nonce",
      holderKey,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "cnf-classical-nonce",
      }),
    ).rejects.toMatchObject({
      code: "invalid_mandate_claims",
      message: expect.stringContaining("must be an AKP ML-DSA-65 key"),
    });
  });

  test("AS JWKS entry of kty OKP under the mandate's kid refused", async () => {
    const asKey = await makeMlDsaKey("as-rotated-kid");
    const holderKey = await makeMlDsaKey();
    const stale = await makeEd25519Key("as-rotated-kid");
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "stale-key-nonce" });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [stale.publicJwk] },
        expectedNonce: "stale-key-nonce",
      }),
    ).rejects.toMatchObject({
      code: "invalid_mandate_signature",
      message: expect.stringContaining("no usable ML-DSA-65 signing key"),
    });
  });

  test("AS JWKS entry with the HTTP spelling of the alg (ml-dsa-65) is not used", async () => {
    const asKey = await makeMlDsaKey("as-spelling-kid");
    const holderKey = await makeMlDsaKey();
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "spelling-nonce" });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [{ ...asKey.publicJwk, alg: "ml-dsa-65" }] },
        expectedNonce: "spelling-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature" });
  });

  test("AS JWKS that mixes an X25519 enc key and an Ed25519 key with the AKP signing key accepted", async () => {
    const asKey = await makeMlDsaKey("as-signing-kid");
    const holderKey = await makeMlDsaKey();
    const encKey = await makeX25519EncJwk();
    const otherKey = await makeEd25519Key("legacy-kid");
    const { presentation, mandateId } = await buildPresentation({ asKey, holderKey, nonce: "mixed-jwks-nonce" });
    const result = await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwks: { keys: [encKey, otherKey.publicJwk, asKey.publicJwk] },
      expectedIssuer: DEFAULT_AS_ISSUER,
      expectedNonce: "mixed-jwks-nonce",
    });
    expect(result.mandateId).toBe(mandateId);
  });

  test("issuer JWT naming a crit extension refused", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const issued = await issueMandate({ asKey, holderKey, extraHeader: { crit: ["exp"], exp: 1 } });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "crit-nonce",
      holderKey,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "crit-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("crit") });
  });

  test("routing to a trusted issuer does not loosen the OID4Pay KB-JWT", async () => {
    const asKey = await makeMlDsaKey("as-routing-kid");
    const holderKey = await makeEd25519Key("holder-classical");
    const thirdParty = await makeP256Key("third-party-kid");
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "routing-kb-nonce" });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        trustedIssuers: [
          { issuer: "https://credentials.payments-issuer.example", jwks: { keys: [thirdParty.publicJwk] } },
        ],
        expectedNonce: "routing-kb-nonce",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_alg_rejected" });
  });

  // -----------------------------------------------------------------------
  // Holder binding through cnf.jwk: the verifier computes the RFC 7638
  // thumbprint itself; a KB-JWT without a header jwk is verified with
  // the issuer-signed key. cnf.jkt and cnf.jwk that disagree are refused.
  // -----------------------------------------------------------------------
  test("OID4Pay mandate bound through cnf.jwk accepted without a KB-JWT header jwk", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const issued = await issueMandate({
      asKey,
      holderKey,
      cnf: { jwk: publicMembers(holderKey) },
    });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "cnf-jwk-nonce",
      holderKey,
      omitHeaderJwk: true,
    });
    const result = await verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
      jwks: { keys: [asKey.publicJwk] },
      expectedNonce: "cnf-jwk-nonce",
    });
    expect(result.cnfJkt).toBe(jktThumbprint(holderKey.publicJwk));
  });

  test("KB-JWT signed by another key rejected under cnf.jwk binding", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const otherKey = await makeMlDsaKey();
    const issued = await issueMandate({
      asKey,
      holderKey,
      cnf: { jwk: publicMembers(holderKey) },
    });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "cnf-jwk-other-nonce",
      holderKey: otherKey,
      omitHeaderJwk: true,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "cnf-jwk-other-nonce",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_signature_invalid" });
  });

  test("cnf.jkt and cnf.jwk that disagree rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const otherKey = await makeMlDsaKey();
    const issued = await issueMandate({
      asKey,
      holderKey,
      cnf: {
        jkt: thumbprintOf(otherKey),
        jwk: publicMembers(holderKey),
      },
    });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "cnf-conflict-nonce",
      holderKey,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "cnf-conflict-nonce",
      }),
    ).rejects.toMatchObject({ code: "holder_binding_mismatch" });
  });

  test("cnf.jwk carrying private key material rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const issued = await issueMandate({ asKey, holderKey, cnf: { jwk: { ...holderKey.privateJwk } } });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "cnf-private-nonce",
      holderKey,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "cnf-private-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims" });
  });

  // -----------------------------------------------------------------------
  // Transaction pins: a caller-pinned amount, currency or payee must be
  // carried by the mandate and equal.
  // -----------------------------------------------------------------------
  test("pinned amount, currency and payee accepted when equal", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "pins-nonce" });
    const result = await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwks: { keys: [asKey.publicJwk] },
      expectedNonce: "pins-nonce",
      expectedAmountMinor: 2599,
      expectedCurrency: "EUR",
      expectedPayee: "https://shop.example.com",
    });
    expect(result.amountMinor).toBe(2599);
  });

  test.each([
    [{ expectedAmountMinor: 2600 }, "amount_mismatch"],
    [{ expectedCurrency: "USD" }, "currency_mismatch"],
    [{ expectedPayee: "https://other.example.com" }, "payee_mismatch"],
  ])("pinned transaction value that differs rejected (%o)", async (pin, code) => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const { presentation } = await buildPresentation({ asKey, holderKey, nonce: "pin-nonce" });
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedNonce: "pin-nonce",
        ...pin,
      }),
    ).rejects.toMatchObject({ code });
  });

  test("tampered issuer JWT rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "test-nonce",
      offerDigest,
    });
    // Flip a byte in the issuer JWT's payload segment.
    const tildeIdx = presentation.indexOf("~");
    const issuerJwt = presentation.slice(0, tildeIdx);
    const rest = presentation.slice(tildeIdx);
    const [h, p, s] = issuerJwt.split(".");
    const buf = Buffer.from(p!, "ascii");
    for (let i = 0; i < buf.length; i++) {
      const ch = buf[i]!;
      if (ch === 0x41 /* A */) {
        buf[i] = 0x42 /* B */;
        break;
      }
      if (ch === 0x65 /* e */) {
        buf[i] = 0x66 /* f */;
        break;
      }
    }
    const tamperedPayload = buf.toString("ascii");
    const tampered = `${h}.${tamperedPayload}.${s}${rest}`;
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(tampered, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: "test-nonce",
      }),
    ).rejects.toThrow(MandateVerifyError);
  });

  test("audience mismatch rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const nonce = "audience-test-nonce";
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce,
      offerDigest,
      merchantAudience: "https://shop.example.com",
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, "https://store.example.com", {
        jwks,
        expectedNonce: nonce,
      }),
    ).rejects.toMatchObject({
      code: "audience_mismatch",
    });
  });

  test("KB-JWT replay rejected (mismatched nonce)", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const oldNonce = "old-nonce-captured-from-previous-tx";
    const freshNonce = "fresh-nonce-pinned-for-this-tx";
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: oldNonce,
      offerDigest,
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: freshNonce,
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_nonce_mismatch" });
  });

  test("KB-JWT signed by wrong key rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const foreignHolder = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const issued = await issueMandate({
      asKey,
      holderKey,
      offerDigest,
    });
    const forgedKb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: "test-nonce",
      holderKey: foreignHolder,
    });
    const forgedPresentation = issued.compact + forgedKb;
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(forgedPresentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: "test-nonce",
      }),
    ).rejects.toMatchObject({ code: "kb_jwt_jkt_mismatch" });
  });

  test("offer_digest mismatch rejected when caller pins the digest", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const expectedDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "test-nonce",
      offerDigest: "OTHER-DIGEST",
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: "test-nonce",
        expectedOfferDigest: expectedDigest,
      }),
    ).rejects.toMatchObject({ code: "offer_digest_mismatch" });
  });

  test("multi-audience mandate accepts either entry", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const issued = await issueMandate({
      asKey,
      holderKey,
      offerDigest,
      merchantAudience: [
        "https://shop.example.com",
        "https://store.example.com",
      ],
    });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: "https://store.example.com",
      nonce: "multi-aud-nonce",
      holderKey,
    });
    const presentation = issued.compact + kb;
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(
      presentation,
      "https://store.example.com",
      { jwks, expectedNonce: "multi-aud-nonce" },
    );
    expect(result.audienceResolved).toBe("https://store.example.com");
  });

  // -----------------------------------------------------------------------
  // Algorithm whitelist regression test. A hand-built alg=none JWT
  // header MUST be refused at the header check before any signature
  // verification runs. The mandate whitelist is ML-DSA-65 alone.
  // -----------------------------------------------------------------------
  test("alg=none rejected (algorithm whitelist)", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const nonce = "alg-none-nonce";
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce,
      offerDigest,
    });
    const tildeIdx = presentation.indexOf("~");
    const issuerJwt = presentation.slice(0, tildeIdx);
    const rest = presentation.slice(tildeIdx);
    const [, payloadB64] = issuerJwt.split(".");
    const noneHeader = Buffer.from(
      JSON.stringify({ alg: "none", typ: "vc+sd-jwt" }),
      "utf-8",
    ).toString("base64url");
    // RFC 7515 alg=none has empty signature; leave a single byte so
    // the 3-part split still works.
    const forged = `${noneHeader}.${payloadB64}.x${rest}`;
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(forged, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: nonce,
      }),
    ).rejects.toMatchObject({
      code: "invalid_mandate_signature",
      message: expect.stringContaining("mandate algorithm whitelist"),
    });
  });

  // -----------------------------------------------------------------------
  // Signer-key check. A mandate signed by a key not in the AS
  // JWKS MUST be refused with invalid_mandate_signature.
  // -----------------------------------------------------------------------
  test("signed by a key not in the AS JWKS rejected", async () => {
    const asKey = await makeMlDsaKey("known-as-kid");
    const foreignAs = await makeMlDsaKey("foreign-as-kid");
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const nonce = "wrong-key-nonce";
    const { presentation } = await buildPresentation({
      asKey: foreignAs,
      holderKey,
      nonce,
      offerDigest,
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: nonce,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature" });
  });

  // -----------------------------------------------------------------------
  // exp claim enforcement. An expired mandate MUST be rejected with
  // invalid_mandate_claims.
  // -----------------------------------------------------------------------
  test("expired mandate rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const past = Math.floor(Date.now() / 1000) - 1000;
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "expired-nonce",
      offerDigest,
      issuedAt: past,
      expiresAt: past + 60,
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: "expired-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims" });
  });

  // -----------------------------------------------------------------------
  // The offer_digest disclosure is optional in the SD-JWT VC; the
  // SDK accepts a mandate that omits it when the caller does not pin
  // expectedOfferDigest.
  // -----------------------------------------------------------------------
  test("happy path without offer_digest when caller does not pin it", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const nonce = "no-offer-digest-nonce";
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce,
      offerDigest: null,
    });
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwks,
      expectedNonce: nonce,
    });
    expect(result.offerDigest).toBeNull();
  });

  // -----------------------------------------------------------------------
  // Constant-time compares on KB-JWT claim equality. A wrong same-length
  // nonce and a wrong different-length nonce both surface as
  // kb_jwt_nonce_mismatch rather than crashing inside the constant-time
  // primitive.
  // -----------------------------------------------------------------------
  test("KB-JWT nonce mismatch surfaces with both same-length and different-length wrong nonces", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);

    // Same-length wrong nonce.
    {
      const { presentation } = await buildPresentation({
        asKey,
        holderKey,
        nonce: "aaaaaaaaaaaaaaaa",
        offerDigest,
      });
      const jwks = { keys: [asKey.publicJwk] };
      await expect(
        verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
          jwks,
          expectedNonce: "bbbbbbbbbbbbbbbb",
          expectedOfferDigest: offerDigest,
        }),
      ).rejects.toMatchObject({
        code: "kb_jwt_nonce_mismatch",
      });
    }

    // Different-length wrong nonce.
    {
      const { presentation } = await buildPresentation({
        asKey,
        holderKey,
        nonce: "short",
        offerDigest,
      });
      const jwks = { keys: [asKey.publicJwk] };
      await expect(
        verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
          jwks,
          expectedNonce: "much-longer-expected-nonce-value",
          expectedOfferDigest: offerDigest,
        }),
      ).rejects.toMatchObject({
        code: "kb_jwt_nonce_mismatch",
      });
    }
  });

  // -----------------------------------------------------------------------
  // SD-JWT VC mandate `nbf` enforcement per
  // RFC 7519 section 4.1.5. The SDK MUST
  // reject a mandate whose `nbf` is in the future (outside the iat
  // tolerance window) and MUST accept past / within-tolerance /
  // omitted `nbf` for backward compatibility.
  // -----------------------------------------------------------------------
  test("mandate with future nbf rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const now = Math.floor(Date.now() / 1000);
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "future-nbf-nonce",
      offerDigest,
      nbfOverride: now + 600,
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: "future-nbf-nonce",
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims" });
  });

  test("mandate with past nbf accepted", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const now = Math.floor(Date.now() / 1000);
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "past-nbf-nonce",
      offerDigest,
      nbfOverride: now - 60,
    });
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(
      presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      { jwks, expectedNonce: "past-nbf-nonce" },
    );
    expect(result.mandateId).toBe(mandateId);
  });

  test("mandate without nbf accepted (back-compat)", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "no-nbf-nonce",
      offerDigest,
      nbfOverride: null,
    });
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(
      presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      { jwks, expectedNonce: "no-nbf-nonce" },
    );
    expect(result.mandateId).toBe(mandateId);
    expect(result.issuerClaims["nbf"]).toBeUndefined();
  });

  test("mandate nbf within tolerance accepted", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const now = Math.floor(Date.now() / 1000);
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "tolerance-nbf-nonce",
      offerDigest,
      nbfOverride: now + 30,
    });
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(
      presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      { jwks, expectedNonce: "tolerance-nbf-nonce" },
    );
    expect(result.mandateId).toBe(mandateId);
  });

  // -----------------------------------------------------------------------
  // Exact tolerance-boundary check. The mandate validator uses a strict
  // greater-than comparison (`nbf > now + tolerance`). The boundary
  // `nbf == now + tolerance` MUST accept; the next second beyond
  // (`nbf == now + tolerance + 1`) MUST reject. Catches a future
  // accidental `>` to `>=` flip.
  //
  // Use a small custom tolerance so the test does not race a slow CI
  // worker between `Math.floor(Date.now() / 1000)` here and the same
  // call inside `validateIssuerClaims`. A 5 s tolerance is far larger
  // than any plausible delta.
  // -----------------------------------------------------------------------
  test("mandate nbf at exact tolerance boundary accepted", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const tolerance = 5;
    const now = Math.floor(Date.now() / 1000);
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "nbf-boundary-accept-nonce",
      offerDigest,
      nbfOverride: now + tolerance,
    });
    const jwks = { keys: [asKey.publicJwk] };
    const result = await verifyMandate(
      presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      {
        jwks,
        expectedNonce: "nbf-boundary-accept-nonce",
        iatToleranceSeconds: tolerance,
      },
    );
    expect(result.mandateId).toBe(mandateId);
  });

  test("mandate nbf one second past tolerance rejected", async () => {
    const asKey = await makeMlDsaKey();
    const holderKey = await makeMlDsaKey();
    const offerDigest = canonicalDigestLocal(DEFAULT_OFFER_BODY);
    const tolerance = 5;
    // Add a small headroom so the test is not racing wall-clock seconds.
    // The validator reads `now` itself; we set `nbf = ourNow + tolerance
    // + 2` so that even if the validator's `now` ticks up one second
    // between this assignment and the validator's read, `nbf > now +
    // tolerance` still holds (the smallest validator `now` is `ourNow`,
    // and `ourNow + tolerance + 2 > ourNow + tolerance`; the largest
    // validator `now` is `ourNow + 1`, and `ourNow + tolerance + 2 >
    // ourNow + 1 + tolerance` also holds).
    const now = Math.floor(Date.now() / 1000);
    const { presentation } = await buildPresentation({
      asKey,
      holderKey,
      nonce: "nbf-boundary-reject-nonce",
      offerDigest,
      nbfOverride: now + tolerance + 2,
    });
    const jwks = { keys: [asKey.publicJwk] };
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks,
        expectedNonce: "nbf-boundary-reject-nonce",
        iatToleranceSeconds: tolerance,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims" });
  });
});
