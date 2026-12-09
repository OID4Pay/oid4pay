import { describe, expect, test } from "vitest";
import {
  type OfferSignatureHeaders,
  verifyOffer,
} from "../src/index.js";
import {
  DEFAULT_OFFER_BODY,
  buildSignedOffer,
  makeEd25519Key,
  makeMlDsaKey,
  makeP256Key,
  makeX25519EncJwk,
  type SignedOfferBundle,
} from "./fixtures.js";

function headersOf(bundle: SignedOfferBundle): OfferSignatureHeaders {
  return {
    signatureInput: bundle.signatureInput,
    signature: bundle.signature,
    contentDigest: bundle.contentDigest,
    contentType: bundle.contentType,
    method: bundle.method,
    targetUri: bundle.targetUri,
  };
}

// Every call pins the target URI the offer was signed for, as a caller
// that fetched it from that URL would; a test may override the pin.
function verifyPinned(
  body: unknown,
  headers: OfferSignatureHeaders,
  jwks: Parameters<typeof verifyOffer>[2],
  options: Parameters<typeof verifyOffer>[3] = {},
) {
  return verifyOffer(body, headers, jwks, { expectedTargetUri: headers.targetUri, ...options });
}

describe("verifyOffer", () => {
  test("a missing expectedTargetUri is refused with invalid_options before any key work", async () => {
    const merchantKey = await makeMlDsaKey();
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    const jwks = { keys: [merchantKey.publicJwk] };
    for (const options of [undefined, {}, { expectedTargetUri: "" }]) {
      await expect(
        verifyOffer(DEFAULT_OFFER_BODY, headersOf(bundle), jwks, options as never),
      ).rejects.toMatchObject({ name: "OfferVerifyError", code: "invalid_options" });
    }
    await expect(
      verifyOffer(DEFAULT_OFFER_BODY, headersOf(bundle), jwks, {} as never),
    ).rejects.toThrow(/expectedTargetUri/);
  });

  test("happy path: an ml-dsa-65 offer verifies against the AKP key its keyid names", async () => {
    const merchantKey = await makeMlDsaKey("merchant-test-kid");
    const jwks = { keys: [merchantKey.publicJwk] };
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    expect(bundle.signatureInput).toContain('alg="ml-dsa-65"');
    // sf-binary: padded standard base64 of the 3309 signature bytes.
    const blob = bundle.signature.slice("sig1=:".length, -1);
    expect(Buffer.from(blob, "base64").length).toBe(3309);
    const result = await verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), jwks);
    expect(result.keyid).toBe(merchantKey.kid);
    expect(result.alg).toBe("ml-dsa-65");
    expect(result.method).toBe("GET");
    expect(result.authority).toBe("shop.example.com");
  });

  test("a merchant JWKS that mixes an X25519 enc key and an Ed25519 key with the AKP signing key verifies", async () => {
    const merchantKey = await makeMlDsaKey("merchant-signing-kid");
    const encKey = await makeX25519EncJwk("merchant-enc-kid");
    const otherKey = await makeEd25519Key("merchant-legacy-kid");
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    const result = await verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), {
      keys: [encKey, otherKey.publicJwk, merchantKey.publicJwk],
    });
    expect(result.keyid).toBe("merchant-signing-kid");
  });

  test("a keyid that names only an enc key is not a signing key", async () => {
    const merchantKey = await makeMlDsaKey("shared-kid");
    const encKey = await makeX25519EncJwk("shared-kid");
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [encKey] }),
    ).rejects.toMatchObject({ code: "offer_keyid_unknown" });
    // The same kid on an enc key and on the AKP signing key: the enc key is passed over.
    const result = await verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), {
      keys: [encKey, merchantKey.publicJwk],
    });
    expect(result.alg).toBe("ml-dsa-65");
  });

  // -----------------------------------------------------------------------
  // ML-DSA-65 only. Offers signed with ed25519 or ecdsa-p256-sha256 are
  // refused at the algorithm gate, before the keyid is resolved, even
  // when the JWKS holds the matching classical key.
  // -----------------------------------------------------------------------
  test.each([
    ["ed25519", makeEd25519Key],
    ["ecdsa-p256-sha256", makeP256Key],
  ])("an offer signed with %s is refused at the alg gate", async (alg, makeClassical) => {
    const merchantKey = await makeClassical("merchant-classical-kid");
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    expect(bundle.alg).toBe(alg);
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [merchantKey.publicJwk] }),
    ).rejects.toMatchObject({ code: "offer_alg_rejected" });
    // The gate fires before key resolution: an empty JWKS gives the same code.
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [] }),
    ).rejects.toMatchObject({ code: "offer_alg_rejected" });
  });

  test.each([["hmac-sha256"], ["none"], ["rsa-pss-sha512"], ["ML-DSA-65"]])(
    "alg=%s rejected",
    async (alg) => {
      const merchantKey = await makeMlDsaKey();
      const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY, alg });
      await expect(
        verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [merchantKey.publicJwk] }),
      ).rejects.toMatchObject({ code: "offer_alg_rejected" });
    },
  );

  test.each([
    ["OKP", makeEd25519Key],
    ["EC", makeP256Key],
  ])("a keyid that resolves to a %s key is refused", async (_kty, makeClassical) => {
    const merchantKey = await makeMlDsaKey("rotated-kid");
    const stale = await makeClassical("rotated-kid");
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [stale.publicJwk] }),
    ).rejects.toMatchObject({
      code: "offer_alg_mismatch",
      message: expect.stringContaining("only AKP ML-DSA-65 keys"),
    });
  });

  test.each([["ml-dsa-65"], ["RS256"], [undefined]])(
    "an AKP JWK whose alg is %s is not used (the JWK says ML-DSA-65)",
    async (alg) => {
      const merchantKey = await makeMlDsaKey("spelling-kid");
      const jwk: Record<string, unknown> = { ...merchantKey.publicJwk, alg };
      if (alg === undefined) delete jwk["alg"];
      const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
      await expect(
        verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [jwk as never] }),
      ).rejects.toMatchObject({ code: "offer_alg_mismatch" });
    },
  );

  test("body tampered rejected", async () => {
    const merchantKey = await makeMlDsaKey();
    const jwks = { keys: [merchantKey.publicJwk] };
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    const tampered = { ...DEFAULT_OFFER_BODY, price: "999.99" };
    await expect(verifyPinned(tampered, headersOf(bundle), jwks)).rejects.toMatchObject({
      code: "offer_body_digest_mismatch",
    });
  });

  test("expired signature rejected", async () => {
    const merchantKey = await makeMlDsaKey();
    const jwks = { keys: [merchantKey.publicJwk] };
    const now = Math.floor(Date.now() / 1000);
    const bundle = buildSignedOffer({
      key: merchantKey,
      body: DEFAULT_OFFER_BODY,
      created: now - 600,
      expires: now - 300,
    });
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), jwks),
    ).rejects.toMatchObject({ code: "offer_signature_expired" });
  });

  test("unknown keyid rejected", async () => {
    const merchantKey = await makeMlDsaKey("known-kid");
    const foreignKey = await makeMlDsaKey("foreign-kid");
    const jwks = { keys: [merchantKey.publicJwk] };
    const bundle = buildSignedOffer({ key: foreignKey, body: DEFAULT_OFFER_BODY });
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), jwks),
    ).rejects.toMatchObject({ code: "offer_keyid_unknown" });
  });

  test("signed by another ML-DSA-65 key under the same kid rejected", async () => {
    const merchantKey = await makeMlDsaKey("same-kid");
    const impostor = await makeMlDsaKey("same-kid");
    const bundle = buildSignedOffer({ key: impostor, body: DEFAULT_OFFER_BODY });
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), { keys: [merchantKey.publicJwk] }),
    ).rejects.toMatchObject({ code: "offer_signature_invalid" });
  });

  // -----------------------------------------------------------------------
  // URL pinning. A mismatch between the caller's expectedTargetUri and
  // the signature header MUST raise offer_target_uri_mismatch.
  // -----------------------------------------------------------------------
  test("expected target URI pin enforced", async () => {
    const merchantKey = await makeMlDsaKey();
    const jwks = { keys: [merchantKey.publicJwk] };
    const bundle = buildSignedOffer({
      key: merchantKey,
      body: DEFAULT_OFFER_BODY,
      targetUri: "https://shop.example.com/oid4ac/offer/demo-tote",
    });
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, headersOf(bundle), jwks, {
        expectedTargetUri: "https://shop.example.com/oid4ac/offer/DIFFERENT",
      }),
    ).rejects.toMatchObject({ code: "offer_target_uri_mismatch" });
  });

  // -----------------------------------------------------------------------
  // Signature byte tamper. Flipping a single signature byte MUST raise
  // offer_signature_invalid.
  // -----------------------------------------------------------------------
  test("flipped signature byte rejected with offer_signature_invalid", async () => {
    const merchantKey = await makeMlDsaKey();
    const jwks = { keys: [merchantKey.publicJwk] };
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    const sig = bundle.signature;
    const eqIdx = sig.indexOf("=:");
    const label = sig.slice(0, eqIdx);
    const blob = sig.slice(eqIdx + 2, -1);
    const swap = blob[0] !== "A" ? "A" : "B";
    const tampered = `${label}=:${swap}${blob.slice(1)}:`;
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, { ...headersOf(bundle), signature: tampered }, jwks),
    ).rejects.toMatchObject({ code: "offer_signature_invalid" });
  });

  test("a truncated signature rejected with offer_signature_invalid", async () => {
    const merchantKey = await makeMlDsaKey();
    const jwks = { keys: [merchantKey.publicJwk] };
    const bundle = buildSignedOffer({ key: merchantKey, body: DEFAULT_OFFER_BODY });
    const short = `sig1=:${Buffer.alloc(64).toString("base64")}:`;
    await expect(
      verifyPinned(DEFAULT_OFFER_BODY, { ...headersOf(bundle), signature: short }, jwks),
    ).rejects.toMatchObject({ code: "offer_signature_invalid" });
  });
});
