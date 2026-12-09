// test_mandate_kb_jwt_round_trip: mint a KB-JWT, verify it round-trips
// against a stub merchant.
//
// Verifies:
//   - buildSdJwtPresentation produces `<mandate>~<kb_jwt>` (no
//     disclosures in v0).
//   - splitSdJwtPresentation parses it correctly.
//   - the KB-JWT is ML-DSA-65 with header {typ, alg, jwk} and jwk the
//     holder's public AKP key {kty, alg, pub}.
//   - verifyKbJwtRoundTrip accepts a KB-JWT minted against the
//     correct audience + agent key, and rejects one signed with a
//     different key.
//   - every classical input is refused: EdDSA, ES256 and
//     RS256 KB-JWTs and alg=none at the alg gate, an OKP or EC header
//     jwk or cnf key at the key check.

import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  dpopHeaderJwk,
  generateMlDsaKey,
  publicJwkOnly,
  signingKeyPair,
  type StoredKey,
} from "../src/lib/jwk.js";
import {
  buildKbJwt,
  buildSdJwtPresentation,
  compactWithoutKb,
  decodeMandateClaims,
  splitSdJwtPresentation,
  verifyKbJwtRoundTrip,
} from "../src/lib/kbJwt.js";
import { signCompact, signJwt } from "../src/lib/mldsa.js";
import {
  classicalJwt,
  classicalKey,
  classicalPublicJwk,
  decodeProtectedHeader,
  noneJwt,
} from "./classical.js";

function buildStubMandate(
  asKey: StoredKey,
  agentKey: StoredKey,
  audience: string,
  jtiSalt: string = "",
): string {
  return signJwt(
    { typ: "vc+sd-jwt", alg: "ML-DSA-65", kid: asKey.kid },
    {
      iss: "https://as.oid4pay.com",
      sub: "principal-001",
      aud: audience,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 3600,
      vct: "https://schema.oid4pay.com/oid4ac/mandate/v1",
      cnf: { jkt: agentKey.kid },
      oid4ac_version: "1.0",
      jti: `mandate-${jtiSalt}-${Math.random()}`,
    },
    signingKeyPair(asKey).secretKey,
  );
}

// The KB-JWT claims the presentation of `mandate` would carry.
function kbClaims(mandate: string, aud: string, nonce: string): Record<string, unknown> {
  return {
    iat: Math.floor(Date.now() / 1000),
    aud,
    nonce,
    sd_hash: createHash("sha256")
      .update(compactWithoutKb(mandate), "utf-8")
      .digest("base64url"),
  };
}

// A KB-JWT signed with ML-DSA-65 by `signer`, carrying `headerJwk`.
function mlDsaKbJwt(
  signer: StoredKey,
  headerJwk: unknown,
  claims: Record<string, unknown>,
): string {
  return signCompact(
    { typ: "kb+jwt", alg: "ML-DSA-65", jwk: headerJwk },
    Buffer.from(JSON.stringify(claims), "utf-8"),
    signingKeyPair(signer).secretKey,
  );
}

describe("test_mandate_kb_jwt_round_trip", () => {
  it("KB-JWT mints, presents, and verifies against the agent key", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const audience = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, audience);
    const presentation = await buildSdJwtPresentation({
      audience,
      mandateJwt: mandate,
      key: agentKey,
      nonce: "merchant-nonce-1",
    });
    expect(presentation.includes("~")).toBe(true);
    const parts = splitSdJwtPresentation(presentation);
    expect(parts.mandateJwt).toBe(mandate);
    expect(parts.disclosures.length).toBe(0);
    const kbHeader = decodeProtectedHeader(parts.kbJwt);
    expect(kbHeader.typ).toBe("kb+jwt");
    expect(kbHeader.alg).toBe("ML-DSA-65");
    // Header bytes: members in the order typ, alg, jwk; the jwk is the
    // public {kty, alg, pub} only.
    const pub = publicJwkOnly(agentKey).pub;
    expect(Buffer.from(parts.kbJwt.split(".")[0]!, "base64url").toString("utf-8")).toBe(
      `{"typ":"kb+jwt","alg":"ML-DSA-65","jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"${pub}"}}`,
    );

    const result = await verifyKbJwtRoundTrip({
      presentation,
      expectedAudience: audience,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(true);
    expect(result.kbPayload?.aud).toBe(audience);
    expect(result.kbPayload?.nonce).toBe("merchant-nonce-1");

    // decodeMandateClaims extracts the inner mandate payload.
    const claims = decodeMandateClaims(presentation);
    expect(claims.iss).toBe("https://as.oid4pay.com");
    expect(claims.sub).toBe("principal-001");
    expect((claims.cnf as Record<string, string>).jkt).toBe(agentKey.kid);
  });

  it("rejects a KB-JWT signed with a different key", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const wrongKey = await generateMlDsaKey();
    const audience = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, audience);
    // Build the KB-JWT against `wrongKey`.
    const kbJwt = await buildKbJwt({
      audience,
      sdJwtVc: compactWithoutKb(mandate),
      key: wrongKey,
    });
    const presentation = `${mandate}~${kbJwt}`;
    const result = await verifyKbJwtRoundTrip({
      presentation,
      expectedAudience: audience,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(false);
  });

  it("rejects a KB-JWT whose sd_hash does not match the mandate", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const audience = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, audience, "first");
    const otherMandate = buildStubMandate(asKey, agentKey, audience, "second");
    // KB-JWT bound to a DIFFERENT mandate.
    const kbJwt = await buildKbJwt({
      audience,
      sdJwtVc: compactWithoutKb(otherMandate),
      key: agentKey,
    });
    const presentation = `${mandate}~${kbJwt}`;
    const result = await verifyKbJwtRoundTrip({
      presentation,
      expectedAudience: audience,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain("sd_hash");
  });
});

// -----------------------------------------------------------------------
// Additional KB-JWT verifier coverage (the KB-JWT shape).
//
// The KB-JWT is the per-presentation proof that binds the mandate to the
// merchant. The verifier MUST refuse:
//   - audience mismatch (kb_jwt.aud != merchant resource URL)
//   - nonce mismatch (replay or per-presentation collision)
//   - sd_hash mismatch (already covered; here we add cross-mandate sanity)
//   - jkt mismatch (the KB-JWT was signed by a non-cnf key)
//   - any alg but ML-DSA-65 (EdDSA, ES256, RS256 and none), before any
//     key is looked at
//   - a header jwk or cnf key that is not an AKP ML-DSA-65 public key
// -----------------------------------------------------------------------

describe("KB-JWT additional verifier paths", () => {
  it("rejects a KB-JWT minted for a different audience", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const merchantAud = "https://shop.example.com";
    const wrongAud = "https://store.example.com";
    const mandate = buildStubMandate(asKey, agentKey, merchantAud);
    // KB-JWT minted for the WRONG audience.
    const kbJwt = await buildKbJwt({
      audience: wrongAud,
      sdJwtVc: compactWithoutKb(mandate),
      key: agentKey,
      nonce: "merchant-nonce-aud-mismatch",
    });
    const presentation = `${mandate}~${kbJwt}`;
    const result = await verifyKbJwtRoundTrip({
      presentation,
      expectedAudience: merchantAud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(false);
    // verifyJwtStrict raises JwtClaimsError code aud_mismatch.
    expect(result.reason).toBeDefined();
    expect((result.reason as string).toLowerCase()).toContain("aud");
  });

  it("two KB-JWTs in a row carry distinct nonces (the verifier dedupes on nonce within a 60 s window)", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const aud = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, aud);
    const presentation1 = await buildSdJwtPresentation({
      audience: aud,
      mandateJwt: mandate,
      key: agentKey,
    });
    const presentation2 = await buildSdJwtPresentation({
      audience: aud,
      mandateJwt: mandate,
      key: agentKey,
    });
    const r1 = await verifyKbJwtRoundTrip({
      presentation: presentation1,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    const r2 = await verifyKbJwtRoundTrip({
      presentation: presentation2,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    expect(r1.kbPayload?.nonce).toBeDefined();
    expect(r2.kbPayload?.nonce).toBeDefined();
    expect(r1.kbPayload?.nonce).not.toBe(r2.kbPayload?.nonce);
  });

  it("rejects a presentation whose KB-JWT sd_hash was forged (different mandate string but same payload)", async () => {
    // sd_hash is base64url(sha256(sd_jwt)); we hand-roll a KB-JWT whose
    // sd_hash was computed against a string that is NOT the presentation's
    // mandate. Forging a self-consistent KB-JWT MUST still fail.
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const aud = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, aud);
    const forgedSdHash = createHash("sha256")
      .update("not-the-real-mandate", "utf-8")
      .digest("base64url");
    const forgedKbJwt = mlDsaKbJwt(agentKey, dpopHeaderJwk(agentKey), {
      iat: Math.floor(Date.now() / 1000),
      aud,
      nonce: "forged-nonce",
      sd_hash: forgedSdHash,
    });
    const presentation = `${mandate}~${forgedKbJwt}`;
    const result = await verifyKbJwtRoundTrip({
      presentation,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain("sd_hash");
  });

  it("rejects a KB-JWT signed by a non-cnf.jkt key (jkt mismatch under the verifier)", async () => {
    // The verifier receives the agent's PUBLIC JWK from cnf.jkt resolution.
    // We sign the KB-JWT with a DIFFERENT key; the signature MUST fail to
    // verify against the cnf-bound public key.
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const intruderKey = await generateMlDsaKey();
    const aud = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, aud);
    // Mint a KB-JWT with the intruder key but with a CORRECT sd_hash so the
    // failure is forced into the key branch (not the sd_hash branch).
    const kbJwt = await buildKbJwt({
      audience: aud,
      sdJwtVc: compactWithoutKb(mandate),
      key: intruderKey,
    });
    const result = await verifyKbJwtRoundTrip({
      presentation: `${mandate}~${kbJwt}`,
      expectedAudience: aud,
      // Pass the LEGITIMATE agent public JWK (cnf-bound).
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain("not the cnf-bound holder key");

    // The intruder claims the agent's key in header.jwk: the header
    // matches cnf, so the ML-DSA-65 signature is what fails.
    const claimed = mlDsaKbJwt(
      intruderKey,
      dpopHeaderJwk(agentKey),
      kbClaims(mandate, aud, "intruder-nonce"),
    );
    const forged = await verifyKbJwtRoundTrip({
      presentation: `${mandate}~${claimed}`,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(forged.ok).toBe(false);
    expect(forged.reason).toContain("signature");
  });

  it.each(["EdDSA", "ES256", "RS256"] as const)(
    "rejects a real %s KB-JWT at the alg gate, before the key is looked at",
    async (alg) => {
      const asKey = await generateMlDsaKey();
      const agentKey = await generateMlDsaKey();
      const aud = "https://shop.example.com";
      const mandate = buildStubMandate(asKey, agentKey, aud);
      const signer = classicalKey(alg);
      // A classical KB-JWT carries its own classical holder jwk.
      const kb = classicalJwt(
        alg,
        { typ: "kb+jwt", alg, jwk: signer.publicJwk },
        kbClaims(mandate, aud, `${alg}-nonce`),
        signer,
      );
      for (const agentPublicJwk of [publicJwkOnly(agentKey), signer.publicJwk!]) {
        const result = await verifyKbJwtRoundTrip({
          presentation: `${mandate}~${kb}`,
          expectedAudience: aud,
          agentPublicJwk,
        });
        expect(result.ok).toBe(false);
        expect(result.reason).toContain("alg");
        expect(result.reason).toContain(alg);
      }
    },
  );

  it("rejects alg=none at the alg gate", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const aud = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, aud);
    const kb = noneJwt(
      { typ: "kb+jwt", jwk: dpopHeaderJwk(agentKey) },
      kbClaims(mandate, aud, "none-nonce"),
    );
    const result = await verifyKbJwtRoundTrip({
      presentation: `${mandate}~${kb}`,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(result.ok).toBe(false);
    expect(result.reason).toContain("alg");
  });

  it.each(["OKP", "EC"] as const)(
    "rejects an ML-DSA-65 KB-JWT whose header jwk is kty %s, and a kty %s cnf key",
    async (kty) => {
      const asKey = await generateMlDsaKey();
      const agentKey = await generateMlDsaKey();
      const aud = "https://shop.example.com";
      const mandate = buildStubMandate(asKey, agentKey, aud);
      const classical = classicalPublicJwk(kty);

      const kb = mlDsaKbJwt(agentKey, classical, kbClaims(mandate, aud, "kty-nonce"));
      const byHeader = await verifyKbJwtRoundTrip({
        presentation: `${mandate}~${kb}`,
        expectedAudience: aud,
        agentPublicJwk: publicJwkOnly(agentKey),
      });
      expect(byHeader.ok).toBe(false);
      expect(byHeader.reason).toContain("header.jwk refused");
      expect(byHeader.reason).toContain(`kty "${kty}"`);

      const presentation = await buildSdJwtPresentation({
        audience: aud,
        mandateJwt: mandate,
        key: agentKey,
      });
      const byCnf = await verifyKbJwtRoundTrip({
        presentation,
        expectedAudience: aud,
        agentPublicJwk: classical,
      });
      expect(byCnf.ok).toBe(false);
      expect(byCnf.reason).toContain("cnf key refused");
    },
  );

  it("rejects a KB-JWT without header.jwk and one whose header.jwk carries the seed", async () => {
    const asKey = await generateMlDsaKey();
    const agentKey = await generateMlDsaKey();
    const aud = "https://shop.example.com";
    const mandate = buildStubMandate(asKey, agentKey, aud);
    const claims = kbClaims(mandate, aud, "jwk-nonce");

    const bare = signCompact(
      { typ: "kb+jwt", alg: "ML-DSA-65" },
      Buffer.from(JSON.stringify(claims), "utf-8"),
      signingKeyPair(agentKey).secretKey,
    );
    const missing = await verifyKbJwtRoundTrip({
      presentation: `${mandate}~${bare}`,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(missing.ok).toBe(false);
    expect(missing.reason).toContain("header.jwk is missing");

    const leaky = mlDsaKbJwt(agentKey, { ...dpopHeaderJwk(agentKey), priv: agentKey.privateJwk.priv }, claims);
    const leaked = await verifyKbJwtRoundTrip({
      presentation: `${mandate}~${leaky}`,
      expectedAudience: aud,
      agentPublicJwk: publicJwkOnly(agentKey),
    });
    expect(leaked.ok).toBe(false);
    expect(leaked.reason).toContain("private member");
  });

  it("refuses to mint a KB-JWT with an Ed25519 holder key", async () => {
    const ed = classicalKey("EdDSA");
    const stored = {
      alg: "EdDSA",
      kid: "classical",
      publicJwk: ed.publicJwk,
      privateJwk: { ...ed.publicJwk, d: "AAAA" },
    } as unknown as StoredKey;
    await expect(
      buildKbJwt({ audience: "https://shop.example.com", sdJwtVc: "x~", key: stored }),
    ).rejects.toThrow(/register the agent again/);
  });
});
