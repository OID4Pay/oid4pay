// Algorithm-whitelist JWT verifier tests.
//
// Tests for the strict JWT verifier.
// Pins the wire contract enforced by jwtStrict.ts:
//   - ML-DSA-65 is the whole whitelist.
//   - alg=none, HS256/384/512 rejected unconditionally (even if a
//     caller misconfigures allowedAlgorithms).
//   - EdDSA, ES256 and RS256 (real classical signatures) are refused at
//     the alg gate, before the key resolver runs, even when a caller
//     lists them in allowedAlgorithms. There is no fallback algorithm.
//   - aud / exp / kid / signature failures map to typed errors.
//   - key confusion (the resolver hands back an OKP / EC JWK or a key of
//     the wrong size) is refused.

import { describe, expect, it, vi } from "vitest";

import {
  generateMlDsaKey,
  publicJwkOnly,
  signingKeyPair,
  type StoredKey,
} from "../src/lib/jwk.js";
import {
  AlgorithmDisallowed,
  JwtClaimsError,
  JwtSignatureError,
  JwtVerifyError,
  SIGNED_JWT_ALLOWED_ALGORITHMS,
  SIGNED_JWT_REJECTED_ALGORITHMS,
  verifyJwtStrict,
} from "../src/lib/jwtStrict.js";
import { signCompact, signJwt } from "../src/lib/mldsa.js";
import {
  classicalJwt,
  classicalKey,
  classicalPublicJwk,
  noneJwt,
} from "./classical.js";

function mlDsaJwt(
  key: StoredKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = { alg: "ML-DSA-65", typ: "JWT", kid: key.kid },
): string {
  return signJwt(header, claims, signingKeyPair(key).secretKey);
}

async function caught(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (err) {
    return err;
  }
  return undefined;
}

describe("jwtStrict algorithm whitelist", () => {
  it("test_mldsa65_jwt_verifies_happy: ML-DSA-65 + valid signature + matching aud/iss", async () => {
    const key = await generateMlDsaKey();
    const aud = "https://as.oid4pay.com/oauth/par";
    const iss = "agent-test";
    const jwt = mlDsaJwt(key, {
      iss,
      sub: iss,
      aud,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60,
      jti: "happy-jti",
    });

    const result = await verifyJwtStrict(jwt, async () => publicJwkOnly(key), {
      expectedAud: aud,
      expectedIss: iss,
    });
    expect(result.alg).toBe("ML-DSA-65");
    expect(result.payload.iss).toBe(iss);
    expect(result.payload.aud).toBe(aud);
    expect(result.header["alg"]).toBe("ML-DSA-65");
    // Default whitelist exposed and immutable-shaped: one algorithm.
    expect([...SIGNED_JWT_ALLOWED_ALGORITHMS]).toEqual(["ML-DSA-65"]);

    // The resolver may also hand back the raw 1952-byte public key.
    const raw = await verifyJwtStrict(jwt, async () => signingKeyPair(key).publicKey, {
      expectedAud: aud,
    });
    expect(raw.payload.jti).toBe("happy-jti");
  });

  it("test_alg_none_rejected_unconditionally: even if allowedAlgorithms includes 'none', it is rejected", async () => {
    const key = await generateMlDsaKey();
    const jwt = noneJwt(
      { typ: "JWT", kid: key.kid },
      {
        iss: "agent-test",
        aud: "https://as.oid4pay.com/oauth/par",
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 60,
      },
    );

    // Caller misconfigures by passing "none" in the whitelist.
    // The verifier MUST still refuse it.
    const first = await caught(
      verifyJwtStrict(jwt, async () => publicJwkOnly(key), {
        allowedAlgorithms: ["none", "ML-DSA-65"] as const,
      }),
    );
    expect(first).toBeInstanceOf(AlgorithmDisallowed);
    expect((first as AlgorithmDisallowed).code).toBe("algorithm_disallowed");
    // The defensive layer catches the bad caller config before we even
    // touch the JWT header.
    expect((first as Error).message.toLowerCase()).toContain("none");

    // Also verify: with a default whitelist, alg=none is rejected, and
    // the resolver never runs.
    const resolver = vi.fn(async () => publicJwkOnly(key));
    const second = await caught(verifyJwtStrict(jwt, resolver, {}));
    expect(second).toBeInstanceOf(AlgorithmDisallowed);
    expect(resolver).not.toHaveBeenCalled();
  });

  it("test_hs256_rejected_unconditionally: even if caller misconfigures with HS256, refused", async () => {
    const hsJwt = classicalJwt("HS256", { typ: "JWT" }, {
      iss: "agent-test",
      aud: "https://as.oid4pay.com/oauth/par",
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60,
    });

    // Caller passes HS256 in allowedAlgorithms; defensive layer rejects.
    const err = await caught(
      verifyJwtStrict(hsJwt, async () => new Uint8Array(32), {
        allowedAlgorithms: ["HS256"] as const,
      }),
    );
    expect(err).toBeInstanceOf(AlgorithmDisallowed);
    expect((err as AlgorithmDisallowed).message).toContain("HS256");

    // Sanity: REJECTED_ALGORITHMS includes the full HMAC family.
    expect(SIGNED_JWT_REJECTED_ALGORITHMS).toContain("HS256");
    expect(SIGNED_JWT_REJECTED_ALGORITHMS).toContain("HS384");
    expect(SIGNED_JWT_REJECTED_ALGORITHMS).toContain("HS512");
    expect(SIGNED_JWT_REJECTED_ALGORITHMS).toContain("none");
  });

  it("test_rs256_rejected_default: RS256 not in default whitelist", async () => {
    const rs256Jwt = classicalJwt("RS256", { typ: "JWT" }, {
      iss: "agent-test",
      aud: "https://as.oid4pay.com/oauth/par",
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60,
    });
    const resolver = vi.fn(async () => null);
    const err = await caught(verifyJwtStrict(rs256Jwt, resolver, {}));
    expect(err).toBeInstanceOf(AlgorithmDisallowed);
    expect((err as AlgorithmDisallowed).message).toContain("RS256");
    expect(resolver).not.toHaveBeenCalled();
  });

  it("test_rs256_refused_even_when_listed: listing RS256 admits nothing", async () => {
    const key = classicalKey("RS256");
    const aud = "https://as.oid4pay.com/oauth/par";
    const rs256Jwt = classicalJwt(
      "RS256",
      { typ: "JWT" },
      {
        iss: "legacy-client",
        sub: "legacy-client",
        aud,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 60,
        jti: "legacy-jti",
      },
      key,
    );
    const resolver = vi.fn(async () => key.publicJwk!);
    const err = await caught(
      verifyJwtStrict(rs256Jwt, resolver, {
        expectedAud: aud,
        expectedIss: "legacy-client",
        allowedAlgorithms: ["ML-DSA-65", "EdDSA", "ES256", "RS256"] as const,
      }),
    );
    expect(err).toBeInstanceOf(AlgorithmDisallowed);
    expect((err as Error).message).toContain("ML-DSA-65 only");
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each(["EdDSA", "ES256"] as const)(
    "test_%s_signed_jwt_refused: a real classical signature is refused at the alg gate, before the resolver",
    async (alg) => {
      const key = classicalKey(alg);
      const aud = "https://as.oid4pay.com/oauth/par";
      const jwt = classicalJwt(
        alg,
        { typ: "JWT", kid: "classical-kid" },
        {
          iss: "agent-test",
          aud,
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 60,
        },
        key,
      );
      const resolver = vi.fn(async () => key.publicJwk!);
      const byDefault = await caught(
        verifyJwtStrict(jwt, resolver, { expectedAud: aud }),
      );
      expect(byDefault).toBeInstanceOf(AlgorithmDisallowed);
      expect((byDefault as AlgorithmDisallowed).code).toBe("algorithm_disallowed");
      // A caller that widens the whitelist still gets the refusal.
      const widened = await caught(
        verifyJwtStrict(jwt, resolver, {
          expectedAud: aud,
          allowedAlgorithms: ["ML-DSA-65", alg] as const,
        }),
      );
      expect(widened).toBeInstanceOf(AlgorithmDisallowed);
      expect((widened as Error).message).toContain("ML-DSA-65 only");
      expect(resolver).not.toHaveBeenCalled();
    },
  );

  it("test_aud_mismatch_raises_JwtClaimsError", async () => {
    const key = await generateMlDsaKey();
    const wrongAud = "https://as.oid4pay.com/oauth/par";
    const jwt = mlDsaJwt(key, {
      iss: "agent-test",
      aud: "https://different.example/path",
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60,
    });

    const err = await caught(
      verifyJwtStrict(jwt, async () => publicJwkOnly(key), {
        expectedAud: wrongAud,
      }),
    );
    expect(err).toBeInstanceOf(JwtClaimsError);
    expect((err as JwtClaimsError).code).toContain("aud");
  });

  it("test_signature_tamper_raises_JwtSignatureError", async () => {
    const key = await generateMlDsaKey();
    const aud = "https://as.oid4pay.com/oauth/par";
    const jwt = mlDsaJwt(key, {
      iss: "agent-test",
      aud,
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 60,
    });

    // Tamper with the signature: flip the FIRST character of the
    // signature segment so the decoded bytes certainly change.
    const lastDot = jwt.lastIndexOf(".");
    const sig = jwt.slice(lastDot + 1);
    const first = sig.charAt(0);
    const flipped = first === "A" ? "B" : "A";
    const tampered = jwt.slice(0, lastDot + 1) + flipped + sig.slice(1);

    const err = await caught(
      verifyJwtStrict(tampered, async () => publicJwkOnly(key), {
        expectedAud: aud,
      }),
    );
    expect(err).toBeInstanceOf(JwtSignatureError);
    expect((err as JwtSignatureError).code).toBe("signature_invalid");
  });

  it("test_expired_jwt_raises_JwtClaimsError", async () => {
    const key = await generateMlDsaKey();
    const aud = "https://as.oid4pay.com/oauth/par";
    const longAgo = Math.floor(Date.now() / 1000) - 3600;
    const jwt = mlDsaJwt(key, {
      iss: "agent-test",
      aud,
      iat: longAgo,
      exp: longAgo + 60,
    });

    const err = await caught(
      verifyJwtStrict(jwt, async () => publicJwkOnly(key), {
        expectedAud: aud,
        leewaySeconds: 5,
      }),
    );
    expect(err).toBeInstanceOf(JwtClaimsError);
    expect((err as JwtClaimsError).code).toBe("expired");
  });

  it("test_nbf_in_the_future_and_missing_iss_raise_JwtClaimsError", async () => {
    const key = await generateMlDsaKey();
    const now = 1_800_000_000;
    const early = mlDsaJwt(key, { iss: "a", nbf: now + 600, exp: now + 900 });
    const err = await caught(
      verifyJwtStrict(early, async () => publicJwkOnly(key), { now }),
    );
    expect(err).toBeInstanceOf(JwtClaimsError);
    expect((err as JwtClaimsError).code).toBe("nbf_mismatch");

    const noIss = mlDsaJwt(key, { aud: "x", exp: now + 60 });
    const err2 = await caught(
      verifyJwtStrict(noIss, async () => publicJwkOnly(key), { now, expectedIss: "a" }),
    );
    expect(err2).toBeInstanceOf(JwtClaimsError);
    expect((err2 as JwtClaimsError).code).toBe("iss_mismatch");
  });

  it("test_kid_unknown_raises_JwtSignatureError (resolver returns null)", async () => {
    const key = await generateMlDsaKey();
    const aud = "https://as.oid4pay.com/oauth/par";
    const jwt = mlDsaJwt(
      key,
      {
        iss: "agent-test",
        aud,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 60,
      },
      { alg: "ML-DSA-65", typ: "JWT", kid: "unknown-kid" },
    );

    // Resolver signals an unknown kid by returning null.
    const err = await caught(
      verifyJwtStrict(jwt, async () => null, {
        expectedAud: aud,
      }),
    );
    expect(err).toBeInstanceOf(JwtSignatureError);
    expect((err as JwtSignatureError).code).toBe("signature_invalid");
    expect((err as JwtSignatureError).message).toContain("unknown-kid");
  });

  it.each(["OKP", "EC"] as const)(
    "test_key_confusion_%s_jwk_refused: an ML-DSA-65 token whose resolver hands back a classical JWK is refused",
    async (kty) => {
      const key = await generateMlDsaKey();
      const jwt = mlDsaJwt(key, { iss: "agent-test" });
      const err = await caught(
        verifyJwtStrict(jwt, async () => classicalPublicJwk(kty)),
      );
      expect(err).toBeInstanceOf(JwtSignatureError);
      expect((err as Error).message).toContain(`kty "${kty}" is refused`);
    },
  );

  it("test_key_confusion_wrong_size_and_private_jwk_refused", async () => {
    const key = await generateMlDsaKey();
    const jwt = mlDsaJwt(key, { iss: "agent-test" });
    const short = await caught(verifyJwtStrict(jwt, async () => new Uint8Array(32)));
    expect(short).toBeInstanceOf(JwtSignatureError);
    const withSeed = await caught(
      verifyJwtStrict(jwt, async () => ({ ...key.privateJwk })),
    );
    expect(withSeed).toBeInstanceOf(JwtSignatureError);
    expect((withSeed as Error).message).toContain("priv");
  });

  it("test_another_mldsa_key_fails_the_signature", async () => {
    const key = await generateMlDsaKey();
    const other = await generateMlDsaKey();
    const jwt = mlDsaJwt(key, { iss: "agent-test" });
    const err = await caught(verifyJwtStrict(jwt, async () => publicJwkOnly(other)));
    expect(err).toBeInstanceOf(JwtSignatureError);
  });

  it("test_malformed_inputs: crit, a non-object payload and a bad header segment", async () => {
    const key = await generateMlDsaKey();
    const secret = signingKeyPair(key).secretKey;
    const crit = signJwt({ alg: "ML-DSA-65", crit: ["b64"], b64: false }, { iss: "a" }, secret);
    const critErr = await caught(verifyJwtStrict(crit, async () => publicJwkOnly(key)));
    expect(critErr).toBeInstanceOf(JwtVerifyError);
    expect((critErr as JwtVerifyError).code).toBe("malformed");

    const array = signCompact({ alg: "ML-DSA-65" }, Buffer.from("[1,2]"), secret);
    const arrayErr = await caught(verifyJwtStrict(array, async () => publicJwkOnly(key)));
    expect((arrayErr as JwtVerifyError).code).toBe("malformed");

    const badHeader = await caught(
      verifyJwtStrict("eyJ+.e30.", async () => publicJwkOnly(key)),
    );
    expect((badHeader as JwtVerifyError).code).toBe("malformed");
  });
});
