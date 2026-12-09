// test_client_assertion_jwt: the issued JWT verifies under the
// registered client's public JWK and matches the private_key_jwt client
// assertion shape (RFC 7523). ML-DSA-65 only: an assertion signed with
// EdDSA, ES256 or RS256, or alg=none, is refused before any key is
// looked at, and an OKP or EC registered key is refused.

import { describe, expect, it, vi } from "vitest";

import {
  buildClientAssertion,
  verifyClientAssertion,
  verifyClientAssertionWithJwk,
} from "../src/lib/clientAssertion.js";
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
} from "../src/lib/jwtStrict.js";
import { SIGNATURE_BYTES, b64urlDecode, signJwt } from "../src/lib/mldsa.js";
import {
  classicalJwt,
  classicalKey,
  classicalPublicJwk,
  decodeJwt,
  decodeProtectedHeader,
  noneJwt,
} from "./classical.js";

const PAR = "https://as.oid4pay.com/oauth/par";

async function caught(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (err) {
    return err;
  }
  return undefined;
}

function claims(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: "agent-test",
    sub: "agent-test",
    aud: PAR,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 60,
    jti: "test-jti",
    ...extra,
  };
}

describe("test_client_assertion_jwt", () => {
  it("issued JWT verifies under the registered client's public JWK", async () => {
    const key = await generateMlDsaKey();
    const audience = PAR;
    const clientId = "demo-mcp-agent";
    const assertion = await buildClientAssertion({
      clientId,
      audience,
      key,
      ttlSeconds: 120,
    });
    const header = decodeProtectedHeader(assertion);
    expect(header).toEqual({ alg: "ML-DSA-65", typ: "JWT", kid: key.kid });
    expect(b64urlDecode(assertion.split(".")[2]!).length).toBe(SIGNATURE_BYTES);

    const payload = decodeJwt(assertion) as Record<string, unknown>;
    expect(payload.iss).toBe(clientId);
    expect(payload.sub).toBe(clientId);
    expect(payload.aud).toBe(audience);
    expect(typeof payload.iat).toBe("number");
    expect(typeof payload.exp).toBe("number");
    expect(typeof payload.jti).toBe("string");

    // Client assertion contract: exp ≤ 300s from iat; we set 120 here.
    const iat = payload.iat as number;
    const exp = payload.exp as number;
    expect(exp - iat).toBeLessThanOrEqual(300);
    expect(exp - iat).toBe(120);

    const verified = await verifyClientAssertionWithJwk(assertion, publicJwkOnly(key), {
      expectedAudience: audience,
      expectedIssuer: clientId,
    });
    expect(verified.alg).toBe("ML-DSA-65");
    expect(verified.payload.sub).toBe(clientId);
  });

  it("an ML-DSA-65 assertion is about 5 KB and travels in the form body", async () => {
    const key = await generateMlDsaKey();
    const assertion = await buildClientAssertion({
      clientId: "demo-mcp-agent",
      audience: PAR,
      key,
    });
    expect(assertion.length).toBeGreaterThan(4400);
    expect(assertion.length).toBeLessThan(5200);
  });
});

// -----------------------------------------------------------------------
// Error-path and boundary coverage for the client_assertion shape.
//
// The builder is intentionally narrow (input contract = StoredKey + clientId
// + audience); it refuses a key that is not an ML-DSA-65 key before it
// signs. These tests pin the failure modes the AS verifier MUST reject and
// the verifier-side checks the MCP relies on when round-tripping.
// -----------------------------------------------------------------------

describe("client_assertion error paths and boundaries", () => {
  it("rejects a malformed key (seed missing) before signing", async () => {
    const key = await generateMlDsaKey();
    const malformed: StoredKey = {
      alg: key.alg,
      publicJwk: key.publicJwk,
      privateJwk: { ...key.privateJwk, priv: undefined as unknown as string },
      kid: key.kid,
    };
    let err: unknown;
    try {
      await buildClientAssertion({
        clientId: "agent-test",
        audience: PAR,
        key: malformed,
      });
    } catch (e) {
      err = e;
    }
    expect(err).toBeDefined();
    expect((err as Error).message).toContain("priv");
  });

  it("refuses to sign with an Ed25519 key", async () => {
    const ed = classicalKey("EdDSA");
    const stored = {
      alg: "EdDSA",
      kid: "classical",
      publicJwk: ed.publicJwk,
      privateJwk: { ...ed.publicJwk, d: "AAAA" },
    } as unknown as StoredKey;
    await expect(
      buildClientAssertion({ clientId: "agent-test", audience: PAR, key: stored }),
    ).rejects.toThrow(/Ed25519.*register the agent again/s);
  });

  it("verifier rejects an alg=none JWT (algorithm whitelist)", async () => {
    const key = await generateMlDsaKey();
    const resolver = vi.fn(async () => publicJwkOnly(key));
    const err = await caught(
      verifyClientAssertion(noneJwt({ typ: "JWT", kid: key.kid }, claims()), resolver, {
        expectedAudience: PAR,
        expectedIssuer: "agent-test",
      }),
    );
    expect(err).toBeInstanceOf(AlgorithmDisallowed);
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each(["EdDSA", "ES256", "RS256"] as const)(
    "verifier rejects a real %s assertion before resolving the key, even when the caller lists it",
    async (alg) => {
      const signer = classicalKey(alg);
      const assertion = classicalJwt(alg, { typ: "JWT", kid: "classical" }, claims(), signer);
      const resolver = vi.fn(async () => signer.publicJwk!);
      for (const allowedAlgorithms of [undefined, ["ML-DSA-65", alg]]) {
        const err = await caught(
          verifyClientAssertion(assertion, resolver, {
            expectedAudience: PAR,
            expectedIssuer: "agent-test",
            ...(allowedAlgorithms !== undefined ? { allowedAlgorithms } : {}),
          }),
        );
        expect(err).toBeInstanceOf(AlgorithmDisallowed);
      }
      expect(resolver).not.toHaveBeenCalled();
    },
  );

  it.each(["OKP", "EC"] as const)(
    "verifier refuses a registered key of kty %s",
    async (kty) => {
      const key = await generateMlDsaKey();
      const assertion = await buildClientAssertion({ clientId: "agent-test", audience: PAR, key });
      const err = await caught(
        verifyClientAssertionWithJwk(assertion, classicalPublicJwk(kty), {
          expectedAudience: PAR,
          expectedIssuer: "agent-test",
        }),
      );
      expect(err).toBeInstanceOf(JwtSignatureError);
      expect((err as Error).message).toContain(`kty "${kty}" is refused`);
    },
  );

  it("verifier rejects an assertion signed by another ML-DSA-65 key", async () => {
    const key = await generateMlDsaKey();
    const other = await generateMlDsaKey();
    const assertion = await buildClientAssertion({ clientId: "agent-test", audience: PAR, key });
    const err = await caught(
      verifyClientAssertionWithJwk(assertion, publicJwkOnly(other), {
        expectedAudience: PAR,
        expectedIssuer: "agent-test",
      }),
    );
    expect(err).toBeInstanceOf(JwtSignatureError);
  });

  it("verifier rejects an expired assertion (iat far in the past, exp before now)", async () => {
    const key = await generateMlDsaKey();
    const longAgo = Math.floor(Date.now() / 1000) - 3600;
    const assertion = await buildClientAssertion({
      clientId: "agent-test",
      audience: PAR,
      key,
      ttlSeconds: 60,
      iat: longAgo,
    });
    const payload = decodeJwt(assertion) as Record<string, unknown>;
    expect((payload.exp as number) < Math.floor(Date.now() / 1000)).toBe(true);

    const err = await caught(
      verifyClientAssertionWithJwk(assertion, publicJwkOnly(key), {
        expectedAudience: PAR,
        expectedIssuer: "agent-test",
      }),
    );
    expect(err).toBeInstanceOf(JwtClaimsError);
    expect((err as JwtClaimsError).code).toBe("expired");
  });

  it("verifier rejects a JWT missing the required `aud` claim", async () => {
    // Mint by hand to omit `aud` (the builder always sets it, so we sidestep
    // the builder to construct the failure case).
    const key = await generateMlDsaKey();
    const { aud: _aud, ...noAud } = claims();
    const assertion = signJwt(
      { alg: "ML-DSA-65", typ: "JWT", kid: key.kid },
      noAud,
      signingKeyPair(key).secretKey,
    );
    const err = await caught(
      verifyClientAssertionWithJwk(assertion, publicJwkOnly(key), {
        expectedAudience: PAR,
        expectedIssuer: "agent-test",
      }),
    );
    expect(err).toBeInstanceOf(JwtClaimsError);
    expect((err as JwtClaimsError).code).toBe("aud_mismatch");
  });

  it("ttlSeconds clamps `exp` to the 300 s upper bound when callers set ttl=300", async () => {
    const key = await generateMlDsaKey();
    const assertion = await buildClientAssertion({
      clientId: "agent-test",
      audience: PAR,
      key,
      ttlSeconds: 300,
    });
    const payload = decodeJwt(assertion) as Record<string, unknown>;
    expect((payload.exp as number) - (payload.iat as number)).toBe(300);
  });

  it("oversized assertions (>12 KB serialized) still emit; AS-side size limits apply at the wire boundary", async () => {
    // The ceiling on assertion size is policed by the AS PAR
    // validator, not by the MCP. We assert here that the signer does NOT
    // truncate or pad: the wire shape is exactly the JWT we produced.
    const key = await generateMlDsaKey();
    const filler = "x".repeat(8192);
    const assertion = signJwt(
      { alg: "ML-DSA-65", typ: "JWT", kid: key.kid },
      claims({ jti: "test-jti-oversized", extra: filler }),
      signingKeyPair(key).secretKey,
    );
    expect(assertion.length).toBeGreaterThan(12000);
    const verified = await verifyClientAssertionWithJwk(assertion, publicJwkOnly(key), {
      expectedAudience: PAR,
      expectedIssuer: "agent-test",
    });
    expect(verified.payload["extra"]).toBe(filler);
  });
});
