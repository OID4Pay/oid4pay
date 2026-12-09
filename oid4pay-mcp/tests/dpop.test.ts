// test_dpop_proof_generation: ML-DSA-65 DPoP proof matches the RFC 9449
// DPoP wire shape.
//
// We mint a proof against the same input shape the AS verifier
// expects (method=POST, url=https://as.oid4pay.com/oauth/par) and
// check:
//   - header.typ == "dpop+jwt"
//   - header.alg == "ML-DSA-65"
//   - header.jwk is exactly {kty: "AKP", alg: "ML-DSA-65", pub} (no
//     private parameters, no kid)
//   - payload has htm, htu, iat, jti
//   - HTU is normalised per RFC 9449 section 4.3 (lowercase scheme +
//     host, default port stripped, fragment / query removed)
//   - signature verifies against the embedded public key
//
// Then the verifier (verifyDPoPProof, the rules the AS applies) refuses
// every classical proof at the alg gate and every OKP or
// EC key at the key check.

import { describe, expect, it } from "vitest";

import {
  base64UrlSha256,
  buildDPoPProof,
  normaliseHtu,
  verifyDPoPProof,
} from "../src/lib/dpop.js";
import {
  dpopHeaderJwk,
  generateMlDsaKey,
  jktThumbprint,
  publicJwkOnly,
  signingKeyPair,
  type StoredKey,
} from "../src/lib/jwk.js";
import { jwkThumbprint, signCompact } from "../src/lib/mldsa.js";
import {
  classicalJwt,
  classicalKey,
  classicalPublicJwk,
  decodeJwt,
  decodeProtectedHeader,
  noneJwt,
} from "./classical.js";

const PAR = "https://as.oid4pay.com/oauth/par";

function proofClaims(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    htm: "POST",
    htu: PAR,
    iat: Math.floor(Date.now() / 1000),
    jti: `jti-${Math.random()}`,
    ...extra,
  };
}

// An ML-DSA-65 proof signed by `signer` that carries `headerJwk`.
function mlDsaProof(signer: StoredKey, headerJwk: unknown, claims = proofClaims()): string {
  return signCompact(
    { typ: "dpop+jwt", alg: "ML-DSA-65", jwk: headerJwk },
    Buffer.from(JSON.stringify(claims), "utf-8"),
    signingKeyPair(signer).secretKey,
  );
}

describe("test_dpop_proof_generation", () => {
  it("mints a DPoP-shaped ML-DSA-65 DPoP proof and verifies it", async () => {
    const key = await generateMlDsaKey();
    const url = "https://as.oid4pay.com:443/oauth/par#frag";
    const proof = await buildDPoPProof({
      method: "post",
      url,
      key,
    });

    const header = decodeProtectedHeader(proof);
    expect(header.typ).toBe("dpop+jwt");
    expect(header.alg).toBe("ML-DSA-65");
    // RFC 9449 section 4.2: header.jwk is the public key only: exactly
    // {kty, alg, pub}, no `priv` (the seed), no `d`, no kid.
    expect(header.jwk).toEqual({
      kty: "AKP",
      alg: "ML-DSA-65",
      pub: publicJwkOnly(key).pub,
    });
    expect(Object.keys(header.jwk as object).sort()).toEqual(["alg", "kty", "pub"]);

    const payload = decodeJwt(proof) as Record<string, unknown>;
    expect(payload.htm).toBe("POST");
    expect(payload.htu).toBe(PAR);
    expect(typeof payload.iat).toBe("number");
    expect(typeof payload.jti).toBe("string");
    expect((payload.jti as string).length).toBeGreaterThanOrEqual(16);

    // The signature verifies against the embedded public key.
    const verdict = await verifyDPoPProof({
      proof,
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
    });
    expect(verdict.ok).toBe(true);
    expect(verdict.verified?.payload["htu"]).toBe(PAR);
  });

  it("a proof is about 8.2 KB (with a JWT-AT, about 13 KB across two headers)", async () => {
    const key = await generateMlDsaKey();
    const proof = await buildDPoPProof({ method: "POST", url: PAR, key });
    expect(proof.length).toBeGreaterThan(7800);
    expect(proof.length).toBeLessThan(8800);
  });

  it("normaliseHtu strips fragment, query, default port", () => {
    expect(normaliseHtu("https://Example.com:443/oauth/par?x=1#hash")).toBe(
      "https://example.com/oauth/par",
    );
    expect(normaliseHtu("http://Example.com:80/foo")).toBe(
      "http://example.com/foo",
    );
    expect(normaliseHtu("https://example.com:8443/bar")).toBe(
      "https://example.com:8443/bar",
    );
  });

  it("ath claim hashes the access token when one is supplied", async () => {
    const key = await generateMlDsaKey();
    const accessToken = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
    const proof = await buildDPoPProof({
      method: "GET",
      url: "https://shop.example.com/api/oid4ac/verify-mandate",
      key,
      accessToken,
    });
    const payload = decodeJwt(proof) as Record<string, unknown>;
    expect(payload.ath).toBe(base64UrlSha256(accessToken));
    const ok = await verifyDPoPProof({
      proof,
      expectedMethod: "GET",
      expectedUrl: "https://shop.example.com/api/oid4ac/verify-mandate",
      expectedAccessToken: accessToken,
      publicJwk: publicJwkOnly(key),
    });
    expect(ok.ok).toBe(true);
    const other = await verifyDPoPProof({
      proof,
      expectedMethod: "GET",
      expectedUrl: "https://shop.example.com/api/oid4ac/verify-mandate",
      expectedAccessToken: `${accessToken}x`,
      publicJwk: publicJwkOnly(key),
    });
    expect(other.reason).toBe("ath_mismatch");
  });

  it("jktThumbprint matches the cnf.jkt the AS will record", async () => {
    const key = await generateMlDsaKey();
    const jkt = await jktThumbprint(key);
    // The thumbprint is RFC 7638 SHA-256 base64url over
    // {"alg","kty","pub"}; 43 chars for SHA-256 (32 bytes).
    expect(jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(jkt).toBe(jwkThumbprint(dpopHeaderJwk(key)));
    expect(jkt).toBe(key.kid);
  });
});

// -----------------------------------------------------------------------
// Error-path coverage for DPoP proof verification (verifyDPoPProof, the
// rules the AS applies per RFC 9449):
//   - htu mismatch (proof minted for a different URL is refused)
//   - htm mismatch (proof minted with GET is refused on a POST)
//   - replay (same jti) rejected
//   - every alg but ML-DSA-65 (HS256, EdDSA, ES256, none) is refused at
//     the header check, before any key is looked at
//   - a header jwk or expected key that is not an AKP ML-DSA-65 public
//     key is refused
// -----------------------------------------------------------------------

describe("DPoP verifier error paths", () => {
  it("rejects a proof whose htu does not match the request URL", async () => {
    const key = await generateMlDsaKey();
    const proof = await buildDPoPProof({ method: "POST", url: PAR, key });
    const verdict = await verifyDPoPProof({
      proof,
      expectedMethod: "POST",
      expectedUrl: "https://as.oid4pay.com/oauth/token",
      seenJtis: new Set<string>(),
      publicJwk: publicJwkOnly(key),
    });
    expect(verdict.ok).toBe(false);
    expect(verdict.reason).toBe("htu_mismatch");
  });

  it("rejects a proof whose htm does not match the request method (proof minted GET, request POST)", async () => {
    const key = await generateMlDsaKey();
    const proof = await buildDPoPProof({ method: "GET", url: PAR, key });
    const verdict = await verifyDPoPProof({
      proof,
      expectedMethod: "POST",
      expectedUrl: PAR,
      seenJtis: new Set<string>(),
      publicJwk: publicJwkOnly(key),
    });
    expect(verdict.ok).toBe(false);
    expect(verdict.reason).toBe("htm_mismatch");
  });

  it("rejects a replayed proof with the same jti (the AS dedupes on (jkt, jti) for 60 s)", async () => {
    const key = await generateMlDsaKey();
    const proof = await buildDPoPProof({
      method: "POST",
      url: PAR,
      key,
      jti: "fixed-jti-for-replay-test",
    });
    const seen = new Set<string>();
    const args = { proof, expectedMethod: "POST", expectedUrl: PAR, seenJtis: seen, publicJwk: publicJwkOnly(key) };
    expect((await verifyDPoPProof(args)).ok).toBe(true);
    const second = await verifyDPoPProof(args);
    expect(second.ok).toBe(false);
    expect(second.reason).toBe("replay");
  });

  it.each(["HS256", "EdDSA", "ES256", "RS256"] as const)(
    "rejects a real %s DPoP proof at the alg check, even when the caller lists the alg",
    async (alg) => {
      const key = await generateMlDsaKey();
      const signer = classicalKey(alg);
      // A classical proof carries its own classical key in header.jwk
      // (an HMAC proof has none, so it borrows the agent's AKP key).
      const headerJwk = signer.publicJwk ?? dpopHeaderJwk(key);
      const proof = classicalJwt(alg, { typ: "dpop+jwt", alg, jwk: headerJwk }, proofClaims(), signer);
      for (const allowedAlgorithms of [undefined, [alg], ["ML-DSA-65", alg]]) {
        const verdict = await verifyDPoPProof({
          proof,
          expectedMethod: "POST",
          expectedUrl: PAR,
          publicJwk: signer.publicJwk ?? publicJwkOnly(key),
          ...(allowedAlgorithms !== undefined ? { allowedAlgorithms } : {}),
        });
        expect(verdict.ok).toBe(false);
        expect(verdict.reason).toBe("alg_not_allowed");
      }
    },
  );

  it("rejects an alg=none proof", async () => {
    const key = await generateMlDsaKey();
    const verdict = await verifyDPoPProof({
      proof: noneJwt({ typ: "dpop+jwt", jwk: dpopHeaderJwk(key) }, proofClaims()),
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
    });
    expect(verdict.reason).toBe("alg_not_allowed");
  });

  it("a valid ML-DSA-65 proof is refused when the caller's whitelist leaves ML-DSA-65 out", async () => {
    const key = await generateMlDsaKey();
    const proof = await buildDPoPProof({ method: "POST", url: PAR, key });
    const verdict = await verifyDPoPProof({
      proof,
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
      allowedAlgorithms: ["ES256"],
    });
    expect(verdict.reason).toBe("alg_not_allowed");
  });

  it.each(["OKP", "EC"] as const)(
    "rejects an ML-DSA-65 proof whose header jwk is kty %s, and a kty %s expected key",
    async (kty) => {
      const key = await generateMlDsaKey();
      const classical = classicalPublicJwk(kty);
      const byHeader = await verifyDPoPProof({
        proof: mlDsaProof(key, classical),
        expectedMethod: "POST",
        expectedUrl: PAR,
        publicJwk: publicJwkOnly(key),
      });
      expect(byHeader.reason).toBe("invalid_jwk");

      const proof = await buildDPoPProof({ method: "POST", url: PAR, key });
      const byExpected = await verifyDPoPProof({
        proof,
        expectedMethod: "POST",
        expectedUrl: PAR,
        publicJwk: classical,
      });
      expect(byExpected.reason).toBe("key_refused");
    },
  );

  it("rejects a header jwk that carries the seed, a missing jwk, and another key's jwk", async () => {
    const key = await generateMlDsaKey();
    const other = await generateMlDsaKey();
    const leaky = await verifyDPoPProof({
      proof: mlDsaProof(key, { ...dpopHeaderJwk(key), priv: key.privateJwk.priv }),
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
    });
    expect(leaky.reason).toBe("invalid_jwk");

    const missing = await verifyDPoPProof({
      proof: signCompact(
        { typ: "dpop+jwt", alg: "ML-DSA-65" },
        Buffer.from(JSON.stringify(proofClaims()), "utf-8"),
        signingKeyPair(key).secretKey,
      ),
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
    });
    expect(missing.reason).toBe("invalid_jwk");

    const swapped = await verifyDPoPProof({
      proof: await buildDPoPProof({ method: "POST", url: PAR, key: other }),
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
    });
    expect(swapped.reason).toBe("jwk_mismatch");

    // The header names the expected key but another key signed: the
    // ML-DSA-65 signature is what fails.
    const forged = await verifyDPoPProof({
      proof: mlDsaProof(other, dpopHeaderJwk(key)),
      expectedMethod: "POST",
      expectedUrl: PAR,
      publicJwk: publicJwkOnly(key),
    });
    expect(forged.reason).toBe("signature_invalid");
  });
});
