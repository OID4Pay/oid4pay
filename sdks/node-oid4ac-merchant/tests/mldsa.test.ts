/**
 * ML-DSA-65 keys and compact JWS (RFC 9964) against the RFC 9964
 * Appendix A vector, plus the round trips and refusals: the vector's public key and thumbprint come from its seed, its
 * JWS verifies, our own signatures verify, and EdDSA, ES256 and `none`
 * are refused at the algorithm gate before any key is resolved.
 */

import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { SignJWT, exportJWK } from "jose";
import { describe, expect, test } from "vitest";
import {
  ALG,
  JwsVerifyError,
  MlDsaKeyError,
  PUBLIC_KEY_BYTES,
  SIGNATURE_BYTES,
  b64urlDecode,
  b64urlEncode,
  generateKeyPair,
  jwkThumbprint,
  keyPairFromPrivateJwk,
  keyPairFromSeed,
  privateJwk,
  publicJwk,
  publicKeyFromJwk,
  sign,
  signCompact,
  signJwt,
  verify,
  verifyCompact,
} from "../src/mldsa.js";

interface Vector {
  seed_hex: string;
  jwk: { kid: string; kty: string; alg: string; pub: string };
  thumbprint_input: string;
  jws: string;
  raw_to_be_signed_hex: string;
  signature_bytes: number;
  public_key_bytes: number;
}

const here = dirname(fileURLToPath(import.meta.url));
const VECTOR = JSON.parse(
  readFileSync(resolve(here, "vectors/mldsa65-rfc9964.json"), "utf-8"),
) as Vector;

function seedFromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function segment(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf-8").toString("base64url");
}

describe("RFC 9964 vector", () => {
  test("pub and thumbprint (kid) derive from the seed", () => {
    const pair = keyPairFromSeed(seedFromHex(VECTOR.seed_hex));
    expect(pair.publicKey.length).toBe(VECTOR.public_key_bytes);
    expect(b64urlEncode(pair.publicKey)).toBe(VECTOR.jwk.pub);
    expect(pair.kid).toBe(VECTOR.jwk.kid);
    expect(jwkThumbprint(VECTOR.jwk)).toBe(VECTOR.jwk.kid);
    const input = `{"alg":"${ALG}","kty":"AKP","pub":"${VECTOR.jwk.pub}"}`;
    expect(input).toBe(VECTOR.thumbprint_input);
    expect(publicJwk(pair)).toEqual({ kty: "AKP", alg: ALG, pub: VECTOR.jwk.pub, kid: VECTOR.jwk.kid });
  });

  test("the vector JWS verifies, over exactly the published signing input", () => {
    const [h, p, s] = VECTOR.jws.split(".");
    expect(Buffer.from(`${h}.${p}`, "ascii").toString("hex")).toBe(VECTOR.raw_to_be_signed_hex);
    expect(b64urlDecode(s!).length).toBe(VECTOR.signature_bytes);
    const verified = verifyCompact(VECTOR.jws, () => publicKeyFromJwk(VECTOR.jwk));
    expect(verified.header["alg"]).toBe(ALG);
    expect(verified.header["kid"]).toBe(VECTOR.jwk.kid);
    // The payload is not JSON: the bytes come back as signed.
    expect(Buffer.from(verified.payload).toString("hex")).toBe(Buffer.from(b64urlDecode(p!)).toString("hex"));
  });

  test("a changed signing input does not verify", () => {
    const [h, , s] = VECTOR.jws.split(".");
    const otherPayload = Buffer.from("another payload", "utf-8").toString("base64url");
    expect(() =>
      verifyCompact(`${h}.${otherPayload}.${s}`, () => publicKeyFromJwk(VECTOR.jwk)),
    ).toThrow(expect.objectContaining({ code: "signature_invalid" }));
  });
});

describe("sign and verify round trips", () => {
  test("our own JWS verifies; signatures are 3309 bytes and hedged", () => {
    const pair = generateKeyPair("round-trip");
    const header = { typ: "kb+jwt", alg: ALG, jwk: publicJwk(pair) };
    const first = signJwt(header, { n: 1 }, pair.secretKey);
    const second = signJwt(header, { n: 1 }, pair.secretKey);
    for (const jws of [first, second]) {
      const verified = verifyCompact(jws, () => pair.publicKey);
      expect(JSON.parse(Buffer.from(verified.payload).toString("utf-8"))).toEqual({ n: 1 });
      expect(b64urlDecode(jws.split(".")[2]!).length).toBe(SIGNATURE_BYTES);
    }
    // Hedged signing: the same input signs differently, and both verify.
    expect(first.split(".")[2]).not.toBe(second.split(".")[2]);
    expect(first.split(".")[0]).toBe(second.split(".")[0]);
  });

  test("a header that names alg keeps its member order; one without alg gets it first", () => {
    const pair = generateKeyPair();
    const ordered = signCompact({ typ: "vc+sd-jwt", alg: ALG, kid: "k" }, new Uint8Array([1]), pair.secretKey);
    expect(Buffer.from(ordered.split(".")[0]!, "base64url").toString()).toBe(
      `{"typ":"vc+sd-jwt","alg":"${ALG}","kid":"k"}`,
    );
    const prefixed = signCompact({ kid: "k" }, new Uint8Array([1]), pair.secretKey);
    expect(Buffer.from(prefixed.split(".")[0]!, "base64url").toString()).toBe(`{"alg":"${ALG}","kid":"k"}`);
  });

  test("a private JWK round-trips to the same key; a pub from another seed is refused", () => {
    const pair = generateKeyPair("stored");
    const stored = privateJwk(pair);
    expect(Object.keys(stored).sort()).toEqual(["alg", "kid", "kty", "priv", "pub"]);
    expect(b64urlDecode(stored.priv).length).toBe(32);
    const loaded = keyPairFromPrivateJwk(stored);
    expect(b64urlEncode(loaded.publicKey)).toBe(stored.pub);
    expect(loaded.kid).toBe("stored");
    const message = new TextEncoder().encode("catalog");
    expect(verify(sign(message, loaded.secretKey), message, pair.publicKey)).toBe(true);

    const other = generateKeyPair();
    expect(() => keyPairFromPrivateJwk({ ...stored, pub: b64urlEncode(other.publicKey) })).toThrow(MlDsaKeyError);
  });

  test("verify is false, never a throw, for wrong lengths", () => {
    const pair = generateKeyPair();
    const message = new Uint8Array([7]);
    expect(verify(new Uint8Array(10), message, pair.publicKey)).toBe(false);
    expect(verify(new Uint8Array(SIGNATURE_BYTES), message, new Uint8Array(PUBLIC_KEY_BYTES - 1))).toBe(false);
  });
});

describe("refusals", () => {
  const neverResolve = (): Uint8Array => {
    throw new Error("the key resolver must not run for a refused alg");
  };

  test("EdDSA and ES256 JWS (real classical signatures) refused at the alg gate", async () => {
    const ed = generateKeyPairSync("ed25519");
    const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const edJws = await new SignJWT({ n: 1 }).setProtectedHeader({ alg: "EdDSA" }).sign(ed.privateKey);
    const esJws = await new SignJWT({ n: 1 }).setProtectedHeader({ alg: "ES256" }).sign(ec.privateKey);
    for (const jws of [edJws, esJws]) {
      let caught: unknown;
      try {
        verifyCompact(jws, neverResolve);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(JwsVerifyError);
      expect((caught as JwsVerifyError).code).toBe("algorithm_disallowed");
    }
  });

  test("alg none, HS256 and a missing alg refused at the alg gate", () => {
    const payload = segment({ n: 1 });
    for (const header of [{ alg: "none" }, { alg: "HS256" }, { typ: "JWT" }, { alg: "ml-dsa-65" }]) {
      expect(() => verifyCompact(`${segment(header)}.${payload}.`, neverResolve)).toThrow(
        expect.objectContaining({ code: "algorithm_disallowed" }),
      );
    }
  });

  test("signCompact will not sign under another alg", () => {
    const pair = generateKeyPair();
    expect(() => signCompact({ alg: "EdDSA" }, new Uint8Array([1]), pair.secretKey)).toThrow(/ML-DSA-65 only/);
  });

  test("OKP and EC JWKs are refused wherever a key enters", async () => {
    const okp = { ...(await exportJWK(generateKeyPairSync("ed25519").publicKey)), alg: "EdDSA" };
    const ec = { ...(await exportJWK(generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey)), alg: "ES256" };
    for (const jwk of [okp, ec]) {
      expect(() => publicKeyFromJwk(jwk)).toThrow(MlDsaKeyError);
      expect(() => jwkThumbprint(jwk)).toThrow(MlDsaKeyError);
      expect(() => keyPairFromPrivateJwk(jwk)).toThrow(MlDsaKeyError);
    }
  });

  test("an AKP JWK with the HTTP spelling of the alg, a short pub, or priv where a public key belongs is refused", () => {
    const pair = generateKeyPair();
    const pub = publicJwk(pair);
    expect(() => publicKeyFromJwk({ ...pub, alg: "ml-dsa-65" })).toThrow(MlDsaKeyError);
    expect(() => publicKeyFromJwk({ ...pub, pub: pub.pub.slice(0, 100) })).toThrow(MlDsaKeyError);
    expect(() => publicKeyFromJwk(privateJwk(pair))).toThrow(/priv/);
  });
});
