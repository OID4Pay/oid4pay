// ML-DSA-65 keys and compact JWS (src/lib/mldsa.ts) against the
// RFC 9964 Appendix A vector (fixtures/rfc9964-mldsa65-vector.json, seed
// of 32 zero bytes), then the module's own sign /
// verify round trips and its refusals.
//
// Signatures are hedged: nothing here compares signature bytes; a
// signature is checked by verifying it.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it, vi } from "vitest";

import {
  ALG,
  HTTP_SIG_ALG,
  JwsVerifyError,
  KTY,
  MlDsaKeyError,
  PUBLIC_KEY_BYTES,
  SEED_BYTES,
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
} from "../src/lib/mldsa.js";
import { classicalJwt, classicalPublicJwk, noneJwt } from "./classical.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTOR = JSON.parse(
  readFileSync(join(here, "fixtures", "rfc9964-mldsa65-vector.json"), "utf-8"),
) as {
  alg: string;
  seed_hex: string;
  jwk: { kid: string; kty: string; alg: string; pub: string };
  thumbprint_input: string;
  jws: string;
  raw_to_be_signed_hex: string;
  signature_bytes: number;
  public_key_bytes: number;
};

const encoder = new TextEncoder();

describe("the RFC 9964 vector", () => {
  const seed = Uint8Array.from(Buffer.from(VECTOR.seed_hex, "hex"));

  it("derives pub and the thumbprint kid from seed_hex", () => {
    expect(seed.length).toBe(SEED_BYTES);
    const pair = keyPairFromSeed(seed);
    expect(pair.publicKey.length).toBe(VECTOR.public_key_bytes);
    expect(PUBLIC_KEY_BYTES).toBe(VECTOR.public_key_bytes);
    expect(b64urlEncode(pair.publicKey)).toBe(VECTOR.jwk.pub);
    // RFC 7638: {"alg","kty","pub"} in that order, no whitespace.
    expect(JSON.stringify({ alg: ALG, kty: KTY, pub: VECTOR.jwk.pub })).toBe(
      VECTOR.thumbprint_input,
    );
    expect(pair.kid).toBe(VECTOR.jwk.kid);
    expect(jwkThumbprint(VECTOR.jwk)).toBe(VECTOR.jwk.kid);
    expect(publicJwk(pair)).toEqual({
      kty: VECTOR.jwk.kty,
      alg: VECTOR.jwk.alg,
      pub: VECTOR.jwk.pub,
      kid: VECTOR.jwk.kid,
    });
  });

  it("verifies the vector JWS (its payload is not JSON)", () => {
    const [h, p, s] = VECTOR.jws.split(".");
    expect(Buffer.from(`${h}.${p}`, "ascii").toString("hex")).toBe(
      VECTOR.raw_to_be_signed_hex,
    );
    expect(b64urlDecode(s!).length).toBe(VECTOR.signature_bytes);
    expect(SIGNATURE_BYTES).toBe(VECTOR.signature_bytes);
    const verified = verifyCompact(VECTOR.jws, () => publicKeyFromJwk(VECTOR.jwk));
    expect(verified.header["alg"]).toBe(ALG);
    expect(new TextDecoder().decode(verified.payload)).toBe(
      Buffer.from(p!, "base64url").toString("utf-8"),
    );
  });

  it("a one-bit change to the vector JWS no longer verifies", () => {
    const [h, p, s] = VECTOR.jws.split(".");
    const sig = b64urlDecode(s!);
    sig[100] = sig[100]! ^ 0x01;
    const tampered = `${h}.${p}.${b64urlEncode(sig)}`;
    expect(() => verifyCompact(tampered, () => publicKeyFromJwk(VECTOR.jwk))).toThrow(
      JwsVerifyError,
    );
  });

  it("signs with the vector key and verifies its own signature", () => {
    const pair = keyPairFromSeed(seed);
    const jws = signCompact({ kid: pair.kid }, encoder.encode("own message"), pair.secretKey);
    const verified = verifyCompact(jws, () => publicKeyFromJwk(VECTOR.jwk));
    expect(verified.header).toEqual({ alg: ALG, kid: VECTOR.jwk.kid });
    expect(new TextDecoder().decode(verified.payload)).toBe("own message");
  });
});

describe("ML-DSA-65 sign / verify", () => {
  it("round-trips a JWT, and signing is hedged (two signatures, both valid)", () => {
    const pair = generateKeyPair();
    const claims = { iss: "agent", aud: "https://as.oid4pay.com/oauth/par" };
    const a = signJwt({ typ: "JWT", kid: pair.kid }, claims, pair.secretKey);
    const b = signJwt({ typ: "JWT", kid: pair.kid }, claims, pair.secretKey);
    const [ah, ap, as] = a.split(".");
    const [bh, bp, bs] = b.split(".");
    expect(ah).toBe(bh);
    expect(ap).toBe(bp);
    expect(as).not.toBe(bs);
    for (const jws of [a, b]) {
      const v = verifyCompact(jws, () => pair.publicKey);
      expect(JSON.parse(new TextDecoder().decode(v.payload))).toEqual(claims);
    }
    expect(b64urlDecode(as!).length).toBe(SIGNATURE_BYTES);
  });

  it("keeps the member order of a header that names alg, and writes alg first otherwise", () => {
    const pair = generateKeyPair();
    const ordered = signCompact({ typ: "kb+jwt", alg: ALG, jwk: { kty: KTY } }, encoder.encode("{}"), pair.secretKey);
    expect(Buffer.from(ordered.split(".")[0]!, "base64url").toString()).toBe(
      `{"typ":"kb+jwt","alg":"ML-DSA-65","jwk":{"kty":"AKP"}}`,
    );
    const prepended = signCompact({ typ: "JWT" }, encoder.encode("{}"), pair.secretKey);
    expect(Buffer.from(prepended.split(".")[0]!, "base64url").toString()).toBe(
      `{"alg":"ML-DSA-65","typ":"JWT"}`,
    );
    expect(() => signCompact({ alg: "EdDSA" }, encoder.encode("{}"), pair.secretKey)).toThrow(
      /ML-DSA-65 only/,
    );
  });

  it("verify answers false (never throws) on wrong lengths, a wrong key or another message", () => {
    const pair = generateKeyPair();
    const other = generateKeyPair();
    const msg = encoder.encode("m");
    const sig = sign(msg, pair.secretKey);
    expect(verify(sig, msg, pair.publicKey)).toBe(true);
    expect(verify(sig, encoder.encode("n"), pair.publicKey)).toBe(false);
    expect(verify(sig, msg, other.publicKey)).toBe(false);
    expect(verify(sig.slice(1), msg, pair.publicKey)).toBe(false);
    expect(verify(sig, msg, pair.publicKey.slice(1))).toBe(false);
    expect(verify(new Uint8Array(64), msg, new Uint8Array(32))).toBe(false);
  });

  it("a private JWK round-trips through its seed, and a pub from another seed is refused", () => {
    const pair = generateKeyPair();
    const jwk = privateJwk(pair);
    expect(Object.keys(jwk)).toEqual(["kty", "alg", "pub", "kid", "priv"]);
    expect(b64urlDecode(jwk.priv).length).toBe(SEED_BYTES);
    const back = keyPairFromPrivateJwk(jwk);
    expect(b64urlEncode(back.publicKey)).toBe(jwk.pub);
    const forged = { ...jwk, pub: b64urlEncode(generateKeyPair().publicKey) };
    expect(() => keyPairFromPrivateJwk(forged)).toThrow(/does not match/);
  });
});

describe("refusals", () => {
  const claims = { iss: "agent", aud: "https://as.oid4pay.com/oauth/par" };

  it.each(["EdDSA", "ES256", "RS256", "HS256"] as const)(
    "a real %s JWS is refused at the alg gate; the key resolver never runs",
    (alg) => {
      const jws = classicalJwt(alg, { typ: "JWT" }, claims);
      const resolver = vi.fn(() => generateKeyPair().publicKey);
      let caught: unknown;
      try {
        verifyCompact(jws, resolver);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(JwsVerifyError);
      expect((caught as JwsVerifyError).code).toBe("algorithm_disallowed");
      expect(resolver).not.toHaveBeenCalled();
    },
  );

  it("alg=none is refused at the alg gate", () => {
    const resolver = vi.fn(() => generateKeyPair().publicKey);
    expect(() => verifyCompact(noneJwt({ typ: "JWT" }, claims), resolver)).toThrow(
      expect.objectContaining({ code: "algorithm_disallowed" }),
    );
    expect(resolver).not.toHaveBeenCalled();
  });

  it.each(["OKP", "EC"] as const)("a real kty %s JWK is refused wherever a JWK is accepted", (kty) => {
    const jwk = classicalPublicJwk(kty);
    expect(() => publicKeyFromJwk(jwk)).toThrow(MlDsaKeyError);
    expect(() => publicKeyFromJwk(jwk)).toThrow(/kty "(OKP|EC)" is refused/);
    expect(() => jwkThumbprint(jwk)).toThrow(MlDsaKeyError);
    expect(() => keyPairFromPrivateJwk({ ...jwk, d: "AAAA" })).toThrow(MlDsaKeyError);
  });

  it("refuses an AKP JWK of another alg, the RFC 9421 spelling, a short pub and a public JWK holding priv", () => {
    const jwk = publicJwk(generateKeyPair());
    expect(() => publicKeyFromJwk({ ...jwk, alg: "ML-DSA-44" })).toThrow(/alg "ML-DSA-44" is refused/);
    expect(() => publicKeyFromJwk({ ...jwk, alg: HTTP_SIG_ALG })).toThrow(/is refused/);
    expect(() => publicKeyFromJwk({ ...jwk, pub: jwk.pub.slice(0, 40) })).toThrow(/1952 bytes/);
    expect(() => publicKeyFromJwk({ ...jwk, priv: "AAAA" })).toThrow(/carries priv/);
  });

  it("b64urlDecode is strict: padding, the standard alphabet and a dangling character are refused", () => {
    expect(b64urlDecode("AQID")).toEqual(Uint8Array.from([1, 2, 3]));
    for (const bad of ["AQI=", "A+B/", "AQIDB", "AQ ID"]) {
      expect(() => b64urlDecode(bad)).toThrow(MlDsaKeyError);
    }
  });
});
