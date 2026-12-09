// ML-DSA-65 verification in the CDN bundle against the RFC 9964
// Appendix A vector (tests/vectors), plus round trips and refusals: the vector's public
// key and thumbprint come from its seed, its signature verifies over the
// published signing input, a signature from noble verifies, and an OKP
// or EC JWK is refused wherever the bundle accepts a JWK.

import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  ALG,
  MlDsaKeyError,
  PUBLIC_KEY_BYTES,
  SIGNATURE_BYTES,
  jwkThumbprint,
  publicKeyFromJwk,
  verify,
} from "../src/mldsa.js";
import { jktThumbprint } from "../src/jwk.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const VECTOR = JSON.parse(
  readFileSync(resolve(HERE, "vectors/rfc9964-mldsa65.json"), "utf-8"),
);

const b64url = (bytes) => Buffer.from(bytes).toString("base64url");
const fromB64url = (value) => new Uint8Array(Buffer.from(value, "base64url"));

test("vector: the public key and thumbprint (kid) derive from the seed", async () => {
  const { publicKey } = ml_dsa65.keygen(new Uint8Array(Buffer.from(VECTOR.seed_hex, "hex")));
  assert.equal(publicKey.length, VECTOR.public_key_bytes);
  assert.equal(b64url(publicKey), VECTOR.jwk.pub);
  assert.equal(`{"alg":"${ALG}","kty":"AKP","pub":"${VECTOR.jwk.pub}"}`, VECTOR.thumbprint_input);
  assert.equal(await jwkThumbprint(VECTOR.jwk), VECTOR.jwk.kid);
  assert.equal(await jktThumbprint(VECTOR.jwk), VECTOR.jwk.kid);
});

test("vector: the JWS signature verifies over exactly the published signing input", () => {
  const [h, p, s] = VECTOR.jws.split(".");
  const signingInput = new TextEncoder().encode(`${h}.${p}`);
  assert.equal(Buffer.from(signingInput).toString("hex"), VECTOR.raw_to_be_signed_hex);
  const signature = fromB64url(s);
  assert.equal(signature.length, VECTOR.signature_bytes);
  const publicKey = publicKeyFromJwk(VECTOR.jwk);
  assert.equal(verify(signature, signingInput, publicKey), true);
  const otherInput = new TextEncoder().encode(`${h}.${b64url(Buffer.from("another payload"))}`);
  assert.equal(verify(signature, otherInput, publicKey), false);
});

test("round trip: noble signatures verify; they are hedged and 3309 bytes", () => {
  const { publicKey, secretKey } = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  const message = new TextEncoder().encode("signature base");
  const first = ml_dsa65.sign(message, secretKey);
  const second = ml_dsa65.sign(message, secretKey);
  assert.equal(first.length, SIGNATURE_BYTES);
  assert.notEqual(b64url(first), b64url(second));
  assert.equal(verify(first, message, publicKey), true);
  assert.equal(verify(second, message, publicKey), true);
  const loaded = publicKeyFromJwk({ kty: "AKP", alg: ALG, pub: b64url(publicKey), kid: "k" });
  assert.equal(verify(first, message, loaded), true);
});

test("verify is false, never a throw, for wrong lengths", () => {
  const { publicKey, secretKey } = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  const message = new Uint8Array([7]);
  const signature = ml_dsa65.sign(message, secretKey);
  assert.equal(verify(signature.slice(1), message, publicKey), false);
  assert.equal(verify(signature, message, publicKey.slice(1)), false);
  assert.equal(verify(new Uint8Array(SIGNATURE_BYTES), message, new Uint8Array(PUBLIC_KEY_BYTES)), false);
});

test("OKP and EC JWKs are refused wherever the bundle accepts a JWK", async () => {
  const okp = { ...generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }), alg: "EdDSA" };
  const ec = {
    ...generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ format: "jwk" }),
    alg: "ES256",
  };
  for (const jwk of [okp, ec]) {
    assert.throws(() => publicKeyFromJwk(jwk), MlDsaKeyError);
    await assert.rejects(() => jwkThumbprint(jwk), MlDsaKeyError);
    await assert.rejects(() => jktThumbprint(jwk), MlDsaKeyError);
  }
});

test("an AKP JWK with the HTTP spelling of the alg, a short or padded pub, or private material is refused", () => {
  const { publicKey } = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
  const jwk = { kty: "AKP", alg: ALG, pub: b64url(publicKey) };
  assert.throws(() => publicKeyFromJwk({ ...jwk, alg: "ml-dsa-65" }), MlDsaKeyError);
  assert.throws(() => publicKeyFromJwk({ ...jwk, pub: jwk.pub.slice(0, 100) }), MlDsaKeyError);
  assert.throws(() => publicKeyFromJwk({ ...jwk, pub: `${jwk.pub}=` }), MlDsaKeyError);
  assert.throws(() => publicKeyFromJwk({ ...jwk, priv: "AAAA" }), /private material/);
});
