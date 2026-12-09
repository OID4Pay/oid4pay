// Test keys for the CDN verifier tests.
//
// A merchant signs offers and catalogs with ML-DSA-65, through
// @noble/post-quantum, the bundle's own dependency. The Ed25519 and
// P-256 keys exist only to make real classical signatures, which the
// verifier must refuse at the algorithm gate. Each key carries the RFC
// 9421 alg it signs under and a sign(bytes) that returns raw signature
// bytes.

import { generateKeyPairSync, randomBytes, sign as cryptoSign } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export function makeMlDsaKey(kid) {
  const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(randomBytes(32)));
  return {
    kid,
    httpAlg: "ml-dsa-65",
    publicJwk: {
      kty: "AKP",
      alg: "ML-DSA-65",
      pub: Buffer.from(publicKey).toString("base64url"),
      kid,
      use: "sig",
    },
    sign: (bytes) => Buffer.from(ml_dsa65.sign(new Uint8Array(bytes), secretKey)),
  };
}

export function makeEd25519Key(kid) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    kid,
    httpAlg: "ed25519",
    publicJwk: { ...publicKey.export({ format: "jwk" }), kid, alg: "EdDSA", use: "sig" },
    sign: (bytes) => cryptoSign(null, bytes, privateKey),
  };
}

export function makeP256Key(kid) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  return {
    kid,
    httpAlg: "ecdsa-p256-sha256",
    publicJwk: { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256", use: "sig" },
    sign: (bytes) => cryptoSign("sha256", bytes, { key: privateKey, dsaEncoding: "ieee-p1363" }),
  };
}

// A merchant JWKS may carry an encryption key like this one: a verifier
// passes over it.
export function makeX25519EncJwk(kid) {
  const { publicKey } = generateKeyPairSync("x25519");
  return { ...publicKey.export({ format: "jwk" }), kid, use: "enc" };
}
