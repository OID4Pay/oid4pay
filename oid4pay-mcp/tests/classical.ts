// Test helpers for the ML-DSA-65-only verifiers.
//
// The refusal tests need REAL classical signatures (an Ed25519 EdDSA
// JWS, a P-256 ES256 JWS, an RS256 JWS, an HMAC one) and REAL classical
// JWKs, so a refusal proves the alg or key gate fired, not that a
// garbage signature failed. They are made with node:crypto; nothing in
// the package signs or verifies through a classical algorithm.
//
// decodeJwt / decodeProtectedHeader read a token WITHOUT verifying it,
// for assertions on wire shapes.

import {
  createHmac,
  generateKeyPairSync,
  sign as nodeSign,
  type KeyObject,
} from "node:crypto";

import {
  decodeJwtHeaderUnverified,
  decodeJwtPayloadUnverified,
} from "../src/lib/jwtStrict.js";

export const decodeJwt = decodeJwtPayloadUnverified;
export const decodeProtectedHeader = decodeJwtHeaderUnverified;

export type ClassicalAlg = "EdDSA" | "ES256" | "RS256" | "HS256";

export interface ClassicalKey {
  alg: ClassicalAlg;
  privateKey: KeyObject | Buffer;
  /** The public JWK as node exports it ({kty: OKP | EC | RSA, ...}); none for HMAC. */
  publicJwk?: Record<string, unknown>;
}

export function classicalKey(alg: ClassicalAlg): ClassicalKey {
  switch (alg) {
    case "EdDSA": {
      const { privateKey, publicKey } = generateKeyPairSync("ed25519");
      return { alg, privateKey, publicJwk: { ...publicKey.export({ format: "jwk" }), alg } };
    }
    case "ES256": {
      const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
      return { alg, privateKey, publicJwk: { ...publicKey.export({ format: "jwk" }), alg } };
    }
    case "RS256": {
      const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
      return { alg, privateKey, publicJwk: { ...publicKey.export({ format: "jwk" }), alg } };
    }
    case "HS256":
      return { alg, privateKey: Buffer.from("hmac-secret-bytes-32-chars-long!!", "utf-8") };
  }
}

/** A real public JWK of kty OKP (Ed25519) or EC (P-256). */
export function classicalPublicJwk(kty: "OKP" | "EC"): Record<string, unknown> {
  return classicalKey(kty === "OKP" ? "EdDSA" : "ES256").publicJwk!;
}

function b64url(value: Buffer | string): string {
  return Buffer.from(value).toString("base64url");
}

/** A real classical signature over ASCII(header "." payload). */
export function classicalSign(key: ClassicalKey, signingInput: string): Buffer {
  const data = Buffer.from(signingInput, "ascii");
  switch (key.alg) {
    case "EdDSA":
      return nodeSign(null, data, key.privateKey as KeyObject);
    case "ES256":
      // JWS ES256 is the raw r || s form (RFC 7518 section 3.4).
      return nodeSign("sha256", data, {
        key: key.privateKey as KeyObject,
        dsaEncoding: "ieee-p1363",
      });
    case "RS256":
      return nodeSign("sha256", data, key.privateKey as KeyObject);
    case "HS256":
      return createHmac("sha256", key.privateKey as Buffer).update(data).digest();
  }
}

/**
 * A compact JWS whose header names the classical alg, signed for real.
 * The header keeps the caller's member order with `alg` written first
 * unless the caller placed it.
 */
export function classicalJwt(
  alg: ClassicalAlg,
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  key: ClassicalKey = classicalKey(alg),
): string {
  const full = "alg" in header ? { ...header, alg } : { alg, ...header };
  const h = b64url(JSON.stringify(full));
  const p = b64url(JSON.stringify(claims));
  return `${h}.${p}.${b64url(classicalSign(key, `${h}.${p}`))}`;
}

/** An unsigned alg=none JWS (empty signature segment). */
export function noneJwt(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
): string {
  const h = b64url(JSON.stringify({ ...header, alg: "none" }));
  const p = b64url(JSON.stringify(claims));
  return `${h}.${p}.`;
}
