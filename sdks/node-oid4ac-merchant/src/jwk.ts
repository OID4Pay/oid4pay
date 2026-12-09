/**
 * JWK helpers and RFC 7638 thumbprints (Node).
 *
 * The merchant SDK never trusts a presented JWK directly: it computes the
 * canonical thumbprint and compares it to the mandate's `cnf.jkt` binding.
 * OID4AC keys are AKP ML-DSA-65 (RFC 9964), so the thumbprint here covers
 * `alg`, `kty` and `pub` only. The OKP / EC thumbprint the trusted
 * third-party issuer path needs lives with that path in
 * trustedIssuers.ts, so removing the path removes it too.
 */

import { createHash } from "node:crypto";
import { jwkThumbprint } from "./mldsa.js";

export function b64urlEncode(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

export function b64urlDecode(segment: string): Uint8Array {
  return new Uint8Array(Buffer.from(segment, "base64url"));
}

export function sha256B64Url(data: string | Uint8Array): string {
  const bytes = typeof data === "string" ? Buffer.from(data, "ascii") : data;
  const digest = createHash("sha256").update(bytes).digest();
  return digest.toString("base64url");
}

/**
 * A JSON Web Key as accepted on the public verify surface.
 *
 * OID4AC keys are `{"kty":"AKP","alg":"ML-DSA-65","pub":...}` plus `kid`
 * and `use`. `crv`, `x` and `y` are listed for the OKP / EC keys a
 * trusted third-party issuer may publish; the OID4AC
 * verifiers refuse those key types. The shape has no index signature on
 * purpose: a `jose` JWK value (where `kty` is a required string) stays
 * assignable to it with no cast, and every member is still validated at
 * runtime at the point of use.
 */
export interface JsonWebKey {
  kty: string;
  alg?: string;
  kid?: string;
  use?: string;
  key_ops?: string[];
  pub?: string;
  crv?: string;
  x?: string;
  y?: string;
}

/**
 * A JWKS document: the `{ keys: [...] }` shape the Authorization
 * Server and merchants publish.
 */
export interface JWKSet {
  keys: JsonWebKey[];
}

/**
 * RFC 7638 thumbprint of an OID4AC public key: AKP ML-DSA-65 only.
 *
 * The canonical form is `{"alg":"ML-DSA-65","kty":"AKP","pub":"..."}`
 * (members in that order, no whitespace); its SHA-256, unpadded
 * base64url, is the thumbprint. An OKP or EC key throws `MlDsaKeyError`:
 * no such key binds an OID4AC holder.
 */
export function jktThumbprint(jwk: unknown): string {
  return jwkThumbprint(jwk);
}
