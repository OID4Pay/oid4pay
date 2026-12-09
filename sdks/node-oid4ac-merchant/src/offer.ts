/**
 * RFC 9421 HTTP Message Signature verifier for signed offers (Node).
 *
 * Implements the wire shape every signer and verifier in the OID4Pay
 * ecosystem honours.
 *
 * Signed-offer algorithm whitelist: `ml-dsa-65` only. The RFC 9421 `alg`
 * parameter is the lowercase `ml-dsa-65`; the keyid resolves to an AKP JWK
 * whose JOSE `alg` is `ML-DSA-65` (RFC 9964), and neither spelling stands
 * in for the other. The signature is pure ML-DSA-65 with the empty
 * context over the signature base: 3309 bytes, carried as sf-binary.
 *
 * Refused: ed25519 and ecdsa-p256-sha256 (an offer signed with them is
 * refused; the merchant signs with an ML-DSA-65 key), hmac-sha256 (no shared-secret
 * model across organisations), rsa-pss-sha512 (superseded by ml-dsa-65).
 */

import { createHash } from "node:crypto";
import { OfferVerifyError } from "./errors.js";
import type { JWKSet } from "./jwk.js";
import {
  ALG as ML_DSA_65,
  HTTP_SIG_ALG,
  KTY as AKP,
  publicKeyFromJwk,
  verify as mlDsaVerify,
} from "./mldsa.js";

export const OFFER_SIGNATURE_ALG_ALLOWLIST: ReadonlySet<string> = new Set([HTTP_SIG_ALG]);

export const DEFAULT_OFFER_CREATED_SKEW_SECONDS = 60;

export const REQUIRED_SIG_INPUT_COMPONENTS = [
  "@method",
  "@target-uri",
  "@authority",
] as const;

export interface OfferSignatureHeaders {
  signatureInput: string;
  signature: string;
  contentDigest: string;
  contentType?: string;
  method?: string;
  targetUri: string;
}

export interface VerifyOfferOptions {
  /**
   * The URL the caller fetched the offer from. Required: the signature
   * must be bound to the URL the caller asked for, so a valid offer
   * for another URL is refused.
   */
  expectedTargetUri?: string;
  now?: number;
  createdSkewSeconds?: number;
}

/** An offer signature may live this long at most: `expires - created`. */
export const MAX_OFFER_SIGNATURE_LIFETIME_SECONDS = 300;
/** A catalog signature may live this long at most. */
export const MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS = 600;

export interface VerifiedOffer {
  keyid: string;
  alg: string;
  created: number;
  expires: number;
  bodyDigest: string;
  method: string;
  targetUri: string;
  authority: string;
}

// -------------------------------------------------------------------------
// Canonical body digest over the RFC 8785 JSON
// -------------------------------------------------------------------------

function sortedJsonStringify(value: unknown): string {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    if (Array.isArray(value)) {
      return `[${value.map((v) => sortedJsonStringify(v)).join(",")}]`;
    }
    return JSON.stringify(value);
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(
    ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
  );
  const inner = entries
    .map(([k, v]) => `${JSON.stringify(k)}:${sortedJsonStringify(v)}`)
    .join(",");
  return `{${inner}}`;
}

export function canonicalOfferDigest(offerBody: unknown): string {
  const canonical = sortedJsonStringify(offerBody);
  const digest = createHash("sha256").update(canonical, "utf-8").digest();
  return digest.toString("base64url");
}

// -------------------------------------------------------------------------
// Signature-Input + Signature + Content-Digest header parsing
// -------------------------------------------------------------------------

export interface ParsedSignatureInput {
  label: string;
  components: string[];
  params: Record<string, string>;
}

export function parseSignatureInput(headerValue: string): ParsedSignatureInput {
  if (typeof headerValue !== "string" || !headerValue.includes("=")) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Signature-Input header is malformed",
    );
  }
  const eq = headerValue.indexOf("=");
  const label = headerValue.slice(0, eq).trim();
  const rhs = headerValue.slice(eq + 1).trim();
  if (label.length === 0 || !rhs.startsWith("(")) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Signature-Input header missing '(' after label",
    );
  }
  const closeIdx = rhs.indexOf(")");
  if (closeIdx === -1) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Signature-Input header missing ')' for covered components",
    );
  }
  const componentsBlob = rhs.slice(1, closeIdx);
  const components = componentsBlob
    .split(/\s+/)
    .map((item) => item.trim().replace(/^"(.*)"$/, "$1"))
    .filter((item) => item.length > 0);

  const paramsBlob = rhs.slice(closeIdx + 1).replace(/^;/, "").trim();
  const params: Record<string, string> = {};
  if (paramsBlob.length > 0) {
    for (const pair of paramsBlob.split(";")) {
      const trimmed = pair.trim();
      if (trimmed.length === 0 || !trimmed.includes("=")) {
        continue;
      }
      const idx = trimmed.indexOf("=");
      const key = trimmed.slice(0, idx).trim();
      let raw = trimmed.slice(idx + 1).trim();
      if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
        raw = raw.slice(1, -1);
      }
      params[key] = raw;
    }
  }
  return { label, components, params };
}

export function parseSignatureHeader(
  headerValue: string,
  label: string,
): Uint8Array {
  const prefix = `${label}=:`;
  if (
    typeof headerValue !== "string" ||
    !headerValue.startsWith(prefix) ||
    !headerValue.endsWith(":")
  ) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      `Signature header does not match expected shape ${label}=:<base64>:`,
    );
  }
  const blob = headerValue.slice(prefix.length, -1);
  try {
    return new Uint8Array(Buffer.from(blob, "base64"));
  } catch (err) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      `Signature header base64 decode failed: ${(err as Error).message}`,
    );
  }
}

export function parseContentDigest(headerValue: string): Uint8Array {
  if (typeof headerValue !== "string") {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Content-Digest header missing",
    );
  }
  for (const piece of headerValue.split(",").map((p) => p.trim())) {
    if (piece.startsWith("sha-256=:") && piece.endsWith(":")) {
      const blob = piece.slice("sha-256=:".length, -1);
      try {
        return new Uint8Array(Buffer.from(blob, "base64"));
      } catch (err) {
        throw new OfferVerifyError(
          "offer_signature_malformed",
          `Content-Digest sha-256 base64 decode failed: ${(err as Error).message}`,
        );
      }
    }
  }
  throw new OfferVerifyError(
    "offer_signature_malformed",
    "Content-Digest header does not contain a sha-256 entry",
  );
}

// -------------------------------------------------------------------------
// Signature base assembly
// -------------------------------------------------------------------------

function normaliseAuthority(targetUri: string): string {
  const url = new URL(targetUri);
  let authority = url.host.toLowerCase();
  if (url.protocol === "https:" && authority.endsWith(":443")) {
    authority = authority.slice(0, -":443".length);
  } else if (url.protocol === "http:" && authority.endsWith(":80")) {
    authority = authority.slice(0, -":80".length);
  }
  return authority;
}

export interface BuildSignatureBaseOptions {
  components: string[];
  params: Record<string, string>;
  method: string;
  targetUri: string;
  contentType: string;
  contentDigestHeader: string;
}

export function buildSignatureBase(options: BuildSignatureBaseOptions): Uint8Array {
  const url = new URL(options.targetUri);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      `targetUri must be an absolute http(s) URL, got ${options.targetUri}`,
    );
  }
  const authority = normaliseAuthority(options.targetUri);

  const lines: string[] = [];
  for (const component of options.components) {
    const name = component.toLowerCase();
    switch (name) {
      case "@method":
        lines.push(`"@method": ${options.method.toUpperCase()}`);
        break;
      case "@target-uri":
        lines.push(`"@target-uri": ${options.targetUri}`);
        break;
      case "@authority":
        lines.push(`"@authority": ${authority}`);
        break;
      case "content-type":
        lines.push(`"content-type": ${options.contentType}`);
        break;
      case "content-digest":
        lines.push(`"content-digest": ${options.contentDigestHeader}`);
        break;
      default:
        throw new OfferVerifyError(
          "offer_signature_malformed",
          `signature input names an unsupported component ${component}`,
        );
    }
  }

  const componentsSerialised = options.components.map((c) => `"${c}"`).join(" ");
  const paramPieces: string[] = [];
  for (const [key, raw] of Object.entries(options.params)) {
    if (key === "created" || key === "expires") {
      paramPieces.push(`${key}=${raw}`);
    } else {
      paramPieces.push(`${key}="${raw}"`);
    }
  }
  let sigParams = `(${componentsSerialised})`;
  if (paramPieces.length > 0) {
    sigParams = `${sigParams};${paramPieces.join(";")}`;
  }
  lines.push(`"@signature-params": ${sigParams}`);

  return new TextEncoder().encode(lines.join("\n"));
}

// -------------------------------------------------------------------------
// Key selection + crypto verification
// -------------------------------------------------------------------------

function isSigningMember(key: Record<string, unknown>): boolean {
  if (typeof key["use"] === "string" && key["use"] !== "sig") {
    return false;
  }
  if (Array.isArray(key["key_ops"]) && !(key["key_ops"] as unknown[]).includes("verify")) {
    return false;
  }
  return true;
}

/**
 * Resolve the keyid to the merchant's ML-DSA-65 public key.
 *
 * A JWKS may carry other keys (an X25519 `use: "enc"` key, a key kept
 * for another protocol), so the keyset is parsed by skipping: members
 * with another kid, and members whose `use` or `key_ops` rule out
 * verifying, are passed over. Only the key the keyid resolves to is
 * judged, and it must be an AKP key with JOSE alg `ML-DSA-65`; an OKP
 * (Ed25519) or EC (P-256) key under that kid is refused.
 */
function resolveOfferKey(jwks: JWKSet, keyid: string): Uint8Array {
  const keys: unknown = (jwks as { keys?: unknown } | null)?.keys;
  const named = (Array.isArray(keys) ? keys : []).filter(
    (k): k is Record<string, unknown> =>
      k !== null && typeof k === "object" && (k as Record<string, unknown>)["kid"] === keyid,
  );
  const signing = named.filter(isSigningMember);
  if (signing.length === 0) {
    throw new OfferVerifyError(
      "offer_keyid_unknown",
      named.length === 0
        ? `merchant JWKS does not contain a key with kid=${JSON.stringify(keyid)}`
        : `merchant JWKS key kid=${JSON.stringify(keyid)} is not a signing key`,
    );
  }
  const jwk = signing.find((k) => k["kty"] === AKP) ?? signing[0]!;
  if (jwk["kty"] !== AKP) {
    throw new OfferVerifyError(
      "offer_alg_mismatch",
      `JWK kid=${JSON.stringify(keyid)} is kty=${JSON.stringify(jwk["kty"])}; only ${AKP} ${ML_DSA_65} keys verify signed offers`,
    );
  }
  if (jwk["alg"] !== ML_DSA_65) {
    throw new OfferVerifyError(
      "offer_alg_mismatch",
      `JWK kid=${JSON.stringify(keyid)} alg=${JSON.stringify(jwk["alg"])} does not match the signature alg ${JSON.stringify(HTTP_SIG_ALG)}; the JWK must say ${JSON.stringify(ML_DSA_65)}`,
    );
  }
  try {
    return publicKeyFromJwk(jwk);
  } catch (err) {
    throw new OfferVerifyError(
      "offer_signature_invalid",
      `ML-DSA-65 public key import failed: ${(err as Error).message}`,
    );
  }
}

// -------------------------------------------------------------------------
// Public entry point
// -------------------------------------------------------------------------

export async function verifyOffer(
  offerBody: unknown,
  signatureHeaders: OfferSignatureHeaders,
  merchantJwks: JWKSet,
  options: VerifyOfferOptions,
): Promise<VerifiedOffer> {
  return verifySignedBody(
    offerBody,
    signatureHeaders,
    merchantJwks,
    options,
    MAX_OFFER_SIGNATURE_LIFETIME_SECONDS,
  );
}

/**
 * A merchant JWKS resolved on first need. The signed-offer pipeline
 * calls it after the Signature-Input parse, the algorithm gate and the
 * other header checks, so a signature that is refused on its face costs
 * no network call.
 */
export type JWKSLoader = () => Promise<JWKSet>;

/**
 * The signed-offer pipeline with a ceiling on the signature lifetime.
 * A catalog is verified by it too, with the longer catalog ceiling; the
 * ceiling is not a public option. The JWKS is either the document or a
 * loader that resolves it once the cheap checks have passed.
 */
export async function verifySignedBody(
  offerBody: unknown,
  signatureHeaders: OfferSignatureHeaders,
  merchantJwks: JWKSet | JWKSLoader,
  options: VerifyOfferOptions,
  maxLifetimeSeconds: number,
): Promise<VerifiedOffer> {
  if (
    options === null ||
    typeof options !== "object" ||
    typeof options.expectedTargetUri !== "string" ||
    options.expectedTargetUri.length === 0
  ) {
    throw new OfferVerifyError(
      "invalid_options",
      "expectedTargetUri is required: pass the URL the offer was fetched from",
    );
  }
  const { label, components, params } = parseSignatureInput(
    signatureHeaders.signatureInput,
  );

  for (const required of ["created", "expires", "keyid", "alg"]) {
    if (!(required in params)) {
      throw new OfferVerifyError(
        "offer_signature_malformed",
        `Signature-Input missing required parameter ${required}`,
      );
    }
  }

  const created = Number.parseInt(params["created"]!, 10);
  const expires = Number.parseInt(params["expires"]!, 10);
  if (!Number.isFinite(created) || !Number.isFinite(expires)) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "created / expires must be integers",
    );
  }

  const alg = params["alg"]!;
  if (!OFFER_SIGNATURE_ALG_ALLOWLIST.has(alg)) {
    throw new OfferVerifyError(
      "offer_alg_rejected",
      `alg ${JSON.stringify(alg)} is not in the signed-offer algorithm whitelist; OID4Pay offers are signed with ${HTTP_SIG_ALG} only`,
    );
  }

  const skew = options.createdSkewSeconds ?? DEFAULT_OFFER_CREATED_SKEW_SECONDS;
  const wallClock = options.now ?? Math.floor(Date.now() / 1000);
  if (expires - created > maxLifetimeSeconds) {
    throw new OfferVerifyError(
      "offer_signature_lifetime_exceeded",
      `offer signature lives ${expires - created}s (created=${created}, expires=${expires}); at most ${maxLifetimeSeconds}s is accepted`,
    );
  }
  if (expires <= wallClock) {
    throw new OfferVerifyError(
      "offer_signature_expired",
      `offer signature expired at ${expires} (now=${wallClock})`,
    );
  }
  if (created > wallClock + skew) {
    throw new OfferVerifyError(
      "offer_signature_created_in_future",
      `offer signature created at ${created} which is more than ${skew}s ahead of now=${wallClock}`,
    );
  }

  const componentSet = new Set(components.map((c) => c.toLowerCase()));
  for (const required of REQUIRED_SIG_INPUT_COMPONENTS) {
    if (!componentSet.has(required)) {
      throw new OfferVerifyError(
        "offer_signature_malformed",
        `signature input is missing required component ${required}`,
      );
    }
  }
  if (!componentSet.has("content-digest") || !componentSet.has("content-type")) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "signature input must cover content-digest and content-type",
    );
  }

  const expectedDigest = parseContentDigest(signatureHeaders.contentDigest);
  const expectedDigestB64Url = Buffer.from(expectedDigest).toString("base64url");
  const computedDigestB64Url = canonicalOfferDigest(offerBody);
  if (computedDigestB64Url !== expectedDigestB64Url) {
    throw new OfferVerifyError(
      "offer_body_digest_mismatch",
      "Content-Digest header does not match the offer body's canonical SHA-256",
    );
  }

  if (options.expectedTargetUri !== signatureHeaders.targetUri) {
    throw new OfferVerifyError(
      "offer_target_uri_mismatch",
      `signature target_uri ${JSON.stringify(signatureHeaders.targetUri)} does not match expected ${JSON.stringify(options.expectedTargetUri)}`,
    );
  }

  const keyid = params["keyid"]!;
  const jwks = typeof merchantJwks === "function" ? await merchantJwks() : merchantJwks;
  const publicKey = resolveOfferKey(jwks, keyid);

  const method = signatureHeaders.method ?? "GET";
  const contentType = signatureHeaders.contentType ?? "application/json";
  const signatureBase = buildSignatureBase({
    components,
    params,
    method,
    targetUri: signatureHeaders.targetUri,
    contentType,
    contentDigestHeader: signatureHeaders.contentDigest,
  });

  const signatureBytes = parseSignatureHeader(signatureHeaders.signature, label);
  if (!mlDsaVerify(signatureBytes, signatureBase, publicKey)) {
    throw new OfferVerifyError(
      "offer_signature_invalid",
      "ML-DSA-65 signature did not verify",
    );
  }

  const authority = normaliseAuthority(signatureHeaders.targetUri);
  return {
    keyid,
    alg,
    created,
    expires,
    bodyDigest: computedDigestB64Url,
    method: method.toUpperCase(),
    targetUri: signatureHeaders.targetUri,
    authority,
  };
}
