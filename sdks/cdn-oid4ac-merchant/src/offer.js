/**
 * Browser-side RFC 9421 verifier (subset).
 *
 * Verifies detached HTTP Message Signatures over an offer body. The
 * bundle stays Node-free: SHA-256 comes from the Web Crypto API and the
 * signature check from the bundled ML-DSA-65 verifier (./mldsa.js),
 * because WebCrypto has no ML-DSA.
 *
 * OID4Pay offers are signed with ml-dsa-65 only. ed25519 and
 * ecdsa-p256-sha256 are refused at the algorithm gate like any other alg.
 */

import { OfferVerifyError } from "./errors.js";
import { b64urlEncode } from "./jwk.js";
import {
  ALG as ML_DSA_65,
  HTTP_SIG_ALG,
  KTY as AKP,
  publicKeyFromJwk,
  verify as mlDsaVerify,
} from "./mldsa.js";

const ALLOWED_ALGS = new Set([HTTP_SIG_ALG]);
export const DEFAULT_OFFER_CREATED_SKEW_SECONDS = 60;
const REQUIRED_COMPONENTS = ["@method", "@target-uri", "@authority"];

function canonicalStringify(value) {
  if (value === null || value === undefined) {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalStringify).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export async function canonicalOfferDigest(body) {
  const canonical = canonicalStringify(body);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  return b64urlEncode(new Uint8Array(digest));
}

function parseSignatureInput(header) {
  if (typeof header !== "string" || !header.includes("=")) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Signature-Input header is malformed",
    );
  }
  const eq = header.indexOf("=");
  const label = header.slice(0, eq).trim();
  const rhs = header.slice(eq + 1).trim();
  if (!label || !rhs.startsWith("(")) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Signature-Input missing '(' after label",
    );
  }
  const close = rhs.indexOf(")");
  if (close === -1) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "Signature-Input missing ')'",
    );
  }
  const componentsBlob = rhs.slice(1, close);
  const components = componentsBlob
    .split(/\s+/)
    .map((s) => s.trim().replace(/^"(.*)"$/, "$1"))
    .filter(Boolean);
  const paramsBlob = rhs.slice(close + 1).replace(/^;/, "").trim();
  const params = {};
  if (paramsBlob) {
    for (const pair of paramsBlob.split(";")) {
      const p = pair.trim();
      if (!p.includes("=")) continue;
      const idx = p.indexOf("=");
      const k = p.slice(0, idx).trim();
      let v = p.slice(idx + 1).trim();
      if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
        v = v.slice(1, -1);
      }
      params[k] = v;
    }
  }
  return { label, components, params };
}

// Decode an RFC 9421 base64 (not base64url) blob to bytes. A malformed
// blob makes atob throw a raw DOMException; convert it to a typed
// offer_signature_malformed so a caller catching OfferVerifyError gets a
// clean verify rejection instead of an uncaught exception.
function decodeBase64Bytes(blob, context) {
  const std = blob.replace(/-/g, "+").replace(/_/g, "/");
  const padded = std + "=".repeat((4 - (std.length % 4)) % 4);
  let decoded;
  try {
    decoded = atob(padded);
  } catch {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      `${context} is not valid base64`,
    );
  }
  const out = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i++) out[i] = decoded.charCodeAt(i);
  return out;
}

function parseSignatureHeader(header, label) {
  const prefix = `${label}=:`;
  if (!header.startsWith(prefix) || !header.endsWith(":")) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      `Signature header does not match ${label}=:<base64>:`,
    );
  }
  const blob = header.slice(prefix.length, -1);
  // base64 (not base64url) per RFC 9421 section 2.3.4.
  return decodeBase64Bytes(blob, "Signature header");
}

function parseContentDigest(header) {
  if (typeof header !== "string") {
    throw new OfferVerifyError("offer_signature_malformed", "Content-Digest header missing");
  }
  for (const piece of header.split(",").map((p) => p.trim())) {
    if (piece.startsWith("sha-256=:") && piece.endsWith(":")) {
      const blob = piece.slice("sha-256=:".length, -1);
      return decodeBase64Bytes(blob, "Content-Digest");
    }
  }
  throw new OfferVerifyError(
    "offer_signature_malformed",
    "Content-Digest does not contain a sha-256 entry",
  );
}

function normaliseAuthority(targetUri) {
  const url = new URL(targetUri);
  let a = url.host.toLowerCase();
  if (url.protocol === "https:" && a.endsWith(":443")) a = a.slice(0, -":443".length);
  else if (url.protocol === "http:" && a.endsWith(":80")) a = a.slice(0, -":80".length);
  return a;
}

function buildSignatureBase({ components, params, method, targetUri, contentType, contentDigestHeader }) {
  const url = new URL(targetUri);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      `targetUri must be an absolute http(s) URL, got ${targetUri}`,
    );
  }
  const authority = normaliseAuthority(targetUri);
  const lines = [];
  for (const c of components) {
    const name = c.toLowerCase();
    if (name === "@method") lines.push(`"@method": ${method.toUpperCase()}`);
    else if (name === "@target-uri") lines.push(`"@target-uri": ${targetUri}`);
    else if (name === "@authority") lines.push(`"@authority": ${authority}`);
    else if (name === "content-type") lines.push(`"content-type": ${contentType}`);
    else if (name === "content-digest")
      lines.push(`"content-digest": ${contentDigestHeader}`);
    else
      throw new OfferVerifyError(
        "offer_signature_malformed",
        `signature input names unsupported component ${c}`,
      );
  }
  const componentsSerialised = components.map((c) => `"${c}"`).join(" ");
  const pieces = [];
  for (const [k, v] of Object.entries(params)) {
    if (k === "created" || k === "expires") pieces.push(`${k}=${v}`);
    else pieces.push(`${k}="${v}"`);
  }
  let sigParams = `(${componentsSerialised})`;
  if (pieces.length > 0) sigParams = `${sigParams};${pieces.join(";")}`;
  lines.push(`"@signature-params": ${sigParams}`);
  return new TextEncoder().encode(lines.join("\n"));
}

// A JWKS member a signature may be checked against: no `use` other than
// "sig" and no `key_ops` that leave out "verify".
function isSigningMember(key) {
  if (typeof key.use === "string" && key.use !== "sig") return false;
  if (Array.isArray(key.key_ops) && !key.key_ops.includes("verify")) return false;
  return true;
}

// Resolve the keyid to the merchant's ML-DSA-65 public key. A JWKS may
// carry other keys (an X25519 `use: "enc"` key, a key kept for another
// protocol), so the keyset is parsed by skipping: members that are not
// signing keys are passed over, and only the key the keyid names must be
// an AKP ML-DSA-65 key. Refusing the whole JWKS for one foreign member
// would break verification the day a merchant publishes an enc key.
function resolveOfferKey(jwks, keyid) {
  const keys = jwks && Array.isArray(jwks.keys) ? jwks.keys : [];
  const named = keys.filter((k) => k !== null && typeof k === "object" && k.kid === keyid);
  const signing = named.filter(isSigningMember);
  if (signing.length === 0) {
    throw new OfferVerifyError(
      "offer_keyid_unknown",
      named.length === 0
        ? `merchant JWKS does not contain a key with kid=${JSON.stringify(keyid)}`
        : `merchant JWKS key kid=${JSON.stringify(keyid)} is not a signing key`,
    );
  }
  const jwk = signing.find((k) => k.kty === AKP) ?? signing[0];
  if (jwk.kty !== AKP) {
    throw new OfferVerifyError(
      "offer_alg_mismatch",
      `JWK kid=${JSON.stringify(keyid)} is kty=${JSON.stringify(jwk.kty)}; only ${AKP} ${ML_DSA_65} keys verify signed offers`,
    );
  }
  if (jwk.alg !== ML_DSA_65) {
    throw new OfferVerifyError(
      "offer_alg_mismatch",
      `JWK kid=${JSON.stringify(keyid)} alg=${JSON.stringify(jwk.alg)} does not match the signature alg ${JSON.stringify(HTTP_SIG_ALG)}; the JWK must say ${JSON.stringify(ML_DSA_65)}`,
    );
  }
  try {
    return publicKeyFromJwk(jwk);
  } catch (err) {
    throw new OfferVerifyError(
      "offer_signature_invalid",
      `ML-DSA-65 public key import failed: ${err.message}`,
    );
  }
}

/** An offer signature may live this long at most: `expires - created`. */
export const MAX_OFFER_SIGNATURE_LIFETIME_SECONDS = 300;
/** A catalog signature may live this long at most. */
export const MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS = 600;

export async function verifyOffer(offerBody, signatureHeaders, merchantJwks, options) {
  return verifySignedBody(
    offerBody,
    signatureHeaders,
    merchantJwks,
    options,
    MAX_OFFER_SIGNATURE_LIFETIME_SECONDS,
  );
}

/**
 * The signed-offer pipeline with a ceiling on the signature lifetime. A
 * catalog is verified by it too, with the longer catalog ceiling; the
 * ceiling is not a public option. `merchantJwks` is the JWKS or an async
 * loader that returns it: the loader runs after the Signature-Input
 * parse, the algorithm gate and the other header checks, so a signature
 * that is refused on its face costs no network call.
 */
export async function verifySignedBody(
  offerBody,
  signatureHeaders,
  merchantJwks,
  options,
  maxLifetimeSeconds,
) {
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
  const { label, components, params } = parseSignatureInput(signatureHeaders.signatureInput);
  for (const k of ["created", "expires", "keyid", "alg"]) {
    if (!(k in params)) {
      throw new OfferVerifyError(
        "offer_signature_malformed",
        `Signature-Input missing required parameter ${k}`,
      );
    }
  }
  const created = Number.parseInt(params.created, 10);
  const expires = Number.parseInt(params.expires, 10);
  if (!Number.isFinite(created) || !Number.isFinite(expires)) {
    throw new OfferVerifyError(
      "offer_signature_malformed",
      "created / expires must be integers",
    );
  }
  const alg = params.alg;
  if (!ALLOWED_ALGS.has(alg)) {
    throw new OfferVerifyError(
      "offer_alg_rejected",
      `alg ${JSON.stringify(alg)} is not in the signed-offer algorithm whitelist; OID4Pay offers are signed with ml-dsa-65 only`,
    );
  }
  const skew = options.createdSkewSeconds ?? DEFAULT_OFFER_CREATED_SKEW_SECONDS;
  const wall = options.now ?? Math.floor(Date.now() / 1000);
  if (expires - created > maxLifetimeSeconds) {
    throw new OfferVerifyError(
      "offer_signature_lifetime_exceeded",
      `offer signature lives ${expires - created}s (created=${created}, expires=${expires}); at most ${maxLifetimeSeconds}s is accepted`,
    );
  }
  if (expires <= wall) {
    throw new OfferVerifyError(
      "offer_signature_expired",
      `offer signature expired at ${expires} (now=${wall})`,
    );
  }
  if (created > wall + skew) {
    throw new OfferVerifyError(
      "offer_signature_created_in_future",
      `created ${created} is more than ${skew}s ahead of now=${wall}`,
    );
  }
  const componentSet = new Set(components.map((c) => c.toLowerCase()));
  for (const r of REQUIRED_COMPONENTS) {
    if (!componentSet.has(r)) {
      throw new OfferVerifyError(
        "offer_signature_malformed",
        `signature input missing required component ${r}`,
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
  const computed = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonicalStringify(offerBody)),
  );
  const computedBytes = new Uint8Array(computed);
  if (
    expectedDigest.length !== computedBytes.length ||
    !expectedDigest.every((b, i) => b === computedBytes[i])
  ) {
    throw new OfferVerifyError(
      "offer_body_digest_mismatch",
      "Content-Digest does not match the offer body canonical SHA-256",
    );
  }

  if (options.expectedTargetUri !== signatureHeaders.targetUri) {
    throw new OfferVerifyError(
      "offer_target_uri_mismatch",
      `signature target_uri ${signatureHeaders.targetUri} does not match expected ${options.expectedTargetUri}`,
    );
  }

  const keyid = params.keyid;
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
  const signature = parseSignatureHeader(signatureHeaders.signature, label);
  if (!mlDsaVerify(signature, signatureBase, publicKey)) {
    throw new OfferVerifyError(
      "offer_signature_invalid",
      "ML-DSA-65 signature did not verify",
    );
  }
  return {
    keyid,
    alg,
    created,
    expires,
    bodyDigest: b64urlEncode(computedBytes),
    method: method.toUpperCase(),
    targetUri: signatureHeaders.targetUri,
    authority: normaliseAuthority(signatureHeaders.targetUri),
  };
}
