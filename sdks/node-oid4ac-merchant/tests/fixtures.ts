/**
 * Shared test fixtures for the Node merchant SDK.
 *
 * Builds a complete SD-JWT VC + KB-JWT presentation and RFC 9421
 * signed offer headers from scratch, so the test suite stays hermetic.
 *
 * OID4Pay signs with ML-DSA-65 only, so the default keys are AKP
 * ML-DSA-65 keys. Ed25519 and P-256 keys stay available so the refusal
 * tests can present real classical signatures (a mandate, KB-JWT or offer
 * signed with a classical algorithm) and prove the verifier
 * refuses them at the algorithm gate rather than at a signature check.
 */

import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import { SignJWT, exportJWK, type JWK } from "jose";
import { jktThumbprint, sha256B64Url } from "../src/jwk.js";
import {
  ALG as ML_DSA_65,
  HTTP_SIG_ALG,
  generateKeyPair,
  privateJwk,
  publicJwk,
  sign as mlDsaSign,
  signJwt,
  type AkpPrivateJwk,
  type AkpPublicJwk,
  type MlDsaKeyPair,
} from "../src/mldsa.js";

export const DEFAULT_AS_ISSUER = "https://as.oid4pay.com";
export const DEFAULT_VCT = "https://schema.oid4pay.com/oid4ac/mandate/v1";
export const DEFAULT_OID4AC_VERSION = "1.0";
export const DEFAULT_MERCHANT_AUDIENCE = "https://shop.example.com";
export const DEFAULT_PRINCIPAL_ID = "test-principal-default";
export const DEFAULT_AGENT_CLIENT_ID = "test-agent-client";
export const DEFAULT_OFFER_BODY = {
  "@context": "https://schema.org",
  "@type": "Offer",
  merchant: "https://shop.example.com",
  price: "25.99",
  priceCurrency: "EUR",
  itemOffered: {
    "@type": "Product",
    sku: "demo-tote",
    name: "Cotton Tote Bag",
  },
};

function b64UrlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function canonicalDigestLocal(body: unknown): string {
  // Sorted-key compact JSON, then SHA-256, then base64url (no padding).
  const canonical = sortedJson(body);
  return createHash("sha256").update(canonical, "utf-8").digest("base64url");
}

function sortedJson(value: unknown): string {
  if (value === null || value === undefined) {
    return JSON.stringify(value ?? null);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => sortedJson(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(
      ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
    );
    return `{${entries
      .map(([k, v]) => `${JSON.stringify(k)}:${sortedJson(v)}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

// -------------------------------------------------------------------------
// Key helpers
// -------------------------------------------------------------------------

/** An OID4AC key: AKP ML-DSA-65. */
export interface MlDsaTestKey {
  kind: "ml-dsa-65";
  kid: string;
  pair: MlDsaKeyPair;
  /** The JWKS entry: kty, alg, pub, kid, use. */
  publicJwk: AkpPublicJwk & { kid: string; use: string };
  /** The stored form: the public members plus priv (the seed). */
  privateJwk: AkpPrivateJwk;
}

/** A classical key, used only to prove the verifiers refuse it. */
export interface ClassicalTestKey {
  kind: "ed25519" | "p256";
  kid: string;
  /** The JWS alg this key signs with. */
  jwsAlg: "EdDSA" | "ES256";
  privateKey: KeyObject;
  publicJwk: JWK & { kid: string };
}

export type TestKey = MlDsaTestKey | ClassicalTestKey;

export async function makeMlDsaKey(kid?: string): Promise<MlDsaTestKey> {
  const pair = generateKeyPair(kid);
  const pub = publicJwk(pair, "sig");
  return {
    kind: "ml-dsa-65",
    kid: pair.kid,
    pair,
    publicJwk: { ...pub, kid: pair.kid, use: "sig" },
    privateJwk: privateJwk(pair),
  };
}

export async function makeEd25519Key(kid?: string): Promise<ClassicalTestKey> {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const exported = (await exportJWK(publicKey)) as JWK;
  const k = kid ?? Math.random().toString(36).slice(2);
  return {
    kind: "ed25519",
    kid: k,
    jwsAlg: "EdDSA",
    privateKey,
    publicJwk: { ...exported, kid: k, use: "sig", alg: "EdDSA" },
  };
}

export async function makeP256Key(kid?: string): Promise<ClassicalTestKey> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const exported = (await exportJWK(publicKey)) as JWK;
  const k = kid ?? Math.random().toString(36).slice(2);
  return {
    kind: "p256",
    kid: k,
    jwsAlg: "ES256",
    privateKey,
    publicJwk: { ...exported, kid: k, use: "sig", alg: "ES256" },
  };
}

/**
 * An X25519 encryption key as the AS JWKS publishes it for audit export.
 * It is never a signing key, so every verifier must pass over it.
 */
export async function makeX25519EncJwk(kid = "audit-export-enc"): Promise<JWK & { kid: string }> {
  const { publicKey } = generateKeyPairSync("x25519");
  const exported = (await exportJWK(publicKey)) as JWK;
  return { ...exported, kid, use: "enc" };
}

/** The KB-JWT header jwk an OID4AC holder sends: exactly kty, alg, pub. */
export function holderHeaderJwk(key: TestKey): Record<string, unknown> {
  if (key.kind === "ml-dsa-65") {
    return { kty: key.publicJwk.kty, alg: key.publicJwk.alg, pub: key.publicJwk.pub };
  }
  return key.publicJwk as Record<string, unknown>;
}

/** RFC 7638 thumbprint of any test key (OKP and EC computed here). */
export function thumbprintOf(key: TestKey): string {
  if (key.kind === "ml-dsa-65") {
    return jktThumbprint(key.publicJwk);
  }
  const jwk = key.publicJwk;
  const canonical =
    jwk.kty === "EC"
      ? JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y })
      : JSON.stringify({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  return sha256B64Url(Buffer.from(canonical, "utf-8"));
}

/** Sign a JWS with the key's own algorithm, keeping the header's member order. */
export async function signJws(
  key: TestKey,
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
): Promise<string> {
  if (key.kind === "ml-dsa-65") {
    return signJwt(header, claims, key.pair.secretKey);
  }
  return await new SignJWT(claims)
    .setProtectedHeader(header as { alg: string })
    .sign(key.privateKey);
}

function jwsAlgOf(key: TestKey): string {
  return key.kind === "ml-dsa-65" ? ML_DSA_65 : key.jwsAlg;
}

// -------------------------------------------------------------------------
// SD-JWT VC issuance (test-side only)
// -------------------------------------------------------------------------

// The verifier does NOT depend on the disclosure's byte layout: it
// re-hashes the disclosure string verbatim and looks the digest up
// in the issuer's `_sd` array. We emit a deterministic shape per
// disclosure so the fixture stays stable across runs; the layout
// uses a space after commas as a fixed canonical form.
function makePropertyDisclosure(key: string, value: unknown): [string, string] {
  const salt = b64UrlEncode(randomBytes(16));
  const payload = `[${JSON.stringify(salt)}, ${JSON.stringify(key)}, ${JSON.stringify(value)}]`;
  const disclosure = b64UrlEncode(new TextEncoder().encode(payload));
  const digest = sha256B64Url(disclosure);
  return [disclosure, digest];
}

function makeArrayElementDisclosure(value: unknown): [string, string] {
  const salt = b64UrlEncode(randomBytes(16));
  const payload = `[${JSON.stringify(salt)}, ${JSON.stringify(value)}]`;
  const disclosure = b64UrlEncode(new TextEncoder().encode(payload));
  const digest = sha256B64Url(disclosure);
  return [disclosure, digest];
}

export interface IssueMandateOptions {
  /** The AS signing key. A classical key mints a mandate the verifier must refuse. */
  asKey: TestKey;
  holderKey: TestKey;
  merchantAudience?: string | string[];
  mandateId?: string;
  principalId?: string;
  agentClientId?: string;
  issuedAt?: number;
  expiresAt?: number;
  issuerUrl?: string;
  vct?: string;
  oid4acVersion?: string;
  offerDigest?: string | null;
  amountMinor?: number;
  currency?: string;
  merchant?: string;
  lineItems?: unknown[];
  // Test-only knob for exercising the SD-JWT VC mandate `nbf` branch
  // (RFC 7519 section 4.1.5). When undefined,
  // the fixture stamps `nbf: issuedAt` (current default). When set to a
  // number, that integer is stamped verbatim. When set to `null`, the
  // `nbf` claim is omitted from the issuer payload entirely.
  nbfOverride?: number | null;
  // Issuer JWT header `typ`. Defaults to `vc+sd-jwt`.
  typ?: string;
  // Extra issuer JWT header members, written after typ, alg and kid.
  extraHeader?: Record<string, unknown>;
  // Replaces the default `cnf: { jkt }` holder binding verbatim.
  cnf?: Record<string, unknown>;
}

export interface IssuedMandateBundle {
  compact: string;
  issuerClaims: Record<string, unknown>;
  disclosures: Record<string, string>;
  mandateId: string;
}

export async function issueMandate(
  options: IssueMandateOptions,
): Promise<IssuedMandateBundle> {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const issuedAt = options.issuedAt ?? nowSeconds;
  const expiresAt = options.expiresAt ?? issuedAt + 86400;
  const mandateId = options.mandateId ?? `mandate-${randomBytes(8).toString("hex")}`;
  const amountMinor = options.amountMinor ?? 2599;
  const currency = options.currency ?? "EUR";
  const merchant = options.merchant ?? "https://shop.example.com";
  const lineItems = options.lineItems ?? [
    { sku: "demo-tote", qty: 1, amount_minor: amountMinor },
  ];
  const merchantAudience =
    options.merchantAudience ?? DEFAULT_MERCHANT_AUDIENCE;
  const issuerUrl = options.issuerUrl ?? DEFAULT_AS_ISSUER;
  const vct = options.vct ?? DEFAULT_VCT;
  const version = options.oid4acVersion ?? DEFAULT_OID4AC_VERSION;

  const disclosures: Record<string, string> = {};
  const sdDigests: string[] = [];

  let d: string;
  let h: string;
  [d, h] = makePropertyDisclosure("amount_minor", amountMinor);
  disclosures["amount_minor"] = d;
  sdDigests.push(h);
  [d, h] = makePropertyDisclosure("currency", currency);
  disclosures["currency"] = d;
  sdDigests.push(h);
  [d, h] = makePropertyDisclosure("merchant", merchant);
  disclosures["merchant"] = d;
  sdDigests.push(h);
  if (options.offerDigest !== null && options.offerDigest !== undefined) {
    [d, h] = makePropertyDisclosure("offer_digest", options.offerDigest);
    disclosures["offer_digest"] = d;
    sdDigests.push(h);
  }

  const lineItemPlaceholders: { "...": string }[] = [];
  lineItems.forEach((element, idx) => {
    const [disclosure, digest] = makeArrayElementDisclosure(element);
    disclosures[`line_items[${idx}]`] = disclosure;
    lineItemPlaceholders.push({ "...": digest });
  });

  const payload: Record<string, unknown> = {
    vct,
    iss: issuerUrl,
    sub: options.principalId ?? DEFAULT_PRINCIPAL_ID,
    aud: merchantAudience,
    iat: issuedAt,
    exp: expiresAt,
    mandate_id: mandateId,
    agent_client_id: options.agentClientId ?? DEFAULT_AGENT_CLIENT_ID,
    oid4ac_version: version,
    cnf: options.cnf ?? { jkt: thumbprintOf(options.holderKey) },
    _sd_alg: "sha-256",
  };
  // nbf handling: undefined keeps the historical default (nbf == iat),
  // a number stamps that value verbatim, null omits the claim.
  if (options.nbfOverride === undefined) {
    payload["nbf"] = issuedAt;
  } else if (options.nbfOverride !== null) {
    payload["nbf"] = options.nbfOverride;
  }
  if (sdDigests.length > 0) {
    payload["_sd"] = [...sdDigests].sort();
  }
  if (lineItemPlaceholders.length > 0) {
    payload["line_items"] = lineItemPlaceholders;
  }

  // The AS mints the issuer JWT header as {typ, alg, kid}, in that order.
  const issuerJws = await signJws(
    options.asKey,
    {
      typ: options.typ ?? "vc+sd-jwt",
      alg: jwsAlgOf(options.asKey),
      kid: options.asKey.kid,
      ...options.extraHeader,
    },
    payload,
  );

  let compact = issuerJws + "~";
  for (const disclosure of Object.values(disclosures)) {
    compact += disclosure + "~";
  }
  return { compact, issuerClaims: payload, disclosures, mandateId };
}

export interface MintKbJwtOptions {
  sdJwtCompactWithoutKb: string;
  aud: string;
  nonce: string;
  holderKey: TestKey;
  iat?: number;
  // Leave the holder JWK out of the KB-JWT header (cnf.jwk binding).
  omitHeaderJwk?: boolean;
  // Replaces the header jwk (a refusal test puts another key there).
  headerJwk?: Record<string, unknown>;
}

export async function mintKbJwt(options: MintKbJwtOptions): Promise<string> {
  const issuedAt = options.iat ?? Math.floor(Date.now() / 1000);
  const sdHash = sha256B64Url(options.sdJwtCompactWithoutKb);
  // The holder mints the KB-JWT header as {typ, alg, jwk}, in that order.
  const header: Record<string, unknown> = {
    typ: "kb+jwt",
    alg: jwsAlgOf(options.holderKey),
  };
  if (options.omitHeaderJwk !== true) {
    header["jwk"] = options.headerJwk ?? holderHeaderJwk(options.holderKey);
  }
  return await signJws(options.holderKey, header, {
    iat: issuedAt,
    aud: options.aud,
    nonce: options.nonce,
    sd_hash: sdHash,
  });
}

export interface BuildPresentationOptions {
  asKey: TestKey;
  holderKey: TestKey;
  nonce: string;
  merchantAudience?: string | string[];
  offerDigest?: string | null;
  mandateId?: string;
  issuedAt?: number;
  expiresAt?: number;
  issuerUrl?: string;
  kbIat?: number;
  kbAudOverride?: string;
  // Overrides the mandate `nbf` claim for the `nbf` audit tests.
  nbfOverride?: number | null;
  // Issuer JWT header `typ`. Defaults to `vc+sd-jwt`.
  typ?: string;
}

export interface BuiltPresentation {
  presentation: string;
  issuerClaims: Record<string, unknown>;
  mandateId: string;
  compactWithoutKb: string;
}

export async function buildPresentation(
  options: BuildPresentationOptions,
): Promise<BuiltPresentation> {
  const merchantAudience =
    options.merchantAudience ?? DEFAULT_MERCHANT_AUDIENCE;
  const issued = await issueMandate({
    asKey: options.asKey,
    holderKey: options.holderKey,
    merchantAudience,
    offerDigest: options.offerDigest ?? null,
    mandateId: options.mandateId,
    issuedAt: options.issuedAt,
    expiresAt: options.expiresAt,
    issuerUrl: options.issuerUrl,
    nbfOverride: options.nbfOverride,
    typ: options.typ,
  });
  const audForKb =
    options.kbAudOverride ??
    (Array.isArray(merchantAudience) ? merchantAudience[0]! : merchantAudience);
  const kb = await mintKbJwt({
    sdJwtCompactWithoutKb: issued.compact,
    aud: audForKb,
    nonce: options.nonce,
    holderKey: options.holderKey,
    iat: options.kbIat ?? options.issuedAt,
  });
  return {
    presentation: issued.compact + kb,
    issuerClaims: issued.issuerClaims,
    mandateId: issued.mandateId,
    compactWithoutKb: issued.compact,
  };
}

// -------------------------------------------------------------------------
// RFC 9421 signing (test-side only)
// -------------------------------------------------------------------------

export interface SignedOfferBundle {
  body: unknown;
  signatureInput: string;
  signature: string;
  contentDigest: string;
  contentType: string;
  method: string;
  targetUri: string;
  keyid: string;
  alg: string;
}

function contentDigestHeader(canonical: string): string {
  const digest = createHash("sha256").update(canonical, "utf-8").digest();
  return `sha-256=:${digest.toString("base64")}:`;
}

function buildSignatureBaseBytes(args: {
  components: string[];
  paramsValue: string;
  method: string;
  targetUri: string;
  contentType: string;
  contentDigestHeader: string;
}): Buffer {
  const url = new URL(args.targetUri);
  let authority = url.host.toLowerCase();
  if (url.protocol === "https:" && authority.endsWith(":443")) {
    authority = authority.slice(0, -":443".length);
  } else if (url.protocol === "http:" && authority.endsWith(":80")) {
    authority = authority.slice(0, -":80".length);
  }
  const lines: string[] = [];
  for (const component of args.components) {
    const c = component.toLowerCase();
    if (c === "@method") {
      lines.push(`"@method": ${args.method.toUpperCase()}`);
    } else if (c === "@target-uri") {
      lines.push(`"@target-uri": ${args.targetUri}`);
    } else if (c === "@authority") {
      lines.push(`"@authority": ${authority}`);
    } else if (c === "content-type") {
      lines.push(`"content-type": ${args.contentType}`);
    } else if (c === "content-digest") {
      lines.push(`"content-digest": ${args.contentDigestHeader}`);
    }
  }
  lines.push(`"@signature-params": ${args.paramsValue}`);
  return Buffer.from(lines.join("\n"), "utf-8");
}

function httpSigAlgOf(key: TestKey): string {
  if (key.kind === "ml-dsa-65") return HTTP_SIG_ALG;
  return key.kind === "ed25519" ? "ed25519" : "ecdsa-p256-sha256";
}

function signHttpBase(key: TestKey, base: Buffer): Buffer {
  if (key.kind === "ml-dsa-65") {
    return Buffer.from(mlDsaSign(base, key.pair.secretKey));
  }
  if (key.kind === "ed25519") {
    return cryptoSign(null, base, key.privateKey);
  }
  // Node returns a DER ECDSA signature; RFC 9421 carries IEEE P-1363.
  return derToP1363(cryptoSign("sha256", base, key.privateKey));
}

/**
 * Sign an offer the way a merchant does: RFC 9421 over the offer
 * request, with the key's own algorithm (ml-dsa-65 for an OID4AC key;
 * ed25519 or ecdsa-p256-sha256 for a classical key). `alg` overrides
 * the advertised parameter without changing the signing key.
 */
export function buildSignedOffer(args: {
  key: TestKey;
  body: unknown;
  targetUri?: string;
  method?: string;
  contentType?: string;
  components?: string[];
  created?: number;
  expires?: number;
  nonce?: string;
  label?: string;
  alg?: string;
}): SignedOfferBundle {
  const targetUri =
    args.targetUri ?? "https://shop.example.com/oid4ac/offer/demo-tote";
  const method = args.method ?? "GET";
  const contentType = args.contentType ?? "application/json";
  const components = args.components ?? [
    "@method",
    "@target-uri",
    "@authority",
    "content-type",
    "content-digest",
  ];
  const now = Math.floor(Date.now() / 1000);
  const created = args.created ?? now;
  const expires = args.expires ?? now + 60;
  const nonce = args.nonce ?? randomBytes(16).toString("base64url");
  const label = args.label ?? "sig1";
  const alg = args.alg ?? httpSigAlgOf(args.key);

  const cdHeader = contentDigestHeader(sortedJson(args.body));
  const componentsSerialised = components.map((c) => `"${c}"`).join(" ");
  const params = `keyid="${args.key.kid}";created=${created};expires=${expires};alg="${alg}";nonce="${nonce}"`;
  const paramsValue = `(${componentsSerialised});${params}`;
  const signatureBase = buildSignatureBaseBytes({
    components,
    paramsValue,
    method,
    targetUri,
    contentType,
    contentDigestHeader: cdHeader,
  });
  const sigBytes = signHttpBase(args.key, signatureBase);
  return {
    body: args.body,
    signatureInput: `${label}=${paramsValue}`,
    signature: `${label}=:${sigBytes.toString("base64")}:`,
    contentDigest: cdHeader,
    contentType,
    method: method.toUpperCase(),
    targetUri,
    keyid: args.key.kid,
    alg,
  };
}

function derToP1363(der: Buffer): Buffer {
  // DER SEQUENCE { INTEGER r, INTEGER s }
  let offset = 0;
  if (der[offset++] !== 0x30) {
    throw new Error("expected DER SEQUENCE");
  }
  // Length octet(s); for P-256 always a single byte.
  if ((der[offset] ?? 0) & 0x80) {
    const lenOctets = (der[offset] ?? 0) & 0x7f;
    offset += 1 + lenOctets;
  } else {
    offset++;
  }
  if (der[offset++] !== 0x02) throw new Error("expected r INTEGER");
  const rLen = der[offset++]!;
  let r = der.subarray(offset, offset + rLen);
  offset += rLen;
  if (der[offset++] !== 0x02) throw new Error("expected s INTEGER");
  const sLen = der[offset++]!;
  let s = der.subarray(offset, offset + sLen);
  // Trim leading zero, pad to 32 bytes.
  if (r.length > 32) r = r.subarray(r.length - 32);
  if (s.length > 32) s = s.subarray(s.length - 32);
  const rPad = Buffer.alloc(32);
  r.copy(rPad, 32 - r.length);
  const sPad = Buffer.alloc(32);
  s.copy(sPad, 32 - s.length);
  return Buffer.concat([rPad, sPad]);
}
