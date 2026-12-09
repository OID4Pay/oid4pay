/**
 * SD-JWT VC parsing helpers (Node).
 *
 * Parses the compact form, unfolds disclosures, and verifies the
 * Key-Binding JWT of an OID4Pay mandate against the holder key the
 * credential binds through `cnf.jkt` or `cnf.jwk`.
 *
 * An OID4Pay mandate and its KB-JWT are ML-DSA-65 only (one algorithm at
 * every end), so
 * the holder key is an AKP ML-DSA-65 key and a KB-JWT under any other alg
 * is refused before a key is looked at. The trusted third-party issuer
 * path keeps its own KB-JWT check in trustedIssuers.ts and reuses only the
 * algorithm-free helpers exported here.
 *
 * References:
 * - draft-ietf-oauth-sd-jwt-vc section 3.2 (issuer JWT header; the
 *   media type moved from `vc+sd-jwt` to `dc+sd-jwt`, both accepted)
 * - draft-ietf-oauth-selective-disclosure-jwt section 4 (disclosure
 *   format) and section 4.3 (key binding)
 * - RFC 7800 section 3.2 (`cnf.jwk`), RFC 9449 section 6 (`cnf.jkt`)
 * - RFC 9964 (AKP keys, ML-DSA-65 in JOSE)
 */

import { timingSafeEqual } from "node:crypto";
import { MandateVerifyError } from "./errors.js";
import { b64urlDecode, sha256B64Url } from "./jwk.js";
import {
  ALG as ML_DSA_65,
  KTY as AKP,
  jwkThumbprint,
  publicKeyFromJwk,
  verifyCompact,
} from "./mldsa.js";

/**
 * Constant-time string equality. `crypto.timingSafeEqual` requires
 * equal-length buffers, so reject unequal-length inputs upstream of
 * the call. The wrapper also tolerates `unknown` claim values so
 * callers can pass attacker-controlled JSON shapes without a per-call
 * type guard.
 */
export function constantTimeStringEq(a: unknown, b: string): boolean {
  if (typeof a !== "string") {
    return false;
  }
  const aBuf = Buffer.from(a, "utf-8");
  const bBuf = Buffer.from(b, "utf-8");
  if (aBuf.length !== bBuf.length) {
    return false;
  }
  return timingSafeEqual(aBuf, bBuf);
}

export const MANDATE_TYP = "vc+sd-jwt";
export const MANDATE_TYP_DC = "dc+sd-jwt";
/** Issuer JWT `typ` values accepted during the media-type transition. */
export const ACCEPTED_MANDATE_TYPS: readonly string[] = [MANDATE_TYP_DC, MANDATE_TYP];
export const KB_JWT_TYP = "kb+jwt";
/**
 * The only algorithm accepted on a mandate issued by the OID4Pay AS and on
 * its KB-JWT.
 */
export const MANDATE_SIGNING_ALGORITHM = ML_DSA_65;
export const ARRAY_DISCLOSURE_DIGEST_KEY = "...";

export function isAcceptedMandateTyp(typ: unknown): boolean {
  return typeof typ === "string" && ACCEPTED_MANDATE_TYPS.includes(typ);
}

export interface DecodedHeader {
  alg?: string;
  typ?: string;
  kid?: string;
  jwk?: Record<string, unknown>;
  [key: string]: unknown;
}

export function decodeJwtHeader(jwtCompact: string): DecodedHeader {
  const parts = jwtCompact.split(".");
  if (parts.length !== 3) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "JWT must be a 3-part compact JWS",
    );
  }
  let header: unknown;
  try {
    const bytes = b64urlDecode(parts[0]!);
    header = JSON.parse(new TextDecoder().decode(bytes));
  } catch (err) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      `JWT header decode failed: ${(err as Error).message}`,
    );
  }
  if (header === null || typeof header !== "object") {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "JWT header is not a JSON object",
    );
  }
  return header as DecodedHeader;
}

export interface ParsedPresentation {
  issuerJws: string;
  disclosures: string[];
  kbJwt: string;
}

export function parsePresentation(compact: string): ParsedPresentation {
  if (typeof compact !== "string" || !compact.includes("~")) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "not a '~'-separated SD-JWT VC compact form",
    );
  }
  const parts = compact.split("~");
  if (parts.length < 2) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "SD-JWT VC must contain at least one tilde",
    );
  }
  if (parts[parts.length - 1] === "") {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "presentation is missing the KB-JWT",
    );
  }
  const issuerJws = parts[0]!;
  if ((issuerJws.match(/\./g) ?? []).length !== 2) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "first SD-JWT VC segment must be a 3-part compact JWS",
    );
  }
  const kbJwt = parts[parts.length - 1]!;
  if ((kbJwt.match(/\./g) ?? []).length !== 2) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "KB-JWT segment must be a 3-part compact JWS",
    );
  }
  const disclosures = parts.slice(1, -1).filter((d) => d !== "");
  return { issuerJws, disclosures, kbJwt };
}

export function splitCompactWithoutKb(compactWithKb: string): string {
  const lastTilde = compactWithKb.lastIndexOf("~");
  if (lastTilde === -1) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "compact form has no tilde; not an SD-JWT VC",
    );
  }
  return compactWithKb.slice(0, lastTilde + 1);
}

// -------------------------------------------------------------------------
// Disclosure unfolding
// -------------------------------------------------------------------------

function decodeDisclosure(disclosureB64: string): unknown[] {
  let decoded: unknown;
  try {
    const bytes = b64urlDecode(disclosureB64);
    decoded = JSON.parse(new TextDecoder().decode(bytes));
  } catch (err) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      `disclosure decode failed: ${(err as Error).message}`,
    );
  }
  if (!Array.isArray(decoded) || (decoded.length !== 2 && decoded.length !== 3)) {
    throw new MandateVerifyError(
      "invalid_mandate_format",
      "disclosure must be a 2- or 3-element JSON array",
    );
  }
  return decoded;
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * True when the value holds a selective-disclosure structure: an object
 * with an `_sd` key, or an array element object with a `...` key. Only
 * top-level disclosures are supported, so such a structure inside a
 * claim value (nested or recursive disclosure) is refused rather than
 * left in place as an unresolved claim. Iterative, so a deeply nested
 * value cannot exhaust the call stack.
 */
function containsDisclosureStructure(root: unknown): boolean {
  const pending: unknown[] = [root];
  while (pending.length > 0) {
    const value = pending.pop();
    if (Array.isArray(value)) {
      for (const element of value) {
        if (isJsonObject(element) && hasOwn(element, ARRAY_DISCLOSURE_DIGEST_KEY)) {
          return true;
        }
        pending.push(element);
      }
    } else if (isJsonObject(value)) {
      if (hasOwn(value, "_sd")) {
        return true;
      }
      for (const member of Object.values(value)) {
        pending.push(member);
      }
    }
  }
  return false;
}

function nestedDisclosureError(where: string): MandateVerifyError {
  return new MandateVerifyError(
    "invalid_mandate_format",
    `${where} carries a nested selective disclosure (an _sd key or a "..." array element below the top level); only top-level disclosures are supported`,
  );
}

export function unfoldDisclosures(
  issuerClaims: Record<string, unknown>,
  disclosures: string[],
): Record<string, unknown> {
  // Every digest embedded in the issuer payload may appear only once.
  const embedded = new Set<string>();
  const registerDigest = (digest: string): void => {
    if (embedded.has(digest)) {
      throw new MandateVerifyError(
        "invalid_mandate_format",
        `digest ${digest} appears more than once in the issuer payload`,
      );
    }
    embedded.add(digest);
  };

  const sdDigests = new Set<string>();
  const sdRaw = issuerClaims["_sd"];
  if (sdRaw !== undefined) {
    if (!Array.isArray(sdRaw) || !sdRaw.every((d) => typeof d === "string")) {
      throw new MandateVerifyError(
        "invalid_mandate_format",
        "issuer _sd must be an array of digest strings",
      );
    }
    for (const digest of sdRaw as string[]) {
      registerDigest(digest);
      sdDigests.add(digest);
    }
  }

  const arrayIndex: Map<string, Map<string, number>> = new Map();
  for (const [claimName, value] of Object.entries(issuerClaims)) {
    if (claimName === "_sd" || claimName === "_sd_alg") {
      continue;
    }
    if (!Array.isArray(value) || claimName.startsWith("_") || claimName === "cnf") {
      if (containsDisclosureStructure(value)) {
        throw nestedDisclosureError(`claim ${JSON.stringify(claimName)}`);
      }
      continue;
    }
    const slots = new Map<string, number>();
    value.forEach((element, idx) => {
      if (isJsonObject(element) && hasOwn(element, ARRAY_DISCLOSURE_DIGEST_KEY)) {
        const digest = element[ARRAY_DISCLOSURE_DIGEST_KEY];
        if (typeof digest !== "string" || Object.keys(element).length !== 1) {
          throw new MandateVerifyError(
            "invalid_mandate_format",
            `claim ${JSON.stringify(claimName)} has a malformed array element digest; expected {"...": "<digest>"}`,
          );
        }
        registerDigest(digest);
        slots.set(digest, idx);
      } else if (containsDisclosureStructure(element)) {
        throw nestedDisclosureError(`claim ${JSON.stringify(claimName)}`);
      }
    });
    if (slots.size > 0) {
      arrayIndex.set(claimName, slots);
    }
  }

  const disclosed: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(issuerClaims)) {
    if (key === "_sd" || key === "_sd_alg") {
      continue;
    }
    disclosed[key] = value;
  }

  for (const name of arrayIndex.keys()) {
    disclosed[name] = [...(disclosed[name] as unknown[])];
  }

  const consumed = new Set<string>();
  for (const disclosure of disclosures) {
    const decoded = decodeDisclosure(disclosure);
    const digest = sha256B64Url(disclosure);
    if (consumed.has(digest)) {
      throw new MandateVerifyError(
        "invalid_mandate_format",
        `duplicate disclosure digest ${digest}`,
      );
    }
    consumed.add(digest);

    if (decoded.length === 3) {
      if (!sdDigests.has(digest)) {
        throw new MandateVerifyError(
          "invalid_mandate_format",
          `disclosure digest ${digest} not present in issuer _sd`,
        );
      }
      const [, key, value] = decoded as [unknown, unknown, unknown];
      if (typeof key !== "string") {
        throw new MandateVerifyError(
          "invalid_mandate_format",
          "disclosure key must be a string",
        );
      }
      if (key === "_sd" || key === ARRAY_DISCLOSURE_DIGEST_KEY) {
        throw new MandateVerifyError(
          "invalid_mandate_format",
          `disclosure claim name ${JSON.stringify(key)} is reserved`,
        );
      }
      if (key in disclosed || hasOwn(issuerClaims, key)) {
        throw new MandateVerifyError(
          "invalid_mandate_format",
          `disclosure collides with existing claim ${key}`,
        );
      }
      if (containsDisclosureStructure(value)) {
        throw nestedDisclosureError(`disclosure for ${JSON.stringify(key)}`);
      }
      disclosed[key] = value;
    } else {
      const value = (decoded as [unknown, unknown])[1];
      let placed = false;
      for (const [name, slots] of arrayIndex.entries()) {
        if (slots.has(digest)) {
          // The value takes the place of an array element, so it is
          // checked as one: a placeholder-shaped value is nested too.
          if (containsDisclosureStructure([value])) {
            throw nestedDisclosureError(`array element disclosure for ${JSON.stringify(name)}`);
          }
          (disclosed[name] as unknown[])[slots.get(digest)!] = value;
          placed = true;
          break;
        }
      }
      if (!placed) {
        throw new MandateVerifyError(
          "invalid_mandate_format",
          `array-element disclosure digest ${digest} not found in any issuer payload array`,
        );
      }
    }
  }

  for (const name of arrayIndex.keys()) {
    const cleaned: unknown[] = [];
    for (const element of disclosed[name] as unknown[]) {
      if (
        element !== null &&
        typeof element === "object" &&
        ARRAY_DISCLOSURE_DIGEST_KEY in (element as Record<string, unknown>)
      ) {
        cleaned.push(null);
      } else {
        cleaned.push(element);
      }
    }
    disclosed[name] = cleaned;
  }

  return disclosed;
}

// -------------------------------------------------------------------------
// KB-JWT verification
// -------------------------------------------------------------------------

export interface KBJWTContext {
  expectedAud: string;
  /** The nonce the verifier issued for this presentation. Always checked. */
  expectedNonce: string;
  /** RFC 7638 thumbprint of the holder key the credential binds. */
  holderJkt: string;
  /**
   * The holder public key from the credential's `cnf.jwk`, when it
   * carries one. Used to verify a KB-JWT whose header has no `jwk`.
   */
  holderJwk?: Record<string, unknown> | null;
  sdHashInput: string;
  iatToleranceSeconds: number;
}

/**
 * Select the KB-JWT verification key of an OID4Pay mandate. A header `jwk`
 * is accepted only when it is an AKP ML-DSA-65 public key whose thumbprint
 * equals the credential's holder thumbprint; without one, the
 * issuer-signed `cnf.jwk` is the key. The checks run in a fixed order, each with its own stable error code.
 */
function resolveKbJwtKey(header: DecodedHeader, ctx: KBJWTContext): Uint8Array {
  const jwkObj = header.jwk;
  if (jwkObj === undefined || jwkObj === null) {
    const holderJwk = ctx.holderJwk ?? null;
    if (holderJwk === null) {
      throw new MandateVerifyError("kb_jwt_jwk_missing", "KB-JWT header missing jwk");
    }
    // The holder binding already refused a cnf.jwk that is not AKP
    // ML-DSA-65; the import below still checks the public key bytes.
    return importHolderKey(holderJwk);
  }
  if (typeof jwkObj !== "object" || Array.isArray(jwkObj)) {
    throw new MandateVerifyError("kb_jwt_jwk_missing", "KB-JWT header missing jwk");
  }
  const jwk = jwkObj as Record<string, unknown>;
  if ("priv" in jwk || "d" in jwk || "k" in jwk) {
    throw new MandateVerifyError(
      "kb_jwt_jwk_has_private_material",
      "KB-JWT embedded JWK must carry public parameters only",
    );
  }
  if (jwk["kty"] !== AKP || jwk["alg"] !== ML_DSA_65) {
    throw new MandateVerifyError(
      "kb_jwt_jwk_kty_rejected",
      `KB-JWT header jwk must be an ${AKP} ${ML_DSA_65} key, got kty=${JSON.stringify(jwk["kty"])} alg=${JSON.stringify(jwk["alg"])}`,
    );
  }

  let embeddedJkt: string;
  try {
    embeddedJkt = jwkThumbprint(jwk);
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_thumbprint_failed",
      `could not compute JWK thumbprint: ${(err as Error).message}`,
    );
  }
  if (!constantTimeStringEq(embeddedJkt, ctx.holderJkt)) {
    throw new MandateVerifyError(
      "kb_jwt_jkt_mismatch",
      "embedded JWK thumbprint does not match the SD-JWT VC holder binding",
    );
  }
  return importHolderKey(jwk);
}

function importHolderKey(jwk: Record<string, unknown>): Uint8Array {
  try {
    return publicKeyFromJwk(jwk);
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_jwk_import_failed",
      `KB-JWT JWK import failed: ${(err as Error).message}`,
    );
  }
}

/**
 * Verify the KB-JWT of an OID4Pay mandate: ML-DSA-65 only. The alg gate
 * runs before the holder key is looked at, so a KB-JWT signed with EdDSA,
 * ES256, an HMAC or `none` is refused with `kb_jwt_alg_rejected` whatever
 * key it carries.
 */
export async function verifyKbJwt(
  kbJwtCompact: string,
  ctx: KBJWTContext,
): Promise<void> {
  const header = decodeJwtHeader(kbJwtCompact);

  if (header.typ !== KB_JWT_TYP) {
    throw new MandateVerifyError(
      "kb_jwt_typ_mismatch",
      `expected typ=${KB_JWT_TYP}, got ${JSON.stringify(header.typ)}`,
    );
  }

  if (header.alg !== ML_DSA_65) {
    throw new MandateVerifyError(
      "kb_jwt_alg_rejected",
      `only ${ML_DSA_65} accepted, got ${JSON.stringify(header.alg)}`,
    );
  }
  // RFC 7515 section 4.1.11: a critical extension this verifier does not
  // implement must fail the JWS. None is implemented, so any crit does.
  if ("crit" in header) {
    throw new MandateVerifyError(
      "kb_jwt_signature_invalid",
      "KB-JWT carries crit; no critical header extension is supported",
    );
  }

  const holderKey = resolveKbJwtKey(header, ctx);

  let verifiedPayload: Uint8Array;
  try {
    // verifyCompact checks the signature only, so the iat window below
    // keeps its own kb_jwt_iat_* codes rather than a signature failure.
    verifiedPayload = verifyCompact(kbJwtCompact, () => holderKey).payload;
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_signature_invalid",
      `KB-JWT signature failed verification: ${(err as Error).message}`,
    );
  }
  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder().decode(verifiedPayload));
  } catch (err) {
    throw new MandateVerifyError(
      "kb_jwt_payload_invalid",
      `KB-JWT payload is not valid JSON: ${(err as Error).message}`,
    );
  }
  checkKbJwtClaims(payload as Record<string, unknown>, ctx);
}

/**
 * The KB-JWT claim checks every profile shares once the signature has
 * verified: the `iat` window, `aud`, `nonce`, and `sd_hash`
 * over the presented SD-JWT VC.
 */
export function checkKbJwtClaims(
  payload: Record<string, unknown>,
  ctx: KBJWTContext,
): void {
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new MandateVerifyError(
      "kb_jwt_payload_invalid",
      "KB-JWT payload is not a JSON object",
    );
  }
  const iat = payload["iat"];
  if (typeof iat !== "number" || !Number.isInteger(iat)) {
    throw new MandateVerifyError(
      "kb_jwt_iat_missing_or_non_integer",
      "KB-JWT iat missing or non-integer",
    );
  }
  const now = Math.floor(Date.now() / 1000);
  if (iat > now + ctx.iatToleranceSeconds) {
    throw new MandateVerifyError(
      "kb_jwt_iat_in_future",
      `iat=${iat} > now=${now}+${ctx.iatToleranceSeconds}s`,
    );
  }
  if (iat < now - ctx.iatToleranceSeconds) {
    throw new MandateVerifyError(
      "kb_jwt_iat_stale",
      `iat=${iat} < now=${now}-${ctx.iatToleranceSeconds}s`,
    );
  }

  // Constant-time compares on the post-signature attacker-controlled
  // claim equality checks.
  if (!constantTimeStringEq(payload["aud"], ctx.expectedAud)) {
    throw new MandateVerifyError(
      "kb_jwt_aud_mismatch",
      `expected aud=${JSON.stringify(ctx.expectedAud)}, got ${JSON.stringify(payload["aud"])}`,
    );
  }

  if (!constantTimeStringEq(payload["nonce"], ctx.expectedNonce)) {
    throw new MandateVerifyError(
      "kb_jwt_nonce_mismatch",
      `expected nonce=${JSON.stringify(ctx.expectedNonce)}, got ${JSON.stringify(payload["nonce"])}`,
    );
  }

  const expectedSdHash = sha256B64Url(ctx.sdHashInput);
  if (!constantTimeStringEq(payload["sd_hash"], expectedSdHash)) {
    throw new MandateVerifyError(
      "kb_jwt_sd_hash_mismatch",
      "KB-JWT was not minted against this SD-JWT VC presentation",
    );
  }
}
