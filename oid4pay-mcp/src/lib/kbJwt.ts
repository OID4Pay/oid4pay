// Key-Binding JWT generator for SD-JWT VC presentation
// (draft-ietf-oauth-sd-jwt-vc section 4.3).
//
// Required for every mandate presentation to a merchant. Without
// KB-JWT a leaked mandate is trivially replayable; with KB-JWT the
// merchant verifier checks:
//   - kb_jwt.aud == merchant_resource_url
//   - kb_jwt.nonce unique within a 60 s window
//   - kb_jwt signature validates against the cnf.jkt-bound key
//     (i.e. the agent's DPoP key)
//
// Wire shape:
//   header: {typ: "kb+jwt", alg: "ML-DSA-65", jwk: <public AKP JWK>}
//            in that exact insertion order; jwk = {kty, alg, pub}
//   payload: {iat: <now>, aud: <merchant_resource_url>,
//             nonce: <per-presentation>, sd_hash: <base64url(sha256(sd_jwt))>}
//
// `sd_hash` per the SD-JWT VC draft binds the KB-JWT to the specific
// SD-JWT VC mandate being presented (so a KB-JWT minted for mandate A
// cannot be replayed against a different mandate B).
//
// `sd_hash` input is the SD-JWT VC compact form INCLUDING the trailing
// tilde but EXCLUDING the KB-JWT itself (draft-ietf-oauth-selective-
// disclosure-jwt section 4.3.2). That is
// `<issuer-jws>~<disclosure_1>~...~<disclosure_n>~` (the issuer JWT
// plus every PRESENTED disclosure, each followed by a tilde, including
// the final trailing tilde, and excluding the KB-JWT). With zero
// disclosures it is `<issuer-jws>~`. The encoder (split the compact
// form without the KB-JWT) hashes exactly these bytes, as does the
// key-binding JWT verifier on the receiving side.
// Feeding the BARE issuer JWT (no trailing tilde, no disclosures) as
// the sd_hash input is a conformance bug: the recomputed sd_hash at
// the merchant verify-mandate boundary will not match and the
// presentation is rejected with kb_jwt_sd_hash_mismatch. The caller
// (buildSdJwtPresentation) MUST therefore pass the tilde-terminated
// compact-without-KB form, not the bare mandate JWT.
//
// header.jwk is REQUIRED (draft-ietf-oauth-selective-disclosure-jwt
// section 4.3). The merchant verify-mandate path (the key-binding JWT
// verifier on the receiving side) extracts the holder's public JWK
// FROM THIS HEADER, computes its
// RFC 7638 thumbprint, and asserts it equals the SD-JWT VC mandate's
// cnf.jkt before verifying the signature under that embedded key.
// There is NO out-of-band holder-key lookup: omitting header.jwk
// makes the verifier raise kb_jwt_jwk_missing and the presentation is
// rejected. The embedded jwk MUST be the holder PUBLIC key only
// ({kty, alg, pub}); a private `priv` (or `d`) member is a key
// leak and is refused by the verifier
// (kb_jwt_jwk_has_private_material), and so is an OKP or EC jwk
// (kb_jwt_jwk_kty_rejected).
//
// The holder key is the agent's ML-DSA-65 DPoP key: the AS binds the
// mandate's cnf.jkt to the thumbprint of the key that proved
// possession at the token endpoint.
//
// The header keeps the insertion order (typ, alg, jwk) and the jwk the
// order (kty, alg, pub), serialised with JSON.stringify (no
// whitespace, raw UTF-8), so the header and payload bytes are
// reproducible by any implementation. The signature is pure ML-DSA-65 (empty context) and
// hedged, so two KB-JWTs over the same input differ in their signature
// bytes; they are compared by verifying, never byte for byte.

import { createHash, randomBytes } from "node:crypto";

import { dpopHeaderJwk, signingKeyPair, type StoredKey } from "./jwk.js";
import {
  decodeJwtHeaderUnverified,
  decodeJwtPayloadUnverified,
  verifyJwtStrict,
  JwtVerifyError,
} from "./jwtStrict.js";
import {
  ALG,
  b64urlEncode,
  publicKeyFromJwk,
  signCompact,
  type AkpPublicJwk,
} from "./mldsa.js";

// Build the SD-JWT VC compact-without-KB form that `sd_hash` commits
// to: `<issuer-jws>~<disclosure_1>~...~<disclosure_n>~` (draft section
// 4.3.2). The issuer JWT and every
// PRESENTED disclosure are each followed by a tilde, INCLUDING the
// final trailing tilde, and EXCLUDING the KB-JWT. With zero
// disclosures the result is `<issuer-jws>~`. This is the same
// split-without-KB form the verify-mandate side recomputes,
// so the sd_hash digest matches on both sides.
export function compactWithoutKb(
  mandateJwt: string,
  disclosures: string[] = [],
): string {
  let compact = `${mandateJwt}~`;
  for (const disclosure of disclosures) {
    compact += `${disclosure}~`;
  }
  return compact;
}

export interface KbJwtArgs {
  audience: string;
  // The SD-JWT VC compact form the KB-JWT's `sd_hash` commits to:
  // `<issuer-jws>~<disclosure_1>~...~<disclosure_n>~` INCLUDING the
  // trailing tilde and EXCLUDING the KB-JWT (draft section 4.3.2).
  // Pass the output of `compactWithoutKb`, NOT
  // the bare issuer JWT: hashing the bare JWT (no tilde, no
  // disclosures) is the conformance bug this contract guards against
  // (the merchant verify-mandate boundary recomputes sd_hash over the
  // tilde-terminated compact form and rejects a bare-JWT digest with
  // kb_jwt_sd_hash_mismatch).
  sdJwtVc: string;
  key: StoredKey;
  nonce?: string;
  iat?: number;
}

export async function buildKbJwt(args: KbJwtArgs): Promise<string> {
  // An Ed25519 or P-256 holder key is refused here, before anything is
  // built.
  const pair = signingKeyPair(args.key);
  const iat = args.iat ?? Math.floor(Date.now() / 1000);
  const nonce = args.nonce ?? randomBytes(16).toString("base64url");
  const sdHash = createHash("sha256")
    .update(args.sdJwtVc, "utf-8")
    .digest("base64url");

  // The holder PUBLIC AKP JWK ({kty, alg, pub}) carried in the KB-JWT
  // header so the verifier can thumbprint-bind it to the mandate's
  // cnf.jkt without an out-of-band lookup. dpopHeaderJwk strips every
  // private / non-binding member, so the seed (`priv`) can never reach
  // the wire.
  const holderJwk = dpopHeaderJwk(args.key);

  // Insertion order is byte-load-bearing: the header members are
  // emitted in the order (typ, alg, jwk) and the jwk members in the
  // order (kty, alg, pub); signCompact keeps the order of a header
  // that names its alg.
  const header: Record<string, unknown> = {
    typ: "kb+jwt",
    alg: ALG,
    jwk: {
      kty: holderJwk.kty,
      alg: holderJwk.alg,
      pub: holderJwk.pub,
    },
  };
  const payload: Record<string, unknown> = {
    iat,
    aud: args.audience,
    nonce,
    sd_hash: sdHash,
  };

  // RFC 7515 section 5.1: the JWS signing input is the ASCII bytes of
  // `<header_b64>.<payload_b64>`; compact JSON, insertion order kept,
  // raw UTF-8 (JSON.stringify on a plain object).
  return signCompact(
    header,
    Buffer.from(JSON.stringify(payload), "utf-8"),
    pair.secretKey,
  );
}

// Build a full SD-JWT VC presentation: the issued credential string
// suffixed with `~` (no disclosures selected by default) and the
// KB-JWT. The draft reserves `~` as the separator between the SD-JWT,
// each Selective Disclosure, and the trailing KB-JWT.
export interface PresentationArgs {
  audience: string;
  mandateJwt: string;
  key: StoredKey;
  disclosures?: string[];
  nonce?: string;
  // Optional KB-JWT `iat` override. Defaults to the current wall
  // clock (the default). Exposed so tests can drive this
  // exact production code path deterministically rather than minting
  // their own bytes. Not set in normal use.
  iat?: number;
}

export async function buildSdJwtPresentation(
  args: PresentationArgs,
): Promise<string> {
  const disclosures = args.disclosures ?? [];
  // The KB-JWT `sd_hash` commits to the SD-JWT VC compact form
  // INCLUDING the trailing tilde and EXCLUDING the KB-JWT (draft
  // section 4.3.2). Build that exact byte string
  // (`<issuer-jws>~<d1>~...~<dn>~`, with the presented disclosures and
  // the final trailing tilde) and feed it to buildKbJwt so the digest
  // matches what the verify-mandate side
  // recomputes. Hashing the bare mandate JWT here (the prior
  // behaviour) produced an sd_hash the merchant verifier rejected with
  // kb_jwt_sd_hash_mismatch.
  const sdJwtCompactWithoutKb = compactWithoutKb(args.mandateJwt, disclosures);
  const kbJwt = await buildKbJwt({
    audience: args.audience,
    sdJwtVc: sdJwtCompactWithoutKb,
    key: args.key,
    ...(args.nonce !== undefined ? { nonce: args.nonce } : {}),
    ...(args.iat !== undefined ? { iat: args.iat } : {}),
  });
  // The presentation appends the KB-JWT after the same trailing tilde
  // the sd_hash committed to: `<issuer-jws>~<d1>~...~<dn>~<kb-jwt>`.
  return `${sdJwtCompactWithoutKb}${kbJwt}`;
}

// Split a compact SD-JWT VC presentation into (mandateJwt, disclosures, kbJwt).
// Used by tests and by the merchant-side verifier when round-tripping.
export interface PresentationParts {
  mandateJwt: string;
  disclosures: string[];
  kbJwt: string;
}

export function splitSdJwtPresentation(
  presentation: string,
): PresentationParts {
  const segments = presentation.split("~");
  if (segments.length < 2) {
    throw new Error(
      "SD-JWT VC presentation must contain at least the credential and a KB-JWT",
    );
  }
  const mandateJwt = segments[0]!;
  // The KB-JWT is the LAST non-empty segment per draft section 4. The
  // separator pattern `<sd_jwt>~<d1>~<d2>~<kb_jwt>` puts the KB-JWT
  // after the trailing tilde; trim trailing empty entries before
  // popping so an extra trailing `~` does not confuse the split.
  while (segments.length > 1 && segments[segments.length - 1] === "") {
    segments.pop();
  }
  const kbJwt = segments[segments.length - 1]!;
  const disclosures = segments.slice(1, segments.length - 1);
  return { mandateJwt, disclosures, kbJwt };
}

// Lightweight verifier for a KB-JWT round-trip test. Does NOT verify
// the SD-JWT VC chain (that requires the AS's public keys and is the
// merchant SDK's responsibility); only checks that the KB-JWT itself
// validates against an expected public key + audience.
//
// ML-DSA-65 only: an EdDSA, ES256 or RS256 KB-JWT, or alg=none, is
// refused at the alg gate before any key is looked at. Then the header
// jwk must be the holder's AKP public key (an OKP or EC jwk, or one
// carrying `priv` or `d`, is refused), the expected key must be an AKP
// ML-DSA-65 key too, and the two must be the same key.
export interface VerifyKbJwtArgs {
  presentation: string;
  expectedAudience: string;
  agentPublicJwk: AkpPublicJwk | Record<string, unknown>;
}

export interface VerifyKbJwtResult {
  ok: boolean;
  reason?: string;
  parts?: PresentationParts;
  kbPayload?: {
    iat: number;
    aud: string;
    nonce: string;
    sd_hash: string;
  };
}

// The key a KB-JWT is checked with. Runs inside verifyJwtStrict's
// resolver, i.e. only after the KB-JWT's alg passed the ML-DSA-65 gate.
function holderKeyFor(
  kbJwt: string,
  expected: AkpPublicJwk | Record<string, unknown>,
): Uint8Array {
  const header = decodeJwtHeaderUnverified(kbJwt);
  const jwk = header["jwk"];
  if (jwk === null || typeof jwk !== "object" || Array.isArray(jwk)) {
    throw new JwtVerifyError(
      "kb_jwt_jwk_missing",
      "KB-JWT header.jwk is missing",
    );
  }
  const members = jwk as Record<string, unknown>;
  if ("priv" in members || "d" in members) {
    throw new JwtVerifyError(
      "kb_jwt_jwk_has_private_material",
      "KB-JWT header.jwk carries a private member (priv or d)",
    );
  }
  let headerKey: Uint8Array;
  try {
    headerKey = publicKeyFromJwk(members);
  } catch (err) {
    throw new JwtVerifyError(
      "kb_jwt_jwk_kty_rejected",
      `KB-JWT header.jwk refused: ${(err as Error).message}`,
    );
  }
  let expectedKey: Uint8Array;
  try {
    expectedKey = publicKeyFromJwk(expected);
  } catch (err) {
    throw new JwtVerifyError(
      "kb_jwt_key_refused",
      `KB-JWT cnf key refused: ${(err as Error).message}`,
    );
  }
  if (b64urlEncode(headerKey) !== b64urlEncode(expectedKey)) {
    throw new JwtVerifyError(
      "kb_jwt_jwk_mismatch",
      "KB-JWT header.jwk is not the cnf-bound holder key",
    );
  }
  return expectedKey;
}

export async function verifyKbJwtRoundTrip(
  args: VerifyKbJwtArgs,
): Promise<VerifyKbJwtResult> {
  let parts: PresentationParts;
  try {
    parts = splitSdJwtPresentation(args.presentation);
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
  // Delegate alg whitelist, typ gate, signature verification, and
  // audience binding to verifyJwtStrict. KB-JWT-specific check
  // (sd_hash binds to the inner SD-JWT VC mandate) stays inline.
  try {
    const verified = await verifyJwtStrict(
      parts.kbJwt,
      async () => holderKeyFor(parts.kbJwt, args.agentPublicJwk),
      {
        expectedAud: args.expectedAudience,
        expectedTyp: "kb+jwt",
        allowedAlgorithms: [ALG],
      },
    );
    const payload = verified.payload;
    // Cross-check sd_hash binds to the SD-JWT VC compact form included
    // in the presentation. Per draft section 4.3.2 the digest is over
    // the compact form INCLUDING the
    // trailing tilde and EXCLUDING the KB-JWT
    // (`<issuer-jws>~<d1>~...~<dn>~`), NOT the bare issuer JWT.
    // Recompute over that exact byte string so this round-trip check
    // agrees with the verify-mandate side. A
    // KB-JWT minted against a different
    // SD-JWT compact form is a replay and must be refused.
    const sdHashExpected = createHash("sha256")
      .update(compactWithoutKb(parts.mandateJwt, parts.disclosures), "utf-8")
      .digest("base64url");
    if (payload["sd_hash"] !== sdHashExpected) {
      return {
        ok: false,
        reason: "KB-JWT sd_hash does not match the SD-JWT VC mandate",
        parts,
      };
    }
    return {
      ok: true,
      parts,
      kbPayload: {
        iat: payload["iat"] as number,
        aud: payload["aud"] as string,
        nonce: payload["nonce"] as string,
        sd_hash: payload["sd_hash"] as string,
      },
    };
  } catch (err) {
    // verifyJwtStrict raises typed errors; surface a message that
    // keeps existing tests' contains() assertions stable. The verifier
    // reports an alg-shaped message on algorithm rejection
    // and an aud-shaped message on audience rejection; the JwtVerifyError
    // .code carries the same intent in machine-readable form.
    let reason = (err as Error).message;
    if (err instanceof JwtVerifyError && err.code === "algorithm_disallowed") {
      // keep "alg" substring for existing kbJwt.test.ts expectations
      if (!reason.includes("alg")) {
        reason = `alg rejected: ${reason}`;
      }
    } else if (err instanceof JwtVerifyError && err.code === "aud_mismatch") {
      if (!reason.toLowerCase().includes("aud")) {
        reason = `aud rejected: ${reason}`;
      }
    }
    return {
      ok: false,
      reason,
      parts,
    };
  }
}

// Helper for tests: pull the inner JWT claims from a compact SD-JWT VC
// presentation. Used to assert iss/aud/cnf without going through the
// full SD-JWT VC verification pipeline (decodes, never verifies).
export function decodeMandateClaims(presentation: string): Record<string, unknown> {
  const parts = splitSdJwtPresentation(presentation);
  return decodeJwtPayloadUnverified(parts.mandateJwt);
}
