// PKCE (RFC 7636) helpers.
//
// The AS PAR validator requires code_challenge_method=S256 on every
// flow; `plain` is rejected. `code_challenge` is
// base64url(sha256(code_verifier)).
//
// We generate the verifier as 32 bytes of randomness rendered with
// base64url (RFC 7636 section 4.1: 43-128 char unreserved set).

import { createHash, randomBytes } from "node:crypto";

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
}

// 32 bytes -> 43 chars base64url (RFC 7636 section 4.1 minimum is 43).
const VERIFIER_BYTES = 32;

export function generatePkcePair(): PkcePair {
  const codeVerifier = randomBytes(VERIFIER_BYTES).toString("base64url");
  const codeChallenge = challengeFromVerifier(codeVerifier);
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

export function challengeFromVerifier(verifier: string): string {
  return createHash("sha256").update(verifier, "utf-8").digest("base64url");
}
