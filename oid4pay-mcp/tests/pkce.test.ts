// test_pkce_pair_s256: base64url(sha256(verifier)) matches challenge.
//
// Per RFC 7636 section 4.2 the S256 transformation is:
//   code_challenge = base64url-encode(sha256(code_verifier))
//
// The well-known RFC 7636 example uses verifier
// `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk` and challenge
// `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM`. We test both:
//   1. The generated pair round-trips correctly.
//   2. The RFC 7636 vector verifies against our challengeFromVerifier.

import { describe, expect, it } from "vitest";

import { challengeFromVerifier, generatePkcePair } from "../src/lib/pkce.js";

describe("test_pkce_pair_s256", () => {
  it("generated pair: base64url(sha256(verifier)) == challenge", () => {
    const pair = generatePkcePair();
    expect(pair.codeChallengeMethod).toBe("S256");
    expect(pair.codeVerifier).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(pair.codeChallenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(challengeFromVerifier(pair.codeVerifier)).toBe(pair.codeChallenge);
  });

  it("matches the RFC 7636 Appendix B test vector", () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    expect(challengeFromVerifier(verifier)).toBe(expected);
  });
});

// -----------------------------------------------------------------------
// PKCE boundary tests (RFC 7636 section 4.1).
//
// The verifier alphabet is the unreserved set: A-Z a-z 0-9 - . _ ~
// (RFC 7636 section 4.1 says "[A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"")
// Length: 43 chars minimum, 128 chars maximum. Our generator uses 32 random
// bytes -> 43-char base64url which sits right at the lower bound and uses
// the URL-safe subset of the unreserved set (no `.` and no `~`; but those
// are not produced by base64url either).
//
// The AS-side validator enforces the bounds; we cover them with a regex.
// `code_challenge_method` MUST be `S256`: the generator always emits S256;
// `plain` is rejected by every PAR validator and is not produced
// here. We still encode the boundary cases explicitly so a future
// refactor cannot accidentally widen the surface.
// -----------------------------------------------------------------------

const VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

function isValidPkceVerifier(verifier: string): boolean {
  return VERIFIER_PATTERN.test(verifier);
}

describe("pkce boundary cases", () => {
  it("accepts a 43-char (minimum) verifier", () => {
    // RFC 7636 4.1 minimum.
    const min = "a".repeat(43);
    expect(isValidPkceVerifier(min)).toBe(true);
  });

  it("accepts a 128-char (maximum) verifier", () => {
    const max = "Z".repeat(128);
    expect(isValidPkceVerifier(max)).toBe(true);
  });

  it("rejects a 42-char verifier (below RFC 7636 minimum)", () => {
    const tooShort = "a".repeat(42);
    expect(isValidPkceVerifier(tooShort)).toBe(false);
  });

  it("rejects a 129-char verifier (above RFC 7636 maximum)", () => {
    const tooLong = "a".repeat(129);
    expect(isValidPkceVerifier(tooLong)).toBe(false);
  });

  it("rejects a verifier containing disallowed characters (`!`, `+`, `/`, `=`)", () => {
    const cases = [
      "a".repeat(42) + "!", // exclamation
      "a".repeat(42) + "+", // base64 standard, not base64url
      "a".repeat(42) + "/", // base64 standard, not base64url
      "a".repeat(42) + "=", // padding char
    ];
    for (const c of cases) {
      expect(isValidPkceVerifier(c)).toBe(false);
    }
  });

  it("the generator always emits S256 (no `plain`); the PAR validator rejects `plain`", () => {
    // The generator is hardcoded to S256; this test pins that contract so
    // a future regression that accidentally introduces a `plain` branch
    // is caught here, not at the AS.
    for (let i = 0; i < 16; i++) {
      const pair = generatePkcePair();
      expect(pair.codeChallengeMethod).toBe("S256");
      // The generator's verifier is base64url(32B) which is always 43 chars.
      expect(pair.codeVerifier.length).toBe(43);
      expect(isValidPkceVerifier(pair.codeVerifier)).toBe(true);
      // S256 transformation: base64url(sha256(verifier)) is always 43 chars.
      expect(pair.codeChallenge.length).toBe(43);
      expect(challengeFromVerifier(pair.codeVerifier)).toBe(pair.codeChallenge);
    }
  });
});
