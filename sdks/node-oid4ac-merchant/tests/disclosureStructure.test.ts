/**
 * Selective-disclosure structure rules, enforced for OID4Pay mandates
 * and for trusted-issuer credentials alike: reserved disclosure claim
 * names, digests embedded more than once, and nested or recursive
 * disclosure, which is not supported and is refused rather than left in
 * place as an unresolved claim.
 *
 * Every vector is minted here so each case changes exactly one thing
 * against a profile-valid payload.
 */

import { generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { SignJWT, exportJWK, type JWK } from "jose";
import { describe, expect, test } from "vitest";
import { verifyMandate } from "../src/index.js";
import { sha256B64Url } from "../src/jwk.js";
import {
  DEFAULT_AS_ISSUER,
  DEFAULT_MERCHANT_AUDIENCE,
  DEFAULT_VCT,
  makeMlDsaKey,
  mintKbJwt,
  signJws,
  thumbprintOf,
} from "./fixtures.js";

const NONCE = "disclosure-structure-nonce";
const TRUSTED_ISSUER = "https://credentials.payments-issuer.example";

interface SigningKey {
  alg: "ES256";
  kid: string;
  privateKey: KeyObject;
  publicJwk: JWK;
}

async function makeP256(kid: string): Promise<SigningKey> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const exported = await exportJWK(publicKey);
  return { alg: "ES256", kid, privateKey, publicJwk: { ...exported, kid, alg: "ES256", use: "sig" } };
}

function publicMembers(jwk: JWK): JWK {
  return jwk.kty === "EC"
    ? { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }
    : { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
}

function b64json(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf-8").toString("base64url");
}

interface Disclosure {
  disclosure: string;
  digest: string;
}

function property(name: string, value: unknown): Disclosure {
  const disclosure = b64json([randomBytes(16).toString("base64url"), name, value]);
  return { disclosure, digest: sha256B64Url(disclosure) };
}

function element(value: unknown): Disclosure {
  const disclosure = b64json([randomBytes(16).toString("base64url"), value]);
  return { disclosure, digest: sha256B64Url(disclosure) };
}

interface Harness {
  /** Sign `claims` over the profile's required claims and present `disclosures`. */
  present(claims: Record<string, unknown>, disclosures: Disclosure[]): Promise<string>;
  verify(presentation: string): Promise<Record<string, unknown>>;
}

async function withKeyBinding(
  issuerJws: string,
  disclosures: Disclosure[],
  holder: SigningKey,
  headerJwk: boolean,
): Promise<string> {
  const compact = `${issuerJws}~${disclosures.map((d) => `${d.disclosure}~`).join("")}`;
  const header: { alg: string; typ: string; jwk?: JWK } = { alg: holder.alg, typ: "kb+jwt" };
  if (headerJwk) {
    header.jwk = publicMembers(holder.publicJwk);
  }
  const kb = await new SignJWT({
    iat: Math.floor(Date.now() / 1000),
    aud: DEFAULT_MERCHANT_AUDIENCE,
    nonce: NONCE,
    sd_hash: sha256B64Url(compact),
  })
    .setProtectedHeader(header)
    .sign(holder.privateKey);
  return compact + kb;
}

async function oid4payMandate(): Promise<Harness> {
  const asKey = await makeMlDsaKey("as-structure-kid");
  const holder = await makeMlDsaKey("holder-structure-kid");
  return {
    async present(claims, disclosures) {
      const now = Math.floor(Date.now() / 1000);
      const payload = {
        vct: DEFAULT_VCT,
        iss: DEFAULT_AS_ISSUER,
        sub: "principal-structure",
        aud: DEFAULT_MERCHANT_AUDIENCE,
        iat: now,
        nbf: now,
        exp: now + 600,
        mandate_id: "mandate-structure",
        agent_client_id: "agent-structure",
        oid4ac_version: "1.0",
        cnf: { jkt: thumbprintOf(holder) },
        _sd_alg: "sha-256",
        ...claims,
      };
      const issuerJws = await signJws(asKey, { typ: "vc+sd-jwt", alg: "ML-DSA-65", kid: asKey.kid }, payload);
      const compact = `${issuerJws}~${disclosures.map((d) => `${d.disclosure}~`).join("")}`;
      return compact + (await mintKbJwt({
        sdJwtCompactWithoutKb: compact,
        aud: DEFAULT_MERCHANT_AUDIENCE,
        nonce: NONCE,
        holderKey: holder,
      }));
    },
    async verify(presentation) {
      return (await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        expectedNonce: NONCE,
      })) as unknown as Record<string, unknown>;
    },
  };
}

async function trustedIssuerCredential(): Promise<Harness> {
  const issuerKey = await makeP256("issuer-structure-kid");
  const holder = await makeP256("holder-structure-kid");
  return {
    async present(claims, disclosures) {
      const now = Math.floor(Date.now() / 1000);
      const payload = {
        iss: TRUSTED_ISSUER,
        vct: "mandate.checkout.1",
        iat: now,
        nbf: now,
        exp: now + 600,
        cnf: { jwk: publicMembers(holder.publicJwk) },
        _sd_alg: "sha-256",
        ...claims,
      };
      const issuerJws = await new SignJWT(payload)
        .setProtectedHeader({ alg: "ES256", typ: "dc+sd-jwt", kid: issuerKey.kid })
        .sign(issuerKey.privateKey);
      return await withKeyBinding(issuerJws, disclosures, holder, false);
    },
    async verify(presentation) {
      return (await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
        trustedIssuers: [{ issuer: TRUSTED_ISSUER, jwks: { keys: [issuerKey.publicJwk] } }],
        expectedNonce: NONCE,
      })) as unknown as Record<string, unknown>;
    },
  };
}

interface Case {
  title: string;
  build(): { claims: Record<string, unknown>; disclosures: Disclosure[] };
  fragment: string;
}

const rejectedCases: Case[] = [
  {
    title: "a disclosure named _sd",
    build() {
      const d = property("_sd", ["not-a-digest"]);
      return { claims: { _sd: [d.digest] }, disclosures: [d] };
    },
    fragment: 'disclosure claim name "_sd" is reserved',
  },
  {
    title: 'a disclosure named "..."',
    build() {
      const d = property("...", "value");
      return { claims: { _sd: [d.digest] }, disclosures: [d] };
    },
    fragment: 'disclosure claim name "..." is reserved',
  },
  {
    title: "a disclosure named like a claim at the _sd level (_sd_alg)",
    build() {
      const d = property("_sd_alg", "sha-256");
      return { claims: { _sd: [d.digest] }, disclosures: [d] };
    },
    fragment: "collides with existing claim _sd_alg",
  },
  {
    title: "a digest listed twice in _sd, nothing disclosed",
    build() {
      const d = property("currency", "EUR");
      return { claims: { _sd: [d.digest, d.digest] }, disclosures: [] };
    },
    fragment: "appears more than once in the issuer payload",
  },
  {
    title: "a digest listed twice in _sd, disclosed once",
    build() {
      const d = property("currency", "EUR");
      return { claims: { _sd: [d.digest, d.digest] }, disclosures: [d] };
    },
    fragment: "appears more than once in the issuer payload",
  },
  {
    title: "a digest both in _sd and in an array",
    build() {
      const e = element({ sku: "demo", qty: 1 });
      return { claims: { _sd: [e.digest], line_items: [{ "...": e.digest }] }, disclosures: [] };
    },
    fragment: "appears more than once in the issuer payload",
  },
  {
    title: "a digest twice in one array",
    build() {
      const e = element({ sku: "demo", qty: 1 });
      return {
        claims: { line_items: [{ "...": e.digest }, { "...": e.digest }] },
        disclosures: [e],
      };
    },
    fragment: "appears more than once in the issuer payload",
  },
  {
    title: "a nested _sd in an always-disclosed claim, nothing disclosed",
    build() {
      const d = property("ip", "203.0.113.7");
      return { claims: { consent_evidence: { _sd: [d.digest] } }, disclosures: [] };
    },
    fragment: "nested selective disclosure",
  },
  {
    title: "a nested _sd whose disclosure is presented",
    build() {
      const d = property("ip", "203.0.113.7");
      return { claims: { consent_evidence: { _sd: [d.digest] } }, disclosures: [d] };
    },
    fragment: "nested selective disclosure",
  },
  {
    title: "a nested array element digest",
    build() {
      const e = element("tag");
      return { claims: { consent_evidence: { tags: [{ "...": e.digest }] } }, disclosures: [] };
    },
    fragment: "nested selective disclosure",
  },
  {
    title: "an _sd inside an array element of a top-level array",
    build() {
      const d = property("qty", 1);
      return { claims: { line_items: [{ sku: "demo", _sd: [d.digest] }] }, disclosures: [] };
    },
    fragment: "nested selective disclosure",
  },
  {
    title: "an _sd inside a disclosed claim value",
    build() {
      const inner = property("ip", "203.0.113.7");
      const outer = property("consent_evidence", { _sd: [inner.digest] });
      return { claims: { _sd: [outer.digest] }, disclosures: [outer] };
    },
    fragment: "nested selective disclosure",
  },
  {
    title: "an array element disclosure whose value is a digest placeholder",
    build() {
      const inner = element("tag");
      const outer = element({ "...": inner.digest });
      return { claims: { line_items: [{ "...": outer.digest }] }, disclosures: [outer] };
    },
    fragment: "nested selective disclosure",
  },
  {
    title: "an array element digest with extra members",
    build() {
      const e = element("tag");
      return { claims: { line_items: [{ "...": e.digest, sku: "demo" }] }, disclosures: [] };
    },
    fragment: "malformed array element digest",
  },
  {
    title: "an _sd that is not an array of digest strings",
    build() {
      return { claims: { _sd: "not-an-array" }, disclosures: [] };
    },
    fragment: "_sd must be an array of digest strings",
  },
];

describe.each([
  ["OID4Pay mandate", oid4payMandate],
  ["trusted-issuer credential", trustedIssuerCredential],
])("disclosure structure: %s", (_name, makeHarness) => {
  test("well-formed top-level disclosures and array elements accepted", async () => {
    const harness = await makeHarness();
    const amount = property("amount_minor", 2599);
    const currency = property("currency", "EUR");
    const merchant = property("merchant", DEFAULT_MERCHANT_AUDIENCE);
    const item = element({ sku: "demo", qty: 1 });
    const undisclosed = element({ sku: "other", qty: 2 });
    const presentation = await harness.present(
      {
        _sd: [amount.digest, currency.digest, merchant.digest].sort(),
        line_items: [{ "...": item.digest }, { "...": undisclosed.digest }],
      },
      [amount, currency, merchant, item],
    );
    const result = await harness.verify(presentation);
    expect(result["amountMinor"]).toBe(2599);
    expect(result["lineItems"]).toEqual([{ sku: "demo", qty: 1 }, null]);
  });

  test('a "..." key outside an array is an ordinary claim', async () => {
    const harness = await makeHarness();
    const presentation = await harness.present({ note: { "...": "literal" } }, []);
    const result = await harness.verify(presentation);
    expect((result["disclosedClaims"] as Record<string, unknown>)["note"]).toEqual({
      "...": "literal",
    });
  });

  test.each(rejectedCases.map((c) => [c.title, c] as const))(
    "%s rejected",
    async (_title, testCase) => {
      const harness = await makeHarness();
      const { claims, disclosures } = testCase.build();
      const presentation = await harness.present(claims, disclosures);
      await expect(harness.verify(presentation)).rejects.toMatchObject({
        code: "invalid_mandate_format",
        message: expect.stringContaining(testCase.fragment),
      });
    },
  );
});
