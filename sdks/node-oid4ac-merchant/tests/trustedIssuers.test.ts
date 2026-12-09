/**
 * Trusted-issuer acceptance of AP2 and Verifiable Intent shaped
 * credentials.
 *
 * Every vector is minted here with jose: an ES256 issuer key, an ES256
 * holder key, `typ: dc+sd-jwt`, holder binding through `cnf.jwk`, and
 * amount, currency and payee carried as selectively disclosed claims.
 * The OID4Pay mandate vectors come from the shared fixtures so the
 * existing shape is exercised unchanged next to the new one.
 */

import { createHmac, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { SignJWT, exportJWK, type JWK } from "jose";
import { describe, expect, test } from "vitest";
import {
  JWKSCache,
  verifyMandate,
  type TrustedIssuer,
  type VerifiedTrustedCredential,
  type VerifyMandateWithTrustedIssuersOptions,
} from "../src/index.js";
import { sha256B64Url } from "../src/jwk.js";
import { thirdPartyJktThumbprint as jktThumbprint } from "../src/trustedIssuers.js";
import {
  DEFAULT_AS_ISSUER,
  DEFAULT_MERCHANT_AUDIENCE,
  DEFAULT_VCT,
  buildPresentation,
  issueMandate,
  makeMlDsaKey,
  mintKbJwt,
} from "./fixtures.js";

const AP2_ISSUER = "https://credentials.payments-issuer.example";
const AP2_VCT = "mandate.checkout.1";
const NONCE = "ap2-presentation-nonce";
const PAYEE = DEFAULT_MERCHANT_AUDIENCE;
const DEFAULT_DISCLOSED: Record<string, unknown> = {
  amount_minor: 4200,
  currency: "EUR",
  merchant: PAYEE,
};

interface SigningKey {
  kid: string;
  alg: "ES256" | "EdDSA";
  privateKey: KeyObject;
  publicJwk: JWK & { kid: string };
}

async function makeEs256Key(kid: string): Promise<SigningKey> {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const exported = await exportJWK(publicKey);
  return { kid, alg: "ES256", privateKey, publicJwk: { ...exported, kid, alg: "ES256", use: "sig" } };
}

async function makeEd25519SigningKey(kid: string): Promise<SigningKey> {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const exported = await exportJWK(publicKey);
  return { kid, alg: "EdDSA", privateKey, publicJwk: { ...exported, kid, alg: "EdDSA", use: "sig" } };
}

function publicMembers(jwk: JWK): JWK {
  return jwk.kty === "EC"
    ? { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }
    : { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
}

function b64json(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf-8").toString("base64url");
}

function disclose(name: string, value: unknown): { disclosure: string; digest: string } {
  const salt = randomBytes(16).toString("base64url");
  const disclosure = b64json([salt, name, value]);
  return { disclosure, digest: sha256B64Url(disclosure) };
}

function withoutKb(issuerJws: string, disclosures: string[]): string {
  return `${issuerJws}~${disclosures.map((d) => `${d}~`).join("")}`;
}

interface KbOptions {
  key: SigningKey;
  headerJwk?: JWK;
  aud?: string;
  nonce?: string;
}

async function signKb(compactWithoutKb: string, options: KbOptions): Promise<string> {
  const header: { alg: string; typ: string; jwk?: JWK } = {
    alg: options.key.alg,
    typ: "kb+jwt",
  };
  if (options.headerJwk !== undefined) {
    header.jwk = options.headerJwk;
  }
  return await new SignJWT({
    iat: Math.floor(Date.now() / 1000),
    aud: options.aud ?? DEFAULT_MERCHANT_AUDIENCE,
    nonce: options.nonce ?? NONCE,
    sd_hash: sha256B64Url(compactWithoutKb),
  })
    .setProtectedHeader(header)
    .sign(options.key.privateKey);
}

interface Ap2Options {
  issuerKey: SigningKey;
  holderKey: SigningKey;
  iss?: string;
  vct?: string;
  typ?: string;
  extraHeader?: Record<string, unknown>;
  omitKid?: boolean;
  cnf?: Record<string, unknown>;
  disclosed?: Record<string, unknown>;
  extraClaims?: Record<string, unknown>;
  omitClaims?: string[];
  kbKey?: SigningKey;
  kbHeaderJwk?: JWK;
  kbAud?: string;
}

interface Ap2Vector {
  presentation: string;
  issuerJws: string;
  disclosures: string[];
  kbJwt: string;
}

async function mintAp2(options: Ap2Options): Promise<Ap2Vector> {
  const now = Math.floor(Date.now() / 1000);
  const disclosures: string[] = [];
  const digests: string[] = [];
  for (const [name, value] of Object.entries(options.disclosed ?? DEFAULT_DISCLOSED)) {
    const { disclosure, digest } = disclose(name, value);
    disclosures.push(disclosure);
    digests.push(digest);
  }
  const payload: Record<string, unknown> = {
    iss: options.iss ?? AP2_ISSUER,
    vct: options.vct ?? AP2_VCT,
    iat: now,
    nbf: now,
    exp: now + 600,
    cnf: options.cnf ?? { jwk: publicMembers(options.holderKey.publicJwk) },
    _sd_alg: "sha-256",
    _sd: digests.sort(),
    ...options.extraClaims,
  };
  for (const name of options.omitClaims ?? []) {
    delete payload[name];
  }
  const header: Record<string, unknown> = {
    alg: options.issuerKey.alg,
    typ: options.typ ?? "dc+sd-jwt",
    ...options.extraHeader,
  };
  if (options.omitKid !== true) {
    header["kid"] = options.issuerKey.kid;
  }
  const issuerJws = await new SignJWT(payload)
    .setProtectedHeader(header as { alg: string })
    .sign(options.issuerKey.privateKey);
  const kbJwt = await signKb(withoutKb(issuerJws, disclosures), {
    key: options.kbKey ?? options.holderKey,
    headerJwk: options.kbHeaderJwk,
    aud: options.kbAud,
  });
  return {
    presentation: withoutKb(issuerJws, disclosures) + kbJwt,
    issuerJws,
    disclosures,
    kbJwt,
  };
}

/** Re-present a (forged) issuer JWS with a KB-JWT minted over it. */
async function represent(
  issuerJws: string,
  disclosures: string[],
  holderKey: SigningKey,
): Promise<string> {
  const compact = withoutKb(issuerJws, disclosures);
  return compact + (await signKb(compact, { key: holderKey }));
}

function trusted(issuerKey: SigningKey, extra: Partial<TrustedIssuer> = {}): TrustedIssuer {
  return { issuer: AP2_ISSUER, jwks: { keys: [issuerKey.publicJwk] }, ...extra };
}

function routing(
  issuerKey: SigningKey,
  extra: Partial<VerifyMandateWithTrustedIssuersOptions> = {},
): VerifyMandateWithTrustedIssuersOptions {
  return { trustedIssuers: [trusted(issuerKey)], expectedNonce: NONCE, ...extra };
}

async function keys(): Promise<{ issuerKey: SigningKey; holderKey: SigningKey }> {
  return {
    issuerKey: await makeEs256Key("ap2-issuer-1"),
    holderKey: await makeEs256Key("ap2-holder-1"),
  };
}

describe("trusted issuers: AP2-shaped credentials", () => {
  test("AP2-shaped credential (dc+sd-jwt, ES256, cnf.jwk) accepted under a trusted issuer", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    const result = await verifyMandate(
      vector.presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      routing(issuerKey),
    );
    expect(result.profile).toBe("trusted_issuer");
    const credential = result as VerifiedTrustedCredential;
    expect(credential.issuer).toBe(AP2_ISSUER);
    expect(credential.vct).toBe(AP2_VCT);
    expect(credential.amountMinor).toBe(4200);
    expect(credential.currency).toBe("EUR");
    expect(credential.merchant).toBe(PAYEE);
    expect(credential.cnfJkt).toBe(jktThumbprint(holderKey.publicJwk));
    expect(credential.audienceResolved).toBe(DEFAULT_MERCHANT_AUDIENCE);
    expect(credential.mandateId).toBeNull();
    expect(credential.agentClientId).toBeNull();
    expect(credential.principalId).toBeNull();
    expect(credential.offerDigest).toBeNull();
  });

  test("same credential with an untrusted iss rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey, iss: "https://rogue-issuer.example" });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "untrusted_issuer" });
  });

  test("a verifier configured only for OID4Pay refuses the AP2 credential", async () => {
    const { issuerKey, holderKey } = await keys();
    const asKey = await makeMlDsaKey("as-only-kid");
    const vector = await mintAp2({ issuerKey, holderKey });
    // Without trustedIssuers the mandate profile stays ML-DSA-65 only.
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("mandate algorithm whitelist") });
    // With routing on and no trusted issuer listed, the iss is refused.
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        trustedIssuers: [],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "untrusted_issuer" });
  });

  test("cnf.jkt and cnf.jwk that disagree rejected; agreeing pair accepted", async () => {
    const { issuerKey, holderKey } = await keys();
    const otherKey = await makeEs256Key("ap2-other-holder");
    const conflicting = await mintAp2({
      issuerKey,
      holderKey,
      cnf: {
        jwk: publicMembers(holderKey.publicJwk),
        jkt: jktThumbprint(otherKey.publicJwk),
      },
    });
    await expect(
      verifyMandate(conflicting.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "holder_binding_mismatch" });

    const agreeing = await mintAp2({
      issuerKey,
      holderKey,
      cnf: {
        jwk: publicMembers(holderKey.publicJwk),
        jkt: jktThumbprint(holderKey.publicJwk),
      },
    });
    const result = await verifyMandate(
      agreeing.presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      routing(issuerKey),
    );
    expect(result.cnfJkt).toBe(jktThumbprint(holderKey.publicJwk));
  });

  test("dc+sd-jwt and vc+sd-jwt both accepted; any other typ rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const legacyTyp = await mintAp2({ issuerKey, holderKey, typ: "vc+sd-jwt" });
    const result = await verifyMandate(
      legacyTyp.presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      routing(issuerKey),
    );
    expect(result.profile).toBe("trusted_issuer");
    const plainJwt = await mintAp2({ issuerKey, holderKey, typ: "JWT" });
    await expect(
      verifyMandate(plainJwt.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims", message: expect.stringContaining("typ") });
  });

  test("EdDSA credential from a trusted issuer accepted", async () => {
    const issuerKey = await makeEd25519SigningKey("ap2-issuer-ed");
    const holderKey = await makeEd25519SigningKey("ap2-holder-ed");
    const vector = await mintAp2({ issuerKey, holderKey });
    const result = await verifyMandate(
      vector.presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      routing(issuerKey),
    );
    expect(result.profile).toBe("trusted_issuer");
  });
});

describe("trusted issuers: algorithm whitelist", () => {
  test("alg=none issuer JWT rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    const payloadSegment = vector.issuerJws.split(".")[1]!;
    const unsigned = `${b64json({ alg: "none", typ: "dc+sd-jwt" })}.${payloadSegment}.`;
    const presentation = await represent(unsigned, vector.disclosures, holderKey);
    await expect(
      verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("credential algorithm whitelist") });
  });

  test("HMAC issuer JWT rejected, including the issuer public key used as the secret", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    const payloadSegment = vector.issuerJws.split(".")[1]!;
    const secrets = [randomBytes(32), Buffer.from(JSON.stringify(issuerKey.publicJwk))];
    for (const secret of secrets) {
      const signingInput = `${b64json({ alg: "HS256", typ: "dc+sd-jwt", kid: issuerKey.kid })}.${payloadSegment}`;
      const mac = createHmac("sha256", secret).update(signingInput).digest("base64url");
      const presentation = await represent(`${signingInput}.${mac}`, vector.disclosures, holderKey);
      await expect(
        verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
      ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("credential algorithm whitelist") });
    }
  });

  test("RS256 issuer JWT rejected even when the issuer JWKS lists the RSA key", async () => {
    const { issuerKey, holderKey } = await keys();
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaJwk = { ...(await exportJWK(publicKey)), kid: "ap2-rsa", alg: "RS256" };
    const rsaKey = { kid: "ap2-rsa", alg: "RS256", privateKey, publicJwk: rsaJwk };
    const vector = await mintAp2({ issuerKey: rsaKey as unknown as SigningKey, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        trustedIssuers: [
          { issuer: AP2_ISSUER, jwks: { keys: [issuerKey.publicJwk, rsaJwk] } },
        ],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("credential algorithm whitelist") });
  });

  test("alg=none and HMAC KB-JWT rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    const compact = withoutKb(vector.issuerJws, vector.disclosures);
    const kbPayload = b64json({
      iat: Math.floor(Date.now() / 1000),
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: NONCE,
      sd_hash: sha256B64Url(compact),
    });
    const noneKb = `${b64json({ alg: "none", typ: "kb+jwt" })}.${kbPayload}.`;
    await expect(
      verifyMandate(compact + noneKb, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_alg_rejected" });

    const hmacInput = `${b64json({ alg: "HS256", typ: "kb+jwt" })}.${kbPayload}`;
    const mac = createHmac("sha256", randomBytes(32)).update(hmacInput).digest("base64url");
    await expect(
      verifyMandate(`${compact}${hmacInput}.${mac}`, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_alg_rejected" });
  });

  test("trusted issuer narrowed to EdDSA refuses ES256", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        trustedIssuers: [trusted(issuerKey, { algorithms: ["EdDSA"] })],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("not configured for alg ES256") });
  });

  test.each([["HS256"], ["RS256"], ["none"]])(
    "trusted issuer config cannot widen the algorithm list (%s)",
    async (alg) => {
      const { issuerKey, holderKey } = await keys();
      const vector = await mintAp2({ issuerKey, holderKey });
      await expect(
        verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
          trustedIssuers: [
            trusted(issuerKey, { algorithms: [alg] as unknown as TrustedIssuer["algorithms"] }),
          ],
          expectedNonce: NONCE,
        }),
      ).rejects.toMatchObject({ code: "issuer_config_invalid", message: expect.stringContaining("non-empty subset of EdDSA, ES256") });
    },
  );
});

describe("trusted issuers: issuer keys", () => {
  test("credential signed by a key outside the issuer JWKS rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const rogue = await makeEs256Key(issuerKey.kid);
    const vector = await mintAp2({ issuerKey: rogue, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("signature failed verification") });
  });

  test("JWKS members with private material, enc use or another alg are never used", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    const privateJwk = {
      ...(issuerKey.privateKey.export({ format: "jwk" }) as JWK),
      kid: issuerKey.kid,
    };
    const unusable = [
      privateJwk,
      { ...issuerKey.publicJwk, use: "enc" },
      { ...issuerKey.publicJwk, alg: "ES384" },
      { ...issuerKey.publicJwk, key_ops: ["encrypt"] },
    ];
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        trustedIssuers: [{ issuer: AP2_ISSUER, jwks: { keys: unusable as JWK[] } }],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("no usable ES256 key") });
  });

  test("without a kid every usable issuer key is tried", async () => {
    const { issuerKey, holderKey } = await keys();
    const unrelated = await makeEs256Key("ap2-issuer-old");
    const vector = await mintAp2({ issuerKey, holderKey, omitKid: true });
    const result = await verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
      trustedIssuers: [
        { issuer: AP2_ISSUER, jwks: { keys: [unrelated.publicJwk, issuerKey.publicJwk] } },
      ],
      expectedNonce: NONCE,
    });
    expect(result.profile).toBe("trusted_issuer");
  });

  test("issuer JWT carrying the b64 header parameter rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey, extraHeader: { b64: true } });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "invalid_mandate_format" });
  });

  test("jwksUrl is cached and refreshed once on a kid miss", async () => {
    const { issuerKey, holderKey } = await keys();
    let served: { keys: JWK[] } = { keys: [issuerKey.publicJwk] };
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response(JSON.stringify(served), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as unknown as typeof fetch;
    const jwksCache = new JWKSCache({ fetchImpl });
    const options: VerifyMandateWithTrustedIssuersOptions = {
      trustedIssuers: [
        { issuer: AP2_ISSUER, jwksUrl: "https://credentials.payments-issuer.example/jwks.json" },
      ],
      jwksCache,
      expectedNonce: NONCE,
    };

    for (let i = 0; i < 2; i += 1) {
      const vector = await mintAp2({ issuerKey, holderKey });
      const result = await verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, options);
      expect(result.profile).toBe("trusted_issuer");
    }
    expect(calls).toBe(1);

    const rotated = await makeEs256Key("ap2-issuer-2");
    served = { keys: [issuerKey.publicJwk, rotated.publicJwk] };
    const vector = await mintAp2({ issuerKey: rotated, holderKey });
    const result = await verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, options);
    expect(result.profile).toBe("trusted_issuer");
    expect(calls).toBe(2);
  });
});

describe("trusted issuers: key binding JWT", () => {
  test("KB-JWT signed by another key rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const other = await makeEs256Key("ap2-other");
    const vector = await mintAp2({ issuerKey, holderKey, kbKey: other });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_signature_invalid" });
  });

  test("KB-JWT header jwk must be the bound holder key", async () => {
    const { issuerKey, holderKey } = await keys();
    const other = await makeEs256Key("ap2-other");
    const foreign = await mintAp2({
      issuerKey,
      holderKey,
      kbKey: other,
      kbHeaderJwk: publicMembers(other.publicJwk),
    });
    await expect(
      verifyMandate(foreign.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_jkt_mismatch" });

    const own = await mintAp2({
      issuerKey,
      holderKey,
      kbHeaderJwk: publicMembers(holderKey.publicJwk),
    });
    const result = await verifyMandate(own.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey));
    expect(result.profile).toBe("trusted_issuer");
  });

  test("KB-JWT aud, nonce and sd_hash enforced", async () => {
    const { issuerKey, holderKey } = await keys();
    const wrongAud = await mintAp2({ issuerKey, holderKey, kbAud: "https://other.example.com" });
    await expect(
      verifyMandate(wrongAud.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_aud_mismatch" });

    const vector = await mintAp2({ issuerKey, holderKey });
    await expect(
      verifyMandate(
        vector.presentation,
        DEFAULT_MERCHANT_AUDIENCE,
        routing(issuerKey, { expectedNonce: "fresh-nonce-for-this-presentation" }),
      ),
    ).rejects.toMatchObject({ code: "kb_jwt_nonce_mismatch" });

    // Dropping a disclosure after the KB-JWT was minted breaks sd_hash.
    const trimmed = withoutKb(vector.issuerJws, vector.disclosures.slice(1)) + vector.kbJwt;
    await expect(
      verifyMandate(trimmed, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_sd_hash_mismatch" });
  });
});

describe("trusted issuers: claims", () => {
  test.each([
    ["expired", { extraClaims: { exp: Math.floor(Date.now() / 1000) - 10 } }, "has expired"],
    ["exp missing", { omitClaims: ["exp"] }, "exp missing"],
    ["iat missing", { omitClaims: ["iat"] }, "iat missing"],
    [
      "nbf in the future",
      { extraClaims: { nbf: Math.floor(Date.now() / 1000) + 3600 } },
      "not yet valid",
    ],
    ["vct missing", { omitClaims: ["vct"] }, "vct missing"],
    ["cnf missing", { omitClaims: ["cnf"] }, "cnf missing"],
    ["unsupported _sd_alg", { extraClaims: { _sd_alg: "sha-512" } }, "_sd_alg"],
    ["OID4Pay mandate vct", { vct: DEFAULT_VCT }, "OID4Pay mandate type"],
    [
      "malformed amount",
      { disclosed: { ...DEFAULT_DISCLOSED, amount_minor: "4200" } },
      "amount_minor must be",
    ],
    [
      "malformed currency",
      { disclosed: { ...DEFAULT_DISCLOSED, currency: "eur" } },
      "currency must be",
    ],
  ])("%s rejected as invalid_mandate_claims", async (_label, overrides, fragment) => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey, ...(overrides as Partial<Ap2Options>) });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims", message: expect.stringContaining(fragment) });
  });

  test("credential aud, when present, must name the merchant", async () => {
    const { issuerKey, holderKey } = await keys();
    const elsewhere = await mintAp2({
      issuerKey,
      holderKey,
      extraClaims: { aud: "https://other.example.com" },
    });
    await expect(
      verifyMandate(elsewhere.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "audience_mismatch" });

    const here = await mintAp2({
      issuerKey,
      holderKey,
      extraClaims: { aud: ["https://other.example.com", DEFAULT_MERCHANT_AUDIENCE] },
    });
    const result = await verifyMandate(here.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey));
    expect(result.audienceResolved).toBe(DEFAULT_MERCHANT_AUDIENCE);
  });

  test("per-issuer vct pin enforced", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        trustedIssuers: [trusted(issuerKey, { vct: ["mandate.cart.1"] })],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims", message: expect.stringContaining("is not accepted from issuer") });
    const result = await verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
      trustedIssuers: [trusted(issuerKey, { vct: AP2_VCT })],
      expectedNonce: NONCE,
    });
    expect(result.vct).toBe(AP2_VCT);
  });

  test("sub and OID4AC claims are returned when the credential carries them", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({
      issuerKey,
      holderKey,
      extraClaims: { sub: "principal-at-issuer" },
    });
    const result = await verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey));
    expect(result.principalId).toBe("principal-at-issuer");
  });

  test("pinned amount, currency and payee accepted when equal", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    const result = await verifyMandate(
      vector.presentation,
      DEFAULT_MERCHANT_AUDIENCE,
      routing(issuerKey, {
        expectedAmountMinor: 4200,
        expectedCurrency: "EUR",
        expectedPayee: PAYEE,
      }),
    );
    expect(result.amountMinor).toBe(4200);
  });

  test.each([
    [{ expectedAmountMinor: 4300 }, DEFAULT_DISCLOSED, "amount_mismatch"],
    [{ expectedCurrency: "USD" }, DEFAULT_DISCLOSED, "currency_mismatch"],
    [{ expectedPayee: "https://other.example.com" }, DEFAULT_DISCLOSED, "payee_mismatch"],
    [{ expectedAmountMinor: 4200 }, { currency: "EUR", merchant: PAYEE }, "amount_mismatch"],
  ])("pinned %o against %o rejected with %s", async (pins, disclosed, code) => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey, disclosed });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey, pins)),
    ).rejects.toMatchObject({ code });
  });
});

describe("trusted issuers: the OID4Pay profile is not loosened", () => {
  test("OID4Pay mandates still verify, under the oid4ac profile, next to a trusted issuer", async () => {
    const { issuerKey } = await keys();
    const asKey = await makeMlDsaKey("as-routing-kid");
    const asHolder = await makeMlDsaKey();
    const { presentation, mandateId } = await buildPresentation({
      asKey,
      holderKey: asHolder,
      nonce: NONCE,
      typ: "dc+sd-jwt",
    });
    const result = await verifyMandate(presentation, DEFAULT_MERCHANT_AUDIENCE, {
      jwks: { keys: [asKey.publicJwk] },
      expectedIssuer: DEFAULT_AS_ISSUER,
      trustedIssuers: [trusted(issuerKey)],
      expectedNonce: NONCE,
    });
    expect(result.profile).toBe("oid4ac");
    if (result.profile === "oid4ac") {
      expect(result.mandateId).toBe(mandateId);
    }
  });

  test("an ES256 credential claiming the OID4Pay issuer rejected", async () => {
    const { issuerKey, holderKey } = await keys();
    const asKey = await makeMlDsaKey("as-routing-kid");
    const vector = await mintAp2({ issuerKey, holderKey, iss: DEFAULT_AS_ISSUER, vct: DEFAULT_VCT });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        trustedIssuers: [trusted(issuerKey)],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_signature", message: expect.stringContaining("mandate algorithm whitelist") });
  });

  test("OID4AC claim requirements still apply to OID4Pay mandates", async () => {
    const { issuerKey } = await keys();
    const asKey = await makeMlDsaKey("as-routing-kid");
    const asHolder = await makeMlDsaKey();
    const issued = await issueMandate({ asKey, holderKey: asHolder, oid4acVersion: "0.9" });
    const kb = await mintKbJwt({
      sdJwtCompactWithoutKb: issued.compact,
      aud: DEFAULT_MERCHANT_AUDIENCE,
      nonce: NONCE,
      holderKey: asHolder,
    });
    await expect(
      verifyMandate(issued.compact + kb, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [asKey.publicJwk] },
        expectedIssuer: DEFAULT_AS_ISSUER,
        trustedIssuers: [trusted(issuerKey)],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_mandate_claims", message: expect.stringContaining("oid4ac_version") });
  });

  test.each([
    [
      "the OID4Pay issuer listed as trusted",
      { expectedIssuer: AP2_ISSUER, jwks: { keys: [] } },
      undefined,
      "is the OID4Pay issuer",
    ],
    ["a duplicate issuer", {}, "duplicate", "listed twice"],
    ["both jwks and jwksUrl", {}, "both", "exactly one of jwks and jwksUrl"],
    ["an http jwksUrl", {}, "http", "must use https"],
  ])("issuer_config_invalid for %s", async (_label, extra, variant, fragment) => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    let entries: TrustedIssuer[] = [trusted(issuerKey)];
    if (variant === "duplicate") {
      entries = [trusted(issuerKey), trusted(issuerKey)];
    } else if (variant === "both") {
      entries = [trusted(issuerKey, { jwksUrl: "https://credentials.payments-issuer.example/jwks.json" })];
    } else if (variant === "http") {
      entries = [{ issuer: AP2_ISSUER, jwksUrl: "http://credentials.payments-issuer.example/jwks.json" }];
    }
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        ...extra,
        trustedIssuers: entries,
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "issuer_config_invalid", message: expect.stringContaining(fragment) });
  });

  test("routing with nothing configured reports jwks_missing", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        expectedIssuer: DEFAULT_AS_ISSUER,
        trustedIssuers: [],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "jwks_missing" });
  });

  test("an empty trusted list without expectedIssuer is invalid_options", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        trustedIssuers: [],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_options" });
  });

  test("AS JWKS with trustedIssuers but no expectedIssuer is invalid_options", async () => {
    const { issuerKey, holderKey } = await keys();
    const vector = await mintAp2({ issuerKey, holderKey });
    await expect(
      verifyMandate(vector.presentation, DEFAULT_MERCHANT_AUDIENCE, {
        jwks: { keys: [] },
        trustedIssuers: [trusted(issuerKey)],
        expectedNonce: NONCE,
      }),
    ).rejects.toMatchObject({ code: "invalid_options", message: expect.stringContaining("expectedIssuer") });
  });
});

describe("RFC 7638 thumbprint known answers", () => {
  // Published vectors: RFC 8037 appendix A.3 (Ed25519) and the RFC 9449
  // section 6.1 example DPoP key (P-256).
  const ED25519_JWK: JWK = {
    kty: "OKP",
    crv: "Ed25519",
    x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
  };
  const ED25519_JKT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
  const P256_JWK: JWK = {
    kty: "EC",
    crv: "P-256",
    x: "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
    y: "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
  };
  const P256_JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

  test("published thumbprints reproduce", () => {
    expect(jktThumbprint(ED25519_JWK)).toBe(ED25519_JKT);
    expect(jktThumbprint(P256_JWK)).toBe(P256_JKT);
  });

  test("cnf.jwk agrees with its published cnf.jkt; a changed jkt does not", async () => {
    const { issuerKey, holderKey } = await keys();
    // The binding agrees, so verification reaches the KB-JWT, which the
    // test holder cannot sign for the published key.
    const agreeing = await mintAp2({ issuerKey, holderKey, cnf: { jwk: P256_JWK, jkt: P256_JKT } });
    await expect(
      verifyMandate(agreeing.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "kb_jwt_signature_invalid" });

    const changed = `${P256_JKT.slice(0, -1)}${P256_JKT.endsWith("I") ? "J" : "I"}`;
    const conflicting = await mintAp2({ issuerKey, holderKey, cnf: { jwk: P256_JWK, jkt: changed } });
    await expect(
      verifyMandate(conflicting.presentation, DEFAULT_MERCHANT_AUDIENCE, routing(issuerKey)),
    ).rejects.toMatchObject({ code: "holder_binding_mismatch" });
  });
});
