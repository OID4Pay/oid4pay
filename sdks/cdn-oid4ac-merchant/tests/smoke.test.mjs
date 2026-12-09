// Smoke tests for the CDN bundle.
//
// The browser-targeted entry point at src/index.js runs auto-boot
// code under `if (typeof window !== 'undefined')` which the Node
// test runner does not satisfy, so importing the module here is
// inert from a side-effect standpoint. We test the pure verifier
// helpers (canonicalOfferDigest and verifyOffer) using the Web Crypto
// API that ships in Node as `globalThis.crypto` for SHA-256 and the
// bundled ML-DSA-65 verifier for signatures.

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { canonicalOfferDigest } from "../src/offer.js";
import { verifyOffer as verifyOfferStrict } from "../src/offer.js";
import { verifyOffer } from "./pinned.mjs";
import { OfferVerifyError } from "../src/errors.js";
import {
  makeEd25519Key,
  makeMlDsaKey,
  makeP256Key,
  makeX25519EncJwk,
} from "./fixtures.mjs";

const OFFER_BODY = {
  "@context": "https://schema.org",
  "@type": "Offer",
  merchant: "https://shop.example.com",
  price: "25.99",
  priceCurrency: "EUR",
};

function canonicalDigestServerSide(body) {
  // Reference implementation: sorted-keys compact JSON + SHA-256.
  function sorted(value) {
    if (value === null || value === undefined) return JSON.stringify(value ?? null);
    if (Array.isArray(value)) return `[${value.map(sorted).join(",")}]`;
    if (typeof value === "object") {
      const entries = Object.entries(value).sort(([a], [b]) =>
        a < b ? -1 : a > b ? 1 : 0,
      );
      return `{${entries
        .map(([k, v]) => `${JSON.stringify(k)}:${sorted(v)}`)
        .join(",")}}`;
    }
    return JSON.stringify(value);
  }
  return createHash("sha256").update(sorted(body), "utf-8").digest();
}

// `key` comes from ./fixtures.mjs; `alg` overrides the alg the signature
// input names (the signature is still made with `key`).
function buildSignedOffer({ targetUri, body, key, alg, lifetime = 60 }) {
  const components = [
    "@method",
    "@target-uri",
    "@authority",
    "content-type",
    "content-digest",
  ];
  const now = Math.floor(Date.now() / 1000);
  const created = now;
  const expires = now + lifetime;
  const nonce = "test-nonce";
  const label = "sig1";

  const digestBytes = canonicalDigestServerSide(body);
  const contentDigest = `sha-256=:${digestBytes.toString("base64")}:`;

  const url = new URL(targetUri);
  let authority = url.host.toLowerCase();
  if (url.protocol === "https:" && authority.endsWith(":443"))
    authority = authority.slice(0, -":443".length);
  else if (url.protocol === "http:" && authority.endsWith(":80"))
    authority = authority.slice(0, -":80".length);

  const componentsSerialised = components.map((c) => `"${c}"`).join(" ");
  const paramsValue = `(${componentsSerialised});keyid="${key.kid}";created=${created};expires=${expires};alg="${alg ?? key.httpAlg}";nonce="${nonce}"`;
  const signatureInput = `${label}=${paramsValue}`;

  const lines = [];
  for (const c of components) {
    if (c === "@method") lines.push(`"@method": GET`);
    else if (c === "@target-uri") lines.push(`"@target-uri": ${targetUri}`);
    else if (c === "@authority") lines.push(`"@authority": ${authority}`);
    else if (c === "content-type") lines.push(`"content-type": application/json`);
    else if (c === "content-digest") lines.push(`"content-digest": ${contentDigest}`);
  }
  lines.push(`"@signature-params": ${paramsValue}`);
  const signatureBase = Buffer.from(lines.join("\n"), "utf-8");
  const sigBytes = key.sign(signatureBase);
  const signature = `${label}=:${sigBytes.toString("base64")}:`;
  return {
    signatureInput,
    signature,
    contentDigest,
    contentType: "application/json",
    method: "GET",
    targetUri,
  };
}

test("canonicalOfferDigest produces a deterministic SHA-256 digest", async () => {
  const computed = await canonicalOfferDigest(OFFER_BODY);
  const reference = canonicalDigestServerSide(OFFER_BODY);
  const referenceB64Url = reference
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  assert.equal(computed, referenceB64Url);
});

const TARGET_URI = "https://shop.example.com/oid4ac/offer/wool-crew";

function expectCode(code) {
  return (err) => {
    assert.ok(err instanceof OfferVerifyError, `expected OfferVerifyError, got ${err}`);
    assert.equal(err.code, code);
    return true;
  };
}

test("verifyOffer happy path verifies an ml-dsa-65 signed offer", async () => {
  const key = makeMlDsaKey("smoke-test-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  // sf-binary: padded standard base64 of the 3309 signature bytes.
  const blob = signed.signature.slice("sig1=:".length, -1);
  assert.equal(Buffer.from(blob, "base64").length, 3309);
  const result = await verifyOffer(OFFER_BODY, signed, { keys: [key.publicJwk] });
  assert.equal(result.keyid, "smoke-test-kid");
  assert.equal(result.alg, "ml-dsa-65");
  assert.equal(result.authority, "shop.example.com");
});

test("verifyOffer verifies against a JWKS that mixes an X25519 enc key and an Ed25519 key with the AKP signing key", async () => {
  const key = makeMlDsaKey("merchant-signing-kid");
  const jwks = {
    keys: [makeX25519EncJwk("audit-export-enc"), makeEd25519Key("legacy-kid").publicJwk, key.publicJwk],
  };
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  const result = await verifyOffer(OFFER_BODY, signed, jwks);
  assert.equal(result.keyid, "merchant-signing-kid");
});

test("verifyOffer passes over an enc key that shares the keyid", async () => {
  const key = makeMlDsaKey("shared-kid");
  const enc = makeX25519EncJwk("shared-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, signed, { keys: [enc] }),
    expectCode("offer_keyid_unknown"),
  );
  const result = await verifyOffer(OFFER_BODY, signed, { keys: [enc, key.publicJwk] });
  assert.equal(result.alg, "ml-dsa-65");
});

test("verifyOffer rejects tampered body with offer_body_digest_mismatch", async () => {
  const key = makeMlDsaKey("smoke-tamper-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  const tampered = { ...OFFER_BODY, price: "999.99" };
  await assert.rejects(
    () => verifyOffer(tampered, signed, { keys: [key.publicJwk] }),
    expectCode("offer_body_digest_mismatch"),
  );
});

// ML-DSA-65 only: offers signed with a classical algorithm carry real Ed25519 or
// P-256 signatures and are refused at the algorithm gate, before the
// keyid is resolved, even when the JWKS holds the matching key.
for (const makeClassical of [makeEd25519Key, makeP256Key]) {
  const classical = makeClassical("merchant-classical-kid");
  test(`verifyOffer refuses an offer signed with ${classical.httpAlg} at the alg gate`, async () => {
    const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key: classical });
    assert.match(signed.signatureInput, new RegExp(`alg="${classical.httpAlg}"`));
    await assert.rejects(
      () => verifyOffer(OFFER_BODY, signed, { keys: [classical.publicJwk] }),
      expectCode("offer_alg_rejected"),
    );
    await assert.rejects(
      () => verifyOffer(OFFER_BODY, signed, { keys: [] }),
      expectCode("offer_alg_rejected"),
    );
  });
}

for (const alg of ["hmac-sha256", "none", "rsa-pss-sha512", "ML-DSA-65"]) {
  test(`verifyOffer rejects alg=${alg} (RFC 9421 algorithm whitelist)`, async () => {
    const key = makeMlDsaKey("smoke-alg-kid");
    const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key, alg });
    await assert.rejects(
      () => verifyOffer(OFFER_BODY, signed, { keys: [key.publicJwk] }),
      expectCode("offer_alg_rejected"),
    );
  });
}

for (const makeClassical of [makeEd25519Key, makeP256Key]) {
  test(`verifyOffer refuses a keyid that resolves to a ${makeClassical === makeEd25519Key ? "OKP" : "EC"} key`, async () => {
    const key = makeMlDsaKey("rotated-kid");
    const stale = makeClassical("rotated-kid");
    const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
    await assert.rejects(
      () => verifyOffer(OFFER_BODY, signed, { keys: [stale.publicJwk] }),
      (err) => {
        expectCode("offer_alg_mismatch")(err);
        assert.match(err.message, /only AKP ML-DSA-65 keys/);
        return true;
      },
    );
  });
}

for (const alg of ["ml-dsa-65", "RS256", undefined]) {
  test(`verifyOffer does not use an AKP JWK whose alg is ${alg}`, async () => {
    const key = makeMlDsaKey("spelling-kid");
    const jwk = { ...key.publicJwk, alg };
    if (alg === undefined) delete jwk.alg;
    const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
    await assert.rejects(
      () => verifyOffer(OFFER_BODY, signed, { keys: [jwk] }),
      expectCode("offer_alg_mismatch"),
    );
  });
}

test("verifyOffer rejects a signature made by another ML-DSA-65 key under the same kid", async () => {
  const key = makeMlDsaKey("same-kid");
  const impostor = makeMlDsaKey("same-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key: impostor });
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, signed, { keys: [key.publicJwk] }),
    expectCode("offer_signature_invalid"),
  );
});

test("verifyOffer rejects a flipped or truncated signature with offer_signature_invalid", async () => {
  const key = makeMlDsaKey("smoke-flip-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  const blob = signed.signature.slice("sig1=:".length, -1);
  const flipped = `sig1=:${blob[0] !== "A" ? "A" : "B"}${blob.slice(1)}:`;
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, { ...signed, signature: flipped }, { keys: [key.publicJwk] }),
    expectCode("offer_signature_invalid"),
  );
  const short = `sig1=:${Buffer.alloc(64).toString("base64")}:`;
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, { ...signed, signature: short }, { keys: [key.publicJwk] }),
    expectCode("offer_signature_invalid"),
  );
});

test("verifyOffer refuses an AKP key whose pub is not 1952 bytes", async () => {
  const key = makeMlDsaKey("short-pub-kid");
  const jwk = { ...key.publicJwk, pub: key.publicJwk.pub.slice(0, 100) };
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, signed, { keys: [jwk] }),
    expectCode("offer_signature_invalid"),
  );
});

// RFC 9421 verifier rule: an expired signature is rejected.
test("verifyOffer rejects expired signatures with offer_signature_expired", async () => {
  const key = makeMlDsaKey("smoke-expired-kid");
  // Build a signed offer, then patch created / expires in the past.
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  const now = Math.floor(Date.now() / 1000);
  signed.signatureInput = signed.signatureInput
    .replace(/created=\d+/, `created=${now - 600}`)
    .replace(/expires=\d+/, `expires=${now - 300}`);
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, signed, { keys: [key.publicJwk] }),
    expectCode("offer_signature_expired"),
  );
});

// RFC 9421 verifier rule: an unknown keyid is rejected.
test("verifyOffer rejects unknown keyid with offer_keyid_unknown", async () => {
  const key = makeMlDsaKey("foreign-kid");
  // The JWKS only contains a DIFFERENT key; the signer uses foreign-kid.
  const merchantJwks = { keys: [makeMlDsaKey("known-kid").publicJwk] };
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, signed, merchantJwks),
    expectCode("offer_keyid_unknown"),
  );
});

// RFC 9421 URL pinning: the expectedTargetUri pin is enforced.
test("verifyOffer enforces expectedTargetUri pin", async () => {
  const key = makeMlDsaKey("smoke-uri-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  await assert.rejects(
    () =>
      verifyOffer(OFFER_BODY, signed, { keys: [key.publicJwk] }, {
        expectedTargetUri: "https://shop.example.com/oid4ac/offer/DIFFERENT",
      }),
    expectCode("offer_target_uri_mismatch"),
  );
});

test("verifyOffer without expectedTargetUri rejects with invalid_options", async () => {
  const key = makeMlDsaKey("smoke-test-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  for (const options of [undefined, {}, { expectedTargetUri: "" }]) {
    await assert.rejects(
      () => verifyOfferStrict(OFFER_BODY, signed, { keys: [key.publicJwk] }, options),
      (err) => {
        assert.ok(err instanceof OfferVerifyError);
        assert.equal(err.code, "invalid_options");
        assert.match(err.message, /expectedTargetUri/);
        return true;
      },
    );
  }
});

test("verifyOffer refuses an offer fetched from another URL", async () => {
  const key = makeMlDsaKey("smoke-test-kid");
  const signed = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key });
  await assert.rejects(
    () =>
      verifyOffer(OFFER_BODY, signed, { keys: [key.publicJwk] }, {
        expectedTargetUri: "https://shop.example.com/oid4ac/offer/other",
      }),
    expectCode("offer_target_uri_mismatch"),
  );
});

test("an offer signature may live 300 s and not 301 s", async () => {
  const key = makeMlDsaKey("smoke-test-kid");
  const jwks = { keys: [key.publicJwk] };
  const ok = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key, lifetime: 300 });
  const verified = await verifyOffer(OFFER_BODY, ok, jwks, { expectedTargetUri: TARGET_URI });
  assert.equal(verified.keyid, key.kid);
  const long = buildSignedOffer({ targetUri: TARGET_URI, body: OFFER_BODY, key, lifetime: 301 });
  await assert.rejects(
    () => verifyOffer(OFFER_BODY, long, jwks, { expectedTargetUri: TARGET_URI }),
    expectCode("offer_signature_lifetime_exceeded"),
  );
});
