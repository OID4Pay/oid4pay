#!/usr/bin/env node
// Try the verifier: mint a fresh sample mandate, check it with the real SDK, then
// show what a merchant refuses. Nothing is sent over the network and no payment is
// made. A stand-in issuer plays the part of OID4Pay, so the example runs offline.
// Every signature is ML-DSA-65 (RFC 9964), the only algorithm OID4Pay signs with.
//
//   npm install @oid4pay/oid4ac-merchant
//   npx oid4ac-merchant
import { createHash, randomBytes } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  verifyMandate,
  canonicalOfferDigest,
  MandateVerifyError,
  generateKeyPair,
  jwkThumbprint,
  publicJwk,
} from '@oid4pay/oid4ac-merchant';

const ISSUER = 'https://issuer.example';
const SHOP = 'https://shop.example';
const LIMIT_MINOR = 5000;

const catalogue = {
  starter: { name: 'Standard Starter Set', amountMinor: 4500 },
  refill: { name: 'Refill Pack', amountMinor: 4900 },
  deluxe: { name: 'Deluxe 10-Piece Set', amountMinor: 14900 },
};
const offerOf = (id) => ({ '@type': 'Offer', merchant: SHOP, sku: id, name: catalogue[id].name, price: catalogue[id].amountMinor, priceCurrency: 'EUR' });
const money = (minor) => `EUR ${(minor / 100).toFixed(2)}`;

// ---- tiny JOSE helpers (ML-DSA-65 keys, compact JWS) ---------------------------
const b64u = (input) => Buffer.from(input).toString('base64url');
const sha256b64u = (text) => createHash('sha256').update(text, 'ascii').digest('base64url');
// An AKP key: the public JWK is {kty, alg, pub}; the secret key signs.
const newKey = (kid) => {
  const pair = generateKeyPair(kid);
  const { kty, alg, pub } = publicJwk(pair);
  return { privateKey: pair.secretKey, jwk: kid ? { kty, alg, pub, kid } : { kty, alg, pub } };
};
const thumbprint = (jwk) => jwkThumbprint(jwk);
const jws = (header, payload, privateKey) => {
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  return `${signingInput}.${b64u(ml_dsa65.sign(Buffer.from(signingInput), privateKey))}`;
};
const disclosure = (name, value) => b64u(JSON.stringify([b64u(randomBytes(12)), name, value]));

// ---- the stand-in issuer: signs what the human approved ------------------------
const issuerKey = newKey('issuer-1');

function mint({ agentKey, approvedOffer, shop = SHOP, expiresInSeconds = 3600 }) {
  const now = Math.floor(Date.now() / 1000);
  const disclosures = [
    disclosure('amount_minor', LIMIT_MINOR),
    disclosure('currency', 'EUR'),
    disclosure('merchant', shop),
    disclosure('offer_digest', canonicalOfferDigest(approvedOffer)),
  ];
  const issuerJwt = jws(
    { typ: 'vc+sd-jwt', alg: 'ML-DSA-65', kid: issuerKey.jwk.kid },
    {
      vct: 'https://schema.oid4pay.com/oid4ac/mandate/v1',
      iss: ISSUER,
      sub: 'human-123',
      aud: shop,
      iat: now,
      nbf: now,
      exp: now + expiresInSeconds,
      mandate_id: `mandate-${randomBytes(4).toString('hex')}`,
      agent_client_id: 'agent-1',
      oid4ac_version: '1.0',
      cnf: { jkt: thumbprint(agentKey.jwk) },
      _sd_alg: 'sha-256',
      _sd: disclosures.map(sha256b64u).sort(),
    },
    issuerKey.privateKey,
  );
  return `${issuerJwt}~${disclosures.join('~')}~`;
}

// ---- the agent: proves it holds its key, for this shop and this nonce ----------
function present(mandate, { signingKey, jwk, aud }) {
  const kb = jws(
    { typ: 'kb+jwt', alg: 'ML-DSA-65', jwk },
    { iat: Math.floor(Date.now() / 1000), aud, nonce: 'nonce-1', sd_hash: sha256b64u(mandate) },
    signingKey,
  );
  return `${mandate}${kb}`;
}

// ---- the merchant: checks the mandate, then its own amount rule ---------------
async function check(label, { orderId, shop = SHOP, expiresInSeconds, otherAgent = false }) {
  const agent = newKey();
  const approved = offerOf('starter'); // the order the human approved
  const mandate = mint({ agentKey: agent, approvedOffer: approved, expiresInSeconds });
  const holder = otherAgent ? newKey() : agent;
  const presentation = present(mandate, { signingKey: holder.privateKey, jwk: holder.jwk, aud: SHOP });
  const reasons = [];
  let verified;
  try {
    verified = await verifyMandate(presentation, shop, {
      jwks: { keys: [issuerKey.jwk] },
      expectedIssuer: ISSUER,
      expectedNonce: 'nonce-1',
      expectedOfferDigest: canonicalOfferDigest(offerOf(orderId)),
    });
  } catch (error) {
    if (!(error instanceof MandateVerifyError)) throw error;
    reasons.push(error.code);
  }
  // The SDK returns the approved maximum; comparing it with the charge is the merchant's rule.
  const charge = catalogue[orderId].amountMinor;
  if (charge > (verified?.amountMinor ?? LIMIT_MINOR)) reasons.push('over_limit');
  const verdict = reasons.length === 0 ? 'accepted' : 'refused';
  const detail = reasons.length === 0 ? `${money(charge)}, within the limit` : reasons.join(', ');
  console.log(`${verdict.padEnd(9)} ${label.padEnd(21)} ${detail}`);
}

await check('Standard Starter Set', { orderId: 'starter' });
await check('Refill Pack', { orderId: 'refill' });
await check('Deluxe 10-Piece Set', { orderId: 'deluxe' });
await check('another shop', { orderId: 'starter', shop: 'https://other-shop.example' });
await check('an expired mandate', { orderId: 'starter', expiresInSeconds: -60 });
await check('another agent', { orderId: 'starter', otherAgent: true });
