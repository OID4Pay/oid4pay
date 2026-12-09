/**
 * ML-DSA-65 in the storefront verifier: the RFC 9964 test vector,
 * sign/verify round trips, and the refusals. Offers signed with classical
 * algorithms (real Ed25519 and P-256 signatures) are refused at the
 * algorithm gate, `none` is refused, an
 * OKP or EC key under the keyid is refused, and a JWKS that mixes an
 * X25519 enc key with the AKP signing key still verifies.
 */

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';
import {
	ALG,
	MlDsaKeyError,
	PUBLIC_KEY_BYTES,
	SIGNATURE_BYTES,
	publicKeyFromJwk,
	verify
} from '../src/lib/utils/mldsa.js';
import { verifyOfferSignature } from '../src/lib/utils/verify_offer.js';
import {
	makeEd25519Key,
	makeMlDsaKey,
	makeP256Key,
	makeX25519EncJwk,
	signOffer,
	type TestKey
} from './harness/signed_offer.js';

interface Vector {
	seed_hex: string;
	jwk: { kid: string; kty: string; alg: string; pub: string };
	thumbprint_input: string;
	jws: string;
	raw_to_be_signed_hex: string;
	signature_bytes: number;
	public_key_bytes: number;
}

const here = dirname(fileURLToPath(import.meta.url));
const VECTOR = JSON.parse(
	readFileSync(resolve(here, 'vectors/mldsa65-rfc9964.json'), 'utf-8')
) as Vector;

const TARGET = 'https://shop.example/api/offer';
const BODY = { '@type': 'Offer', sku: 'demo-tote', price: '12.50' };
const b64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');

async function verifyWith(key: TestKey, keys: unknown[], alg?: string) {
	const signatureHeaders = signOffer({ key, body: BODY, targetUri: TARGET, alg });
	return verifyOfferSignature({
		offerBody: BODY,
		signatureHeaders,
		merchantJwks: { keys: keys as never[] }
	});
}

describe('RFC 9964 vector', () => {
	it('the public key derives from the seed and the JWS signature verifies over the signing input', () => {
		const { publicKey } = ml_dsa65.keygen(new Uint8Array(Buffer.from(VECTOR.seed_hex, 'hex')));
		expect(publicKey.length).toBe(VECTOR.public_key_bytes);
		expect(b64url(publicKey)).toBe(VECTOR.jwk.pub);
		expect(`{"alg":"${ALG}","kty":"AKP","pub":"${VECTOR.jwk.pub}"}`).toBe(VECTOR.thumbprint_input);

		const [h, p, s] = VECTOR.jws.split('.');
		const signingInput = new TextEncoder().encode(`${h}.${p}`);
		expect(Buffer.from(signingInput).toString('hex')).toBe(VECTOR.raw_to_be_signed_hex);
		const signature = new Uint8Array(Buffer.from(s!, 'base64url'));
		expect(signature.length).toBe(VECTOR.signature_bytes);
		const key = publicKeyFromJwk(VECTOR.jwk);
		expect(verify(signature, signingInput, key)).toBe(true);
		const changed = new TextEncoder().encode(`${h}.${b64url(new TextEncoder().encode('x'))}`);
		expect(verify(signature, changed, key)).toBe(false);
	});
});

describe('sign and verify round trips', () => {
	it('an ml-dsa-65 signed offer verifies; signing is hedged and 3309 bytes', async () => {
		const key = makeMlDsaKey('round-trip');
		// One timestamp for both signatures, so the inputs are identical even when
		// the two calls straddle a second boundary.
		const created = Math.floor(Date.now() / 1000);
		const pinned = { key, body: BODY, targetUri: TARGET, created, expires: created + 300 };
		const first = signOffer(pinned);
		const second = signOffer(pinned);
		expect(first.signatureInput).toBe(second.signatureInput);
		expect(first.signature).not.toBe(second.signature);
		const blob = first.signature.slice('sig1=:'.length, -1);
		expect(Buffer.from(blob, 'base64').length).toBe(SIGNATURE_BYTES);
		for (const signatureHeaders of [first, second]) {
			const result = await verifyOfferSignature({
				offerBody: BODY,
				signatureHeaders,
				merchantJwks: { keys: [key.publicJwk] }
			});
			expect(result).toMatchObject({ valid: true, keyid: 'round-trip', alg: 'ml-dsa-65' });
		}
	});

	it('verify is false, never a throw, for wrong lengths', () => {
		const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(32).fill(7));
		const message = new Uint8Array([1]);
		const signature = ml_dsa65.sign(message, secretKey);
		expect(verify(signature, message, publicKey)).toBe(true);
		expect(verify(signature.slice(1), message, publicKey)).toBe(false);
		expect(verify(signature, message, publicKey.slice(1))).toBe(false);
		expect(verify(new Uint8Array(SIGNATURE_BYTES), message, new Uint8Array(PUBLIC_KEY_BYTES))).toBe(
			false
		);
	});
});

describe('refusals', () => {
	it.each([
		['ed25519', makeEd25519Key],
		['ecdsa-p256-sha256', makeP256Key]
	])('an offer signed with %s is refused at the alg gate', async (alg, makeClassical) => {
		const classical = makeClassical('merchant-classical-kid');
		expect(classical.httpAlg).toBe(alg);
		expect(await verifyWith(classical, [classical.publicJwk])).toMatchObject({
			valid: false,
			code: 'offer_alg_rejected'
		});
		// The gate fires before the keyid is resolved: an empty JWKS gives the same code.
		expect(await verifyWith(classical, [])).toMatchObject({
			valid: false,
			code: 'offer_alg_rejected'
		});
	});

	it.each([['none'], ['hmac-sha256'], ['rsa-pss-sha512'], ['ML-DSA-65']])(
		'alg=%s is refused at the alg gate',
		async (alg) => {
			const key = makeMlDsaKey('alg-kid');
			expect(await verifyWith(key, [key.publicJwk], alg)).toMatchObject({
				valid: false,
				code: 'offer_alg_rejected'
			});
		}
	);

	it.each([
		['OKP', makeEd25519Key],
		['EC', makeP256Key]
	])('a keyid that resolves to a %s key is refused', async (_kty, makeClassical) => {
		const key = makeMlDsaKey('rotated-kid');
		const stale = makeClassical('rotated-kid');
		const result = await verifyWith(key, [stale.publicJwk]);
		expect(result).toMatchObject({ valid: false, code: 'offer_alg_mismatch' });
		expect(result.error).toContain('only AKP ML-DSA-65 keys');
	});

	it.each([['ml-dsa-65'], ['RS256'], [undefined]])(
		'an AKP JWK whose alg is %s is not used',
		async (alg) => {
			const key = makeMlDsaKey('spelling-kid');
			const jwk: Record<string, unknown> = { ...key.publicJwk, alg };
			if (alg === undefined) delete jwk['alg'];
			expect(await verifyWith(key, [jwk])).toMatchObject({
				valid: false,
				code: 'offer_alg_mismatch'
			});
		}
	);

	it('OKP and EC JWKs, the HTTP alg spelling, a short pub and private material are refused as keys', () => {
		const okp = { ...generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }), alg: 'EdDSA' };
		const ec = {
			...generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ format: 'jwk' }),
			alg: 'ES256'
		};
		const akp = makeMlDsaKey('k').publicJwk;
		for (const jwk of [
			okp,
			ec,
			{ ...akp, alg: 'ml-dsa-65' },
			{ ...akp, pub: String(akp.pub).slice(0, 100) },
			{ ...akp, priv: 'AAAA' }
		]) {
			expect(() => publicKeyFromJwk(jwk)).toThrow(MlDsaKeyError);
		}
	});

	it('a signature from another ML-DSA-65 key under the same kid, or a flipped byte, is refused', async () => {
		const key = makeMlDsaKey('same-kid');
		const impostor = makeMlDsaKey('same-kid');
		expect(await verifyWith(impostor, [key.publicJwk])).toMatchObject({
			valid: false,
			code: 'offer_signature_invalid'
		});
		const signed = signOffer({ key, body: BODY, targetUri: TARGET });
		const blob = signed.signature.slice('sig1=:'.length, -1);
		const flipped = `sig1=:${blob[0] !== 'A' ? 'A' : 'B'}${blob.slice(1)}:`;
		const result = await verifyOfferSignature({
			offerBody: BODY,
			signatureHeaders: { ...signed, signature: flipped },
			merchantJwks: { keys: [key.publicJwk] }
		});
		expect(result).toMatchObject({ valid: false, code: 'offer_signature_invalid' });
	});
});

describe('JWKS parsing skips foreign members', () => {
	it('a JWKS that mixes an X25519 enc key and an Ed25519 key with the AKP signing key verifies', async () => {
		const key = makeMlDsaKey('merchant-signing-kid');
		const keys = [
			makeX25519EncJwk('audit-export-enc'),
			makeEd25519Key('legacy-kid').publicJwk,
			key.publicJwk
		];
		expect(await verifyWith(key, keys)).toMatchObject({
			valid: true,
			keyid: 'merchant-signing-kid'
		});
	});

	it('an enc key that shares the keyid is passed over, never used', async () => {
		const key = makeMlDsaKey('shared-kid');
		const enc = makeX25519EncJwk('shared-kid');
		expect(await verifyWith(key, [enc])).toMatchObject({
			valid: false,
			code: 'offer_keyid_unknown'
		});
		expect(await verifyWith(key, [enc, key.publicJwk])).toMatchObject({ valid: true });
	});
});
