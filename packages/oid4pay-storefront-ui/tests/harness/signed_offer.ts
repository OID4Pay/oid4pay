/**
 * Signed-offer fixtures for the verify_offer tests.
 *
 * A merchant signs offers with ML-DSA-65 through @noble/post-quantum,
 * the package's own dependency. The Ed25519 and P-256 keys exist only to
 * make real classical signatures, which the verifier must refuse at the
 * algorithm gate. `signOffer` builds the RFC 9421 headers a merchant
 * emits for an offer response.
 */

import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type { JsonWebKeyLike, OfferSignatureHeaders } from '../../src/lib/utils/verify_offer.js';

export interface TestKey {
	kid: string;
	httpAlg: string;
	publicJwk: JsonWebKeyLike;
	sign: (bytes: Uint8Array) => Uint8Array;
}

export function makeMlDsaKey(kid: string): TestKey {
	const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(randomBytes(32)));
	return {
		kid,
		httpAlg: 'ml-dsa-65',
		publicJwk: {
			kty: 'AKP',
			alg: 'ML-DSA-65',
			pub: Buffer.from(publicKey).toString('base64url'),
			kid,
			use: 'sig'
		},
		sign: (bytes) => ml_dsa65.sign(bytes, secretKey)
	};
}

export function makeEd25519Key(kid: string): TestKey {
	const { privateKey, publicKey } = generateKeyPairSync('ed25519');
	return {
		kid,
		httpAlg: 'ed25519',
		publicJwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'EdDSA', use: 'sig' },
		sign: (bytes) => new Uint8Array(cryptoSign(null, bytes, privateKey))
	};
}

export function makeP256Key(kid: string): TestKey {
	const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
	return {
		kid,
		httpAlg: 'ecdsa-p256-sha256',
		publicJwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' },
		sign: (bytes) =>
			new Uint8Array(cryptoSign('sha256', bytes, { key: privateKey, dsaEncoding: 'ieee-p1363' }))
	};
}

/** The AS publishes a key like this for audit export; a verifier passes over it. */
export function makeX25519EncJwk(kid: string): JsonWebKeyLike {
	const { publicKey } = generateKeyPairSync('x25519');
	return { ...publicKey.export({ format: 'jwk' }), kid, use: 'enc' };
}

function canonical(value: unknown): string {
	if (value === null || value === undefined) return JSON.stringify(value ?? null);
	if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
	if (typeof value === 'object') {
		const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
			a < b ? -1 : a > b ? 1 : 0
		);
		return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`;
	}
	return JSON.stringify(value);
}

export interface SignOfferInput {
	key: TestKey;
	body: unknown;
	targetUri: string;
	contentType?: string;
	created?: number;
	expires?: number;
	/** Overrides the alg the signature input names; the signature is still made with `key`. */
	alg?: string;
}

export function signOffer(input: SignOfferInput): OfferSignatureHeaders {
	const now = Math.floor(Date.now() / 1000);
	const created = input.created ?? now;
	const expires = input.expires ?? created + 300;
	const contentType = input.contentType ?? 'application/json';
	const components = ['@method', '@target-uri', '@authority', 'content-type', 'content-digest'];
	const digest = createHash('sha256').update(canonical(input.body), 'utf-8').digest('base64');
	const contentDigest = `sha-256=:${digest}:`;
	const url = new URL(input.targetUri);
	let authority = url.host.toLowerCase();
	if (url.protocol === 'https:' && authority.endsWith(':443')) authority = authority.slice(0, -4);
	const params = `(${components.map((c) => `"${c}"`).join(' ')});keyid="${input.key.kid}";created=${created};expires=${expires};alg="${input.alg ?? input.key.httpAlg}";nonce="test-nonce"`;
	const base = [
		'"@method": GET',
		`"@target-uri": ${input.targetUri}`,
		`"@authority": ${authority}`,
		`"content-type": ${contentType}`,
		`"content-digest": ${contentDigest}`,
		`"@signature-params": ${params}`
	].join('\n');
	const signature = input.key.sign(new TextEncoder().encode(base));
	return {
		signatureInput: `sig1=${params}`,
		signature: `sig1=:${Buffer.from(signature).toString('base64')}:`,
		contentDigest,
		contentType,
		method: 'GET',
		targetUri: input.targetUri
	};
}

/** A fetch stub that answers with the signed offer: body plus its RFC 9421 headers. */
export function offerResponse(body: unknown, headers: OfferSignatureHeaders): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: {
			'content-type': headers.contentType ?? 'application/json',
			'signature-input': headers.signatureInput,
			signature: headers.signature,
			'content-digest': headers.contentDigest
		}
	});
}
