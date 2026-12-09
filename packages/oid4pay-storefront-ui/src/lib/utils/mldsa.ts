/**
 * ML-DSA-65 verification for the storefront (RFC 9964, FIPS 204).
 *
 * OID4Pay signs offers with ML-DSA-65 and nothing else. Browsers have no
 * ML-DSA in WebCrypto, so this package carries @noble/post-quantum
 * (pinned exactly to 0.7.1). This is verification only: there is no signing
 * here, because a merchant key never lives in a storefront page.
 *
 * Wire contract:
 * - Public JWK {"kty":"AKP","alg":"ML-DSA-65","pub":<b64url 1952 bytes>}.
 *   kty OKP (Ed25519) and EC (P-256) are refused.
 * - Signature: pure ML-DSA-65, empty context, 3309 raw bytes.
 * - RFC 9421 signatures carry alg="ml-dsa-65"; the JWK says "ML-DSA-65".
 *   The two spellings never stand in for each other.
 */

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const ALG = 'ML-DSA-65';
export const KTY = 'AKP';
export const HTTP_SIG_ALG = 'ml-dsa-65';
export const PUBLIC_KEY_BYTES = 1952;
export const SIGNATURE_BYTES = 3309;

export class MlDsaKeyError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'MlDsaKeyError';
	}
}

const B64URL = /^[A-Za-z0-9_-]*$/;

// Strict: unpadded url-safe alphabet only. A key member that is padded or
// carries other characters is malformed, not something to repair.
function b64urlDecode(value: string): Uint8Array {
	if (!B64URL.test(value) || value.length % 4 === 1) {
		throw new MlDsaKeyError('value is not unpadded base64url');
	}
	const bin = atob(
		value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4)
	);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

/**
 * The public key bytes of an AKP JWK. Refuses OKP / EC, another alg, a pub
 * of the wrong length, and a JWK that carries private material.
 */
export function publicKeyFromJwk(jwk: unknown): Uint8Array {
	if (!jwk || typeof jwk !== 'object') throw new MlDsaKeyError('JWK must be an object');
	const j = jwk as Record<string, unknown>;
	if (j['kty'] !== KTY) {
		throw new MlDsaKeyError(
			`JWK kty ${JSON.stringify(j['kty'])} is refused; OID4AC keys are kty=AKP alg=ML-DSA-65`
		);
	}
	if (j['alg'] !== ALG) {
		throw new MlDsaKeyError(`AKP JWK alg ${JSON.stringify(j['alg'])} is refused; only ${ALG}`);
	}
	if ('priv' in j || 'd' in j) {
		throw new MlDsaKeyError('AKP JWK carries private material; a public JWK must not hold it');
	}
	const pub = j['pub'];
	if (typeof pub !== 'string') throw new MlDsaKeyError('AKP JWK member pub must be a string');
	const raw = b64urlDecode(pub);
	if (raw.length !== PUBLIC_KEY_BYTES) {
		throw new MlDsaKeyError(
			`AKP JWK member pub must decode to ${PUBLIC_KEY_BYTES} bytes; got ${raw.length}`
		);
	}
	return raw;
}

/**
 * True only for a valid signature. noble throws on a public key of the
 * wrong length, so wrong lengths and malformed keys are false, never a
 * throw.
 */
export function verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
	if (signature.length !== SIGNATURE_BYTES || publicKey.length !== PUBLIC_KEY_BYTES) return false;
	try {
		return ml_dsa65.verify(signature, message, publicKey);
	} catch {
		return false;
	}
}
