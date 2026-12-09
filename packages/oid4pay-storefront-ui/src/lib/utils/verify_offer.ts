/**
 * Storefront-side offer signature verification.
 *
 * Verifies a merchant's RFC 9421 signed offer with the package's own
 * ML-DSA-65 verifier (./offer_rfc9421.ts, on @noble/post-quantum), so it
 * runs in the browser as well as on the server. WebCrypto has no ML-DSA, so
 * the verifier is carried in the package rather than taken from the platform.
 *
 * Note: the storefront browser page is NOT required to verify offers
 * (the merchant's server-side `/verify-mandate` does the authoritative
 * check). The `OfferSignatureBadge` exists
 * because the agent-presented purchase journey ends with a "did the
 * UI show you a valid signed offer?" affordance; users do not trust
 * raw QR codes, so a visible green tick on the cart page lifts the
 * conversion floor.
 *
 * The verification result is a plain `OfferSignatureResult`, so a route
 * may also verify on the server (`+page.server.ts`) and pass the result
 * down to the badge.
 */

import type { OfferSignatureResult } from '../types.js';
import { OfferVerifyError, verifyOffer } from './offer_rfc9421.js';
import { Oid4acUriError, resolveOfferUrl } from './oid4ac_uri.js';

/**
 * A JSON Web Key as found in a merchant JWKS. Offers verify only against
 * an AKP ML-DSA-65 key, `{"kty":"AKP","alg":"ML-DSA-65","pub":...}`;
 * other members (an X25519 `use: "enc"` key, for example) are passed
 * over, and a keyid that names an OKP or EC key is refused.
 */
export interface JsonWebKeyLike {
	kty?: string;
	kid?: string;
	alg?: string;
	use?: string;
	key_ops?: string[];
	pub?: string;
	crv?: string;
	x?: string;
	y?: string;
	[key: string]: unknown;
}

export interface JWKSet {
	keys: JsonWebKeyLike[];
}

/** The RFC 9421 response headers plus the request they were computed over. */
export interface OfferSignatureHeaders {
	signatureInput: string;
	signature: string;
	contentDigest: string;
	contentType?: string;
	method?: string;
	targetUri: string;
}

export interface VerifyOfferOptions {
	expectedTargetUri?: string;
	now?: number;
	createdSkewSeconds?: number;
}

export interface VerifyOfferInputs {
	offerBody: unknown;
	signatureHeaders: OfferSignatureHeaders;
	merchantJwks: JWKSet;
	options?: VerifyOfferOptions;
}

export async function verifyOfferSignature(
	inputs: VerifyOfferInputs
): Promise<OfferSignatureResult> {
	try {
		const verified = verifyOffer(
			inputs.offerBody,
			inputs.signatureHeaders,
			inputs.merchantJwks,
			inputs.options ?? {}
		);
		return {
			valid: true,
			keyid: verified.keyid,
			alg: verified.alg,
			expiresAt: verified.expires
		};
	} catch (err) {
		const message =
			err instanceof Error ? err.message : String(err);
		return err instanceof OfferVerifyError
			? { valid: false, code: err.code, error: message }
			: { valid: false, error: message };
	}
}

/**
 * SvelteKit `onMount`-friendly helper. Fetches an offer URL, reads the
 * `Signature`, `Signature-Input`, and `Content-Digest` headers, and
 * verifies against the supplied JWKS.
 *
 * The fetch must hit a CORS-enabled merchant endpoint that exposes
 * the RFC 9421 headers.
 */
export interface VerifyOfferOnMountOptions {
	jwks: JWKSet;
	fetchImpl?: typeof fetch;
	expectedTargetUri?: string;
}

export async function verifyOfferOnMount(
	offerUrl: string,
	options: VerifyOfferOnMountOptions
): Promise<OfferSignatureResult> {
	const fetchFn = options.fetchImpl ?? fetch;
	// A relative offer URL resolves against the page origin; the signed
	// target URI must be the absolute form the merchant signed.
	try {
		offerUrl = resolveOfferUrl(offerUrl);
	} catch (err) {
		return {
			valid: false,
			code: err instanceof Oid4acUriError ? err.code : undefined,
			error: (err as Error).message
		};
	}
	let response: Response;
	try {
		response = await fetchFn(offerUrl, {
			method: 'GET',
			headers: { accept: 'application/json' }
		});
	} catch (err) {
		return { valid: false, error: `offer fetch failed: ${(err as Error).message}` };
	}
	if (!response.ok) {
		return { valid: false, error: `offer fetch returned ${response.status}` };
	}
	const signatureInput = response.headers.get('signature-input');
	const signature = response.headers.get('signature');
	const contentDigest = response.headers.get('content-digest');
	if (!signatureInput || !signature || !contentDigest) {
		return {
			valid: false,
			error:
				'offer response is missing one of Signature, Signature-Input, or Content-Digest headers'
		};
	}
	let body: unknown;
	try {
		body = await response.json();
	} catch (err) {
		return { valid: false, error: `offer body is not JSON: ${(err as Error).message}` };
	}
	return verifyOfferSignature({
		offerBody: body,
		signatureHeaders: {
			signatureInput,
			signature,
			contentDigest,
			contentType: response.headers.get('content-type') ?? 'application/json',
			method: 'GET',
			targetUri: options.expectedTargetUri ?? offerUrl
		},
		merchantJwks: options.jwks,
		options: { expectedTargetUri: options.expectedTargetUri ?? offerUrl }
	});
}
