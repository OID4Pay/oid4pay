/**
 * Tests for the storefront-side offer signature verification helper.
 *
 * The helper verifies with the package's own ML-DSA-65 verifier, so these
 * tests sign real offers (tests/harness/signed_offer.ts) and check the
 * verdict, instead of mocking a verifier. The vector, the refusals of
 * classical algorithms and the mixed-JWKS rule live in
 * tests/verify_offer_mldsa.test.ts.
 */

import { describe, it, expect, vi } from 'vitest';
import {
	verifyOfferOnMount,
	verifyOfferSignature,
	type VerifyOfferOptions
} from '../src/lib/utils/verify_offer.js';
import { makeMlDsaKey, offerResponse, signOffer } from './harness/signed_offer.js';

const OFFER_URL = 'https://shop.example/api/offer';
const OFFER_BODY = { '@type': 'Offer', price: '19.99' };
const merchantKey = makeMlDsaKey('merch-key-2026-05');
const jwks = { keys: [merchantKey.publicJwk] };

// Placeholder headers for the paths that fail before verification.
const headers = signOffer({ key: merchantKey, body: OFFER_BODY, targetUri: OFFER_URL });

describe('verifyOfferSignature', () => {
	it('returns valid=true with the verified metadata on a successful verify', async () => {
		const signed = signOffer({
			key: merchantKey,
			body: OFFER_BODY,
			targetUri: OFFER_URL,
			expires: 4102444800
		});
		const result = await verifyOfferSignature({
			offerBody: { '@type': 'Offer', price: '19.99' },
			signatureHeaders: signed,
			merchantJwks: jwks
		});
		expect(result.valid).toBe(true);
		expect(result.keyid).toBe('merch-key-2026-05');
		expect(result.alg).toBe('ml-dsa-65');
		expect(result.expiresAt).toBe(4102444800);
		expect(result.code).toBeUndefined();
	});

	it('honours the options object (expectedTargetUri / now / createdSkewSeconds)', async () => {
		const signed = signOffer({
			key: merchantKey,
			body: OFFER_BODY,
			targetUri: OFFER_URL,
			created: 1700000000,
			expires: 1700000600
		});
		const verifyWith = (options: VerifyOfferOptions) =>
			verifyOfferSignature({
				offerBody: OFFER_BODY,
				signatureHeaders: signed,
				merchantJwks: jwks,
				options
			});
		const ok = await verifyWith({ expectedTargetUri: OFFER_URL, now: 1700000300 });
		expect(ok.valid).toBe(true);
		expect(await verifyWith({ now: 1700000700 })).toMatchObject({
			valid: false,
			code: 'offer_signature_expired'
		});
		expect(
			await verifyWith({ now: 1700000300, expectedTargetUri: 'https://shop.example/other' })
		).toMatchObject({ valid: false, code: 'offer_target_uri_mismatch' });
		// created is 90s ahead of now: refused under the default 60s skew,
		// accepted when the caller allows 120s.
		expect(await verifyWith({ now: 1699999910 })).toMatchObject({
			valid: false,
			code: 'offer_signature_created_in_future'
		});
		expect((await verifyWith({ now: 1699999910, createdSkewSeconds: 120 })).valid).toBe(true);
	});

	it('returns valid=false with the verifier error code and message when verify rejects', async () => {
		const result = await verifyOfferSignature({
			offerBody: { '@type': 'Offer', price: '999.99' },
			signatureHeaders: headers,
			merchantJwks: jwks
		});
		expect(result.valid).toBe(false);
		expect(result.code).toBe('offer_body_digest_mismatch');
		expect(result.error).toContain('Content-Digest does not match');
	});

	it('handles non-Error throws by stringifying the value', async () => {
		// A body whose getter throws a string literal stands in for any
		// non-Error throw from inside the verifier.
		const body = {
			get price(): string {
				// eslint-disable-next-line @typescript-eslint/no-throw-literal
				throw 'permanent_failure';
			}
		};
		const result = await verifyOfferSignature({
			offerBody: body,
			signatureHeaders: headers,
			merchantJwks: jwks
		});
		expect(result.valid).toBe(false);
		expect(result.error).toBe('permanent_failure');
		expect(result.code).toBeUndefined();
	});
});

describe('verifyOfferOnMount', () => {
	it('fetches the offer URL, verifies, and returns a positive result', async () => {
		const signed = signOffer({ key: merchantKey, body: OFFER_BODY, targetUri: OFFER_URL });
		const fetchImpl = vi.fn(async () =>
			offerResponse(OFFER_BODY, signed)
		) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl
		});
		expect(result.valid).toBe(true);
		expect(result.keyid).toBe('merch-key-2026-05');
		expect(fetchImpl).toHaveBeenCalledWith(OFFER_URL, expect.objectContaining({ method: 'GET' }));
	});

	it('returns valid=false when the fetch itself rejects', async () => {
		const fetchImpl = vi.fn(async () => {
			throw new Error('econnreset');
		}) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl
		});
		expect(result.valid).toBe(false);
		expect(result.error).toContain('offer fetch failed');
		expect(result.error).toContain('econnreset');
	});

	it('returns valid=false on a non-2xx response', async () => {
		const fetchImpl = vi.fn(
			async () =>
				new Response('not found', {
					status: 404,
					headers: { 'content-type': 'text/plain' }
				})
		) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl
		});
		expect(result.valid).toBe(false);
		expect(result.error).toBe('offer fetch returned 404');
	});

	it('returns valid=false when one of the RFC 9421 headers is missing', async () => {
		const responseHeaders = new Headers({
			'content-type': 'application/json',
			// Missing signature-input deliberately.
			signature: headers.signature,
			'content-digest': headers.contentDigest
		});
		const fetchImpl = vi.fn(
			async () =>
				new Response(JSON.stringify({}), {
					status: 200,
					headers: responseHeaders
				})
		) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl
		});
		expect(result.valid).toBe(false);
		expect(result.error).toMatch(
			/missing one of Signature, Signature-Input, or Content-Digest/i
		);
	});

	it('returns valid=false when the body is not JSON', async () => {
		const responseHeaders = new Headers({
			'content-type': 'application/json',
			'signature-input': headers.signatureInput,
			signature: headers.signature,
			'content-digest': headers.contentDigest
		});
		const fetchImpl = vi.fn(
			async () =>
				new Response('not json', {
					status: 200,
					headers: responseHeaders
				})
		) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl
		});
		expect(result.valid).toBe(false);
		expect(result.error).toMatch(/offer body is not JSON/i);
	});

	it('uses the expectedTargetUri when provided', async () => {
		// Signed over the expected URI, fetched from another URL: it
		// verifies only if the helper checks against expectedTargetUri.
		const expected = 'https://expected.example/offer';
		const signed = signOffer({ key: merchantKey, body: OFFER_BODY, targetUri: expected });
		const fetchImpl = vi.fn(async () =>
			offerResponse(OFFER_BODY, signed)
		) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl,
			expectedTargetUri: expected
		});
		expect(result.valid).toBe(true);
		expect(fetchImpl).toHaveBeenCalledWith(OFFER_URL, expect.anything());
	});

	it('defaults to the global fetch when none is provided', async () => {
		const originalFetch = globalThis.fetch;
		const stub = vi.fn(
			async () =>
				new Response('', {
					status: 503,
					headers: { 'content-type': 'text/plain' }
				})
		);
		globalThis.fetch = stub as unknown as typeof fetch;
		try {
			const result = await verifyOfferOnMount(OFFER_URL, { jwks });
			expect(stub).toHaveBeenCalled();
			expect(result.valid).toBe(false);
			expect(result.error).toBe('offer fetch returned 503');
		} finally {
			globalThis.fetch = originalFetch;
		}
	});

	it('falls back to the offer URL when expectedTargetUri is omitted', async () => {
		const own = signOffer({ key: merchantKey, body: OFFER_BODY, targetUri: OFFER_URL });
		const ok = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl: (async () => offerResponse(OFFER_BODY, own)) as unknown as typeof fetch
		});
		expect(ok.valid).toBe(true);
		// Signed over another URL: the signature base the helper builds
		// from the offer URL differs, so the signature does not verify.
		const other = signOffer({
			key: merchantKey,
			body: OFFER_BODY,
			targetUri: 'https://shop.example/api/other-offer'
		});
		const refused = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl: (async () => offerResponse(OFFER_BODY, other)) as unknown as typeof fetch
		});
		expect(refused).toMatchObject({ valid: false, code: 'offer_signature_invalid' });
	});

	it('uses the response content-type if present', async () => {
		// The signature covers content-type: it verifies only if the helper
		// takes application/ld+json from the response.
		const signed = signOffer({
			key: merchantKey,
			body: OFFER_BODY,
			targetUri: OFFER_URL,
			contentType: 'application/ld+json'
		});
		const fetchImpl = vi.fn(async () =>
			offerResponse(OFFER_BODY, signed)
		) as unknown as typeof fetch;
		const result = await verifyOfferOnMount(OFFER_URL, {
			jwks,
			fetchImpl
		});
		expect(result.valid).toBe(true);
	});
});
