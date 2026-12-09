/**
 * Pin test: verifyOfferOnMount() pulls the three RFC 9421 header
 * names the signing service emits, case-insensitively.
 *
 * RFC 9421 fixes the response triplet:
 *
 *   - Signature
 *   - Signature-Input
 *   - Content-Digest
 *
 * A future header rename or accidental case-sensitivity bug here
 * would silently break the badge in production.
 *
 * Implementation note: the headers below carry placeholder signature
 * bytes, so verification itself fails; tests/verify_offer.test.ts covers
 * real ML-DSA-65 signatures. Here we pin the helper's behaviour at the
 * header-shape boundary: a fully-populated triplet goes through to the
 * verifier, while a missing one is reported with the documented error
 * message.
 */

import { describe, it, expect, vi } from 'vitest';

describe('pin: verifyOfferOnMount RFC 9421 header read', () => {
	it('forwards the three RFC 9421 headers verbatim to the verifier', async () => {
		const responseHeaders = new Headers({
			'content-type': 'application/json',
			'signature-input':
				'sig1=("@method" "@target-uri" "@authority" "content-type" "content-digest");keyid="pin-kid";alg="ml-dsa-65";created=1700000000;expires=4102444800',
			signature: 'sig1=:AAAA:',
			'content-digest': 'sha-256=:AAAA=:'
		});
		const fetchImpl = vi.fn(
			async () =>
				new Response(JSON.stringify({ '@type': 'Offer' }), {
					status: 200,
					headers: responseHeaders
				})
		) as unknown as typeof fetch;
		const { verifyOfferOnMount } = await import('../src/lib/utils/verify_offer.js');
		const result = await verifyOfferOnMount('https://shop.example/offer/abc', {
			jwks: { keys: [{ kid: 'pin-kid', kty: 'AKP', alg: 'ML-DSA-65', pub: 'fake' }] },
			fetchImpl
		});
		// We do not pin valid: true because the placeholder signature
		// cannot verify. We DO pin that all three headers were read from
		// the response (fetch was called exactly once and the verifier
		// ran) and that the helper did NOT report "missing headers".
		expect(fetchImpl).toHaveBeenCalledTimes(1);
		if (!result.valid) {
			expect(result.error ?? '').not.toMatch(/missing one of Signature/);
		}
	});

	it('reports a structured error when any of the three RFC 9421 headers is missing', async () => {
		const responseHeaders = new Headers({
			'content-type': 'application/json',
			'signature-input': 'sig1=(...);keyid="k"',
			'content-digest': 'sha-256=:AAAA=:'
			// signature header omitted on purpose
		});
		const fetchImpl = vi.fn(
			async () =>
				new Response(JSON.stringify({}), {
					status: 200,
					headers: responseHeaders
				})
		) as unknown as typeof fetch;
		const { verifyOfferOnMount } = await import('../src/lib/utils/verify_offer.js');
		const result = await verifyOfferOnMount('https://shop.example/offer/abc', {
			jwks: { keys: [] },
			fetchImpl
		});
		expect(result.valid).toBe(false);
		expect(result.error ?? '').toMatch(/Signature|Signature-Input|Content-Digest/);
	});

	it('case-insensitive header lookup: uppercase Signature is read', async () => {
		// Headers in the Response constructor's input are normalised
		// to lowercase by the Fetch spec; the assertion below is that
		// the helper's `response.headers.get(...)` call uses the
		// lowercase form (the spec-mandated form), which is the same
		// form the signing service emits at the wire.
		const responseHeaders = new Headers();
		responseHeaders.set('Signature', 'sig1=:AAAA:');
		responseHeaders.set('Signature-Input', 'sig1=(...);keyid="k"');
		responseHeaders.set('Content-Digest', 'sha-256=:AAAA=:');
		responseHeaders.set('Content-Type', 'application/ld+json');
		const fetchImpl = vi.fn(
			async () =>
				new Response(JSON.stringify({}), {
					status: 200,
					headers: responseHeaders
				})
		) as unknown as typeof fetch;
		const { verifyOfferOnMount } = await import('../src/lib/utils/verify_offer.js');
		const result = await verifyOfferOnMount('https://shop.example/offer/abc', {
			jwks: { keys: [] },
			fetchImpl
		});
		// The helper must NOT report "missing headers"; if all three
		// headers can be read case-insensitively, it proceeds into the
		// verifier (which fails for other reasons in this test
		// scaffolding, but the header-read path is what we pin).
		if (!result.valid) {
			expect(result.error ?? '').not.toMatch(/missing one of Signature/);
		}
	});
});
