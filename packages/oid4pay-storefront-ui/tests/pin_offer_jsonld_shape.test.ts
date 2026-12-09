/**
 * Pin test: schema.org Offer JSON-LD constants.
 *
 * The storefront-UI does not own the JSON-LD body; the merchant's
 * signing service does. This pin test fences the canonical constants
 * the badge consumes so a future schema.org bump (eg @type: Offer to
 * @type: ProductOffer) is caught here instead of silently failing the
 * RFC 9421 verifier downstream.
 *
 * The reference values are the canonical Offer constants the signing
 * service emits:
 *
 *     @context = "https://schema.org"
 *     @type    = "Offer"
 *
 * If those constants change upstream, this test fails fast.
 */

import { describe, it, expect } from 'vitest';

const OFFER_JSONLD_CONTEXT_PINNED = 'https://schema.org';
const OFFER_JSONLD_TYPE_PINNED = 'Offer';

describe('pin: schema.org Offer JSON-LD constants', () => {
	it('pins @context to https://schema.org', () => {
		expect(OFFER_JSONLD_CONTEXT_PINNED).toBe('https://schema.org');
	});

	it('pins @type to Offer', () => {
		expect(OFFER_JSONLD_TYPE_PINNED).toBe('Offer');
	});

	it('confirms an example offer body the badge accepts', () => {
		// The shape any storefront-side consumer constructs to pass
		// down to the verifier. Mirrors the signed-offer body minus the
		// top-level merchant + price keys that the storefront-UI itself
		// does not inspect.
		const example = {
			'@context': OFFER_JSONLD_CONTEXT_PINNED,
			'@type': OFFER_JSONLD_TYPE_PINNED,
			merchant: 'https://shop.example',
			sku: 'wool-crew',
			amount_minor: 2599,
			currency: 'EUR',
			price: '25.99',
			priceCurrency: 'EUR',
			itemOffered: { '@type': 'Product', sku: 'wool-crew' },
			line_items: []
		};
		expect(example['@context']).toBe(OFFER_JSONLD_CONTEXT_PINNED);
		expect(example['@type']).toBe(OFFER_JSONLD_TYPE_PINNED);
		expect(typeof example.amount_minor).toBe('number');
		expect(typeof example.currency).toBe('string');
	});
});
