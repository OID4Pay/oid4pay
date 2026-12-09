/**
 * Demo product fixture sanity test. Confirms the demo bundles three
 * products with positive prices. Not a Playwright spec; the
 * end-to-end smoke check lives in the package's own test suite
 * (tests/storefront_demo_smoke.test.ts).
 */

import { describe, it, expect } from 'vitest';
import { DEMO_PRODUCTS, getProduct } from '../src/lib/products.js';

describe('demo product fixture', () => {
	it('ships three products with positive minor-unit prices', () => {
		expect(DEMO_PRODUCTS.length).toBe(3);
		for (const product of DEMO_PRODUCTS) {
			expect(product.sku).toMatch(/^[a-z0-9-]+$/);
			expect(product.priceMinor).toBeGreaterThan(0);
			expect(product.currency).toMatch(/^[A-Z]{3}$/);
		}
	});

	it('exposes a getProduct helper that returns undefined for unknown SKUs', () => {
		const known = getProduct(DEMO_PRODUCTS[0]!.sku);
		expect(known).toBeDefined();
		expect(known?.sku).toBe(DEMO_PRODUCTS[0]!.sku);
		expect(getProduct('does-not-exist')).toBeUndefined();
	});
});
