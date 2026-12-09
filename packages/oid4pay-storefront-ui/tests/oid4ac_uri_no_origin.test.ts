// @vitest-environment node
/**
 * Outside a browser (no `location`), a relative offerUrl cannot be resolved
 * and the builder throws a typed error instead of a bare URL parse failure.
 */

import { describe, it, expect } from 'vitest';
import {
	buildOid4acPayUri,
	resolveOfferUrl,
	Oid4acUriError
} from '../src/lib/utils/oid4ac_uri.js';

function catchError(fn: () => unknown): unknown {
	try {
		fn();
	} catch (err) {
		return err;
	}
	return undefined;
}

describe('relative offerUrl without a browser origin', () => {
	it('has no location in this environment', () => {
		expect(typeof (globalThis as { location?: unknown }).location).toBe('undefined');
	});

	it('throws Oid4acUriError offer_url_relative_without_origin', () => {
		const err = catchError(() =>
			buildOid4acPayUri({
				offerUrl: '/relative/path',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'EUR'
			})
		);
		expect(err).toBeInstanceOf(Oid4acUriError);
		expect((err as Oid4acUriError).code).toBe('offer_url_relative_without_origin');
		expect((err as Error).message).toMatch(/must be an absolute URL/);
	});

	it('still accepts an absolute https url', () => {
		expect(resolveOfferUrl('https://shop.example/offer')).toBe('https://shop.example/offer');
	});

	it('reports offer_url_required for an empty string', () => {
		const err = catchError(() => resolveOfferUrl(''));
		expect((err as Oid4acUriError).code).toBe('offer_url_required');
	});
});
