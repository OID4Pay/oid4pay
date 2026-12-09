/**
 * Pin test: verifyOfferOnMount() surfaces a merchant-side 429
 * cleanly.
 *
 * The storefront-UI does not call the AS directly; the offer URL
 * passed to verifyOfferOnMount() is merchant-owned. The merchant may
 * still front its offer endpoint behind a rate limiter (in
 * production, most do). A 429 must surface as a recognisable
 * `valid: false` result so the badge can render the right operator-
 * visible state.
 *
 * The AS rate limiter at commit `279657b` ships four headers on a
 * 429 response: `Retry-After`, `X-RateLimit-Limit`,
 * `X-RateLimit-Remaining`, `X-RateLimit-Reset`. Even though the
 * storefront-UI does not consume these directly (the merchant-owned
 * endpoint is the proximate cause), we assert the status code is
 * preserved in the error string so a downstream consumer can pivot.
 */

import { describe, it, expect, vi } from 'vitest';

describe('pin: verifyOfferOnMount surfaces 429 from the merchant offer endpoint', () => {
	it('returns valid=false with the 429 status code in the error', async () => {
		const fetchImpl = vi.fn(
			async () =>
				new Response('rate-limited', {
					status: 429,
					headers: new Headers({
						'Retry-After': '60',
						'X-RateLimit-Limit': '60',
						'X-RateLimit-Remaining': '0',
						'X-RateLimit-Reset': '1700000060',
						'content-type': 'application/json'
					})
				})
		) as unknown as typeof fetch;
		const { verifyOfferOnMount } = await import('../src/lib/utils/verify_offer.js');
		const result = await verifyOfferOnMount(
			'https://shop.example/offer/abc',
			{
				jwks: { keys: [] },
				fetchImpl
			}
		);
		expect(result.valid).toBe(false);
		expect(result.error ?? '').toContain('429');
	});

	it('does not throw when the merchant 429 response carries Retry-After', async () => {
		// Same fixture; explicit no-throw assertion confirming the
		// helper does not blow up parsing rate-limit headers. The AS
		// spec at commit `279657b` mandates Retry-After be a non-
		// negative integer string; we hand the helper a sane value to
		// confirm the no-throw contract.
		const fetchImpl = vi.fn(
			async () =>
				new Response('rate-limited', {
					status: 429,
					headers: new Headers({ 'Retry-After': '60' })
				})
		) as unknown as typeof fetch;
		const { verifyOfferOnMount } = await import('../src/lib/utils/verify_offer.js');
		await expect(
			verifyOfferOnMount('https://shop.example/offer/abc', {
				jwks: { keys: [] },
				fetchImpl
			})
		).resolves.toMatchObject({ valid: false });
	});
});
