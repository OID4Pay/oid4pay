/**
 * Tests for the <OfferSignatureBadge> component.
 *
 * - test_offer_signature_badge_green_on_valid_offer
 * - test_offer_signature_badge_red_on_tampered_offer
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { render, cleanup, waitFor } from '@testing-library/svelte';
import OfferSignatureBadge from '../src/lib/components/OfferSignatureBadge.svelte';

beforeEach(() => cleanup());

describe('test_offer_signature_badge_green_on_valid_offer', () => {
	it('renders the green "Signed offer verified" badge when the result is valid', () => {
		const { container } = render(OfferSignatureBadge, {
			props: {
				result: {
					valid: true,
					keyid: 'merch-key-2026-05',
					alg: 'ml-dsa-65',
					expiresAt: Math.floor(Date.now() / 1000) + 600
				}
			}
		});

		const badge = container.querySelector('[data-testid="offer-signature-badge"]');
		expect(badge).not.toBeNull();
		expect(badge?.getAttribute('data-state')).toBe('valid');
		expect(badge?.textContent ?? '').toMatch(/Signed offer verified/i);

		// The valid state must include emerald (green) styling tokens.
		const cls = badge?.className ?? '';
		expect(cls).toMatch(/emerald/);
	});

	it('honours a deferred verify() callback that resolves to valid', async () => {
		const { container } = render(OfferSignatureBadge, {
			props: {
				verify: async () => ({
					valid: true,
					keyid: 'k1',
					alg: 'ml-dsa-65',
					expiresAt: Math.floor(Date.now() / 1000) + 600
				})
			}
		});
		await waitFor(() => {
			const badge = container.querySelector(
				'[data-testid="offer-signature-badge"]'
			);
			expect(badge?.getAttribute('data-state')).toBe('valid');
		});
	});
});

describe('test_offer_signature_badge_red_on_tampered_offer', () => {
	it('renders the red "Offer signature invalid" badge with the error message in the title', () => {
		const { container } = render(OfferSignatureBadge, {
			props: {
				result: {
					valid: false,
					error: 'offer_body_digest_mismatch: payload bytes do not match Content-Digest'
				}
			}
		});

		const badge = container.querySelector('[data-testid="offer-signature-badge"]');
		expect(badge).not.toBeNull();
		expect(badge?.getAttribute('data-state')).toBe('invalid');
		expect(badge?.textContent ?? '').toMatch(/Offer signature invalid/i);

		// The title attribute carries the error so power-users can hover.
		expect(badge?.getAttribute('title')).toContain('offer_body_digest_mismatch');

		// The invalid state must use the red token family.
		const cls = badge?.className ?? '';
		expect(cls).toMatch(/red/);
	});

	it('honours a deferred verify() callback that resolves to invalid', async () => {
		const { container } = render(OfferSignatureBadge, {
			props: {
				verify: async () => ({
					valid: false,
					error: 'offer_signature_expired'
				})
			}
		});
		await waitFor(() => {
			const badge = container.querySelector(
				'[data-testid="offer-signature-badge"]'
			);
			expect(badge?.getAttribute('data-state')).toBe('invalid');
		});
	});
});

describe('the OID4Pay mark in the badge', () => {
	it('shows the signed-slip mark only when the offer is verified', () => {
		const valid = render(OfferSignatureBadge, { props: { result: { valid: true } } });
		expect(valid.container.querySelector('[data-testid="oid4pay-mark"]')).not.toBeNull();
		cleanup();
		const invalid = render(OfferSignatureBadge, { props: { result: { valid: false, error: 'bad' } } });
		expect(invalid.container.querySelector('[data-testid="oid4pay-mark"]')).toBeNull();
	});

	it('keeps the mark decorative: the words carry the meaning', () => {
		const { container } = render(OfferSignatureBadge, { props: { result: { valid: true } } });
		expect(container.querySelector('[data-testid="oid4pay-mark"]')?.getAttribute('aria-hidden')).toBe('true');
		expect(container.textContent).toContain('Signed offer verified');
	});
});
