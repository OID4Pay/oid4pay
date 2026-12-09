/**
 * Tests for the buildOid4acPayUri helper. The URI builder is shared by
 * useAgentCheckout and consumers that render their own QR; the spec
 * pins the shape described in `oid4ac_uri.ts`.
 */

import { describe, it, expect } from 'vitest';
import { buildOid4acPayUri, Oid4acUriError } from '../src/lib/utils/oid4ac_uri.js';

describe('buildOid4acPayUri', () => {
	it('builds a canonical oid4ac://pay URI with all required params', () => {
		const uri = buildOid4acPayUri({
			offerUrl: 'https://shop.example/api/offer?sku=abc',
			merchantId: 'merch_demo',
			amountMinor: 1999,
			currency: 'EUR'
		});
		expect(uri.startsWith('oid4ac://pay?')).toBe(true);
		const params = new URLSearchParams(uri.slice('oid4ac://pay?'.length));
		expect(params.get('offer_url')).toBe(
			'https://shop.example/api/offer?sku=abc'
		);
		expect(params.get('amount')).toBe('1999');
		expect(params.get('currency')).toBe('EUR');
		expect(params.get('merchant')).toBe('merch_demo');
		expect(params.get('csrf')).toBeNull();
	});

	it('includes the csrf token when provided and non-empty', () => {
		const uri = buildOid4acPayUri({
			offerUrl: 'https://shop.example/api/offer',
			merchantId: 'merch_x',
			amountMinor: 100,
			currency: 'USD',
			csrf: 'csrf_abc'
		});
		const params = new URLSearchParams(uri.split('?')[1]);
		expect(params.get('csrf')).toBe('csrf_abc');
	});

	it('omits the csrf token when explicitly empty', () => {
		const uri = buildOid4acPayUri({
			offerUrl: 'https://shop.example/api/offer',
			merchantId: 'merch_x',
			amountMinor: 100,
			currency: 'USD',
			csrf: ''
		});
		expect(uri).not.toContain('csrf=');
	});

	it('rejects an empty offerUrl', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: '',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'EUR'
			})
		).toThrow(/offerUrl is required/);
	});

	it('resolves a relative offerUrl against location.origin in a browser', () => {
		const uri = buildOid4acPayUri({
			offerUrl: '/api/offer?sku=abc',
			merchantId: 'm',
			amountMinor: 1,
			currency: 'EUR'
		});
		const params = new URLSearchParams(uri.slice('oid4ac://pay?'.length));
		expect(params.get('offer_url')).toBe(`${location.origin}/api/offer?sku=abc`);
	});

	it('keeps an absolute offerUrl byte for byte', () => {
		const uri = buildOid4acPayUri({
			offerUrl: 'https://shop.example',
			merchantId: 'm',
			amountMinor: 1,
			currency: 'EUR'
		});
		const params = new URLSearchParams(uri.slice('oid4ac://pay?'.length));
		expect(params.get('offer_url')).toBe('https://shop.example');
	});

	it('rejects an offerUrl that is not https', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'ftp://shop.example/offer',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'EUR'
			})
		).toThrow(/must use https/);
	});

	it('rejects plain http for a remote host with a typed error', () => {
		let caught: unknown;
		try {
			buildOid4acPayUri({
				offerUrl: 'http://shop.example/offer',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'EUR'
			});
		} catch (err) {
			caught = err;
		}
		expect(caught).toBeInstanceOf(Oid4acUriError);
		expect((caught as Oid4acUriError).code).toBe('offer_url_scheme');
	});

	it.each([
		'http://localhost:5173/offer',
		'http://shop.localhost/offer',
		'http://127.0.0.1:8080/offer',
		'http://[::1]:8080/offer'
	])('accepts http for localhost: %s', (offerUrl) => {
		const uri = buildOid4acPayUri({
			offerUrl,
			merchantId: 'm',
			amountMinor: 1,
			currency: 'EUR'
		});
		expect(uri).toContain('oid4ac://pay?offer_url=');
	});

	it('rejects a relative url that would resolve to plain http on a remote origin', () => {
		const original = Object.getOwnPropertyDescriptor(globalThis, 'location');
		Object.defineProperty(globalThis, 'location', {
			configurable: true,
			value: { origin: 'http://insecure.example' }
		});
		try {
			expect(() =>
				buildOid4acPayUri({
					offerUrl: '/api/offer',
					merchantId: 'm',
					amountMinor: 1,
					currency: 'EUR'
				})
			).toThrow(/must use https/);
		} finally {
			if (original) Object.defineProperty(globalThis, 'location', original);
		}
	});

	it('rejects an empty merchantId', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'https://shop.example/offer',
				merchantId: '',
				amountMinor: 1,
				currency: 'EUR'
			})
		).toThrow(/merchantId is required/);
	});

	it('rejects a non-integer amountMinor', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'https://shop.example/offer',
				merchantId: 'm',
				amountMinor: 19.99,
				currency: 'EUR'
			})
		).toThrow(/amountMinor must be a non-negative integer/);
	});

	it('rejects a negative amountMinor', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'https://shop.example/offer',
				merchantId: 'm',
				amountMinor: -1,
				currency: 'EUR'
			})
		).toThrow(/amountMinor must be a non-negative integer/);
	});

	it('accepts zero as a valid amountMinor (free trial / placeholder)', () => {
		const uri = buildOid4acPayUri({
			offerUrl: 'https://shop.example/offer',
			merchantId: 'm',
			amountMinor: 0,
			currency: 'EUR'
		});
		expect(uri).toContain('amount=0');
	});

	it('rejects a lower-case currency code', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'https://shop.example/offer',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'eur'
			})
		).toThrow(/three-letter ISO 4217 code/);
	});

	it('rejects a currency longer than three letters', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'https://shop.example/offer',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'EURO'
			})
		).toThrow(/three-letter ISO 4217 code/);
	});

	it('rejects a currency with digits', () => {
		expect(() =>
			buildOid4acPayUri({
				offerUrl: 'https://shop.example/offer',
				merchantId: 'm',
				amountMinor: 1,
				currency: 'E1R'
			})
		).toThrow(/three-letter ISO 4217 code/);
	});
});
