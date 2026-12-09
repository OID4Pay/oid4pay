/**
 * Tests for the QR helpers. The AgentCheckoutSheet relies on
 * `qrToDataUrl` to render the PNG inline; consumer storefronts who
 * want an SVG fallback use `qrToSvgString` directly.
 */

import { describe, it, expect } from 'vitest';
import { qrToDataUrl, qrToSvgString } from '../src/lib/utils/qr.js';

describe('qrToDataUrl', () => {
	it('returns a PNG data URI for a non-empty oid4ac payload', async () => {
		const dataUrl = await qrToDataUrl('oid4ac://pay?offer_url=x&amount=1');
		expect(dataUrl.startsWith('data:image/png;base64,')).toBe(true);
		// PNG base64 body is non-trivially large.
		expect(dataUrl.length).toBeGreaterThan(200);
	});

	it('respects errorCorrectionLevel + margin + scale overrides', async () => {
		const baseline = await qrToDataUrl('oid4ac://pay?offer_url=x', {
			errorCorrectionLevel: 'L',
			margin: 0,
			scale: 1
		});
		const highEcc = await qrToDataUrl('oid4ac://pay?offer_url=x', {
			errorCorrectionLevel: 'H',
			margin: 4,
			scale: 6
		});
		expect(baseline).not.toBe(highEcc);
	});

	it('forwards width and color options to the underlying library', async () => {
		const dataUrl = await qrToDataUrl('oid4ac://pay', {
			width: 256,
			color: { dark: '#111111', light: '#FFFFFF' }
		});
		expect(dataUrl.startsWith('data:image/png;base64,')).toBe(true);
	});

	it('rejects an empty payload', async () => {
		await expect(qrToDataUrl('')).rejects.toThrow(/text payload is required/);
	});

	it('rejects a non-string payload', async () => {
		await expect(
			qrToDataUrl(123 as unknown as string)
		).rejects.toThrow(/text payload is required/);
	});
});

describe('qrToSvgString', () => {
	it('returns an inline <svg> string with the QR matrix', async () => {
		const svg = await qrToSvgString('oid4ac://pay?offer_url=x');
		expect(svg.startsWith('<svg')).toBe(true);
		expect(svg).toContain('</svg>');
		// QR cells are encoded as <path> or <rect> elements.
		expect(svg).toMatch(/<(path|rect)/);
	});

	it('respects custom error correction', async () => {
		const high = await qrToSvgString('oid4ac://pay', {
			errorCorrectionLevel: 'H',
			margin: 4
		});
		const low = await qrToSvgString('oid4ac://pay', {
			errorCorrectionLevel: 'L',
			margin: 0
		});
		expect(high.length).not.toBe(low.length);
	});

	it('rejects an empty payload', async () => {
		await expect(qrToSvgString('')).rejects.toThrow(/text payload is required/);
	});
});
