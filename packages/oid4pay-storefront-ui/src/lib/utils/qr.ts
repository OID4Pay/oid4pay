/**
 * QR-rendering helpers.
 *
 * Two entry points so the components stay sync where possible:
 *
 * - `qrToDataUrl(text)` returns a PNG data-URI for an `<img>` tag.
 *   Useful in tests because the result is deterministic and easy to
 *   snapshot. Async by virtue of the underlying `qrcode` library.
 *
 * - `qrToSvgString(text)` returns an inline `<svg>` string. The
 *   AgentCheckoutSheet prefers SVG (crisp at any zoom; smaller wire
 *   shape than PNG data URIs for sizable payloads).
 *
 * Both error correction defaults match RFC 7515-style URIs: medium
 * level is enough; high level wastes bits on a `oid4ac://pay?...`
 * payload that lives at most 30 seconds in front of a camera.
 */

import QRCode from 'qrcode';

export interface QrRenderOptions {
	errorCorrectionLevel?: 'L' | 'M' | 'Q' | 'H';
	margin?: number;
	scale?: number;
	width?: number;
	color?: { dark?: string; light?: string };
}

const DEFAULTS: Required<Pick<QrRenderOptions, 'errorCorrectionLevel' | 'margin' | 'scale'>> = {
	errorCorrectionLevel: 'M',
	margin: 2,
	scale: 6
};

export async function qrToDataUrl(text: string, options: QrRenderOptions = {}): Promise<string> {
	if (typeof text !== 'string' || text.length === 0) {
		throw new Error('qrToDataUrl: text payload is required');
	}
	return QRCode.toDataURL(text, {
		errorCorrectionLevel: options.errorCorrectionLevel ?? DEFAULTS.errorCorrectionLevel,
		margin: options.margin ?? DEFAULTS.margin,
		scale: options.scale ?? DEFAULTS.scale,
		width: options.width,
		color: options.color
	});
}

export async function qrToSvgString(text: string, options: QrRenderOptions = {}): Promise<string> {
	if (typeof text !== 'string' || text.length === 0) {
		throw new Error('qrToSvgString: text payload is required');
	}
	return QRCode.toString(text, {
		type: 'svg',
		errorCorrectionLevel: options.errorCorrectionLevel ?? DEFAULTS.errorCorrectionLevel,
		margin: options.margin ?? DEFAULTS.margin,
		width: options.width,
		color: options.color
	});
}
