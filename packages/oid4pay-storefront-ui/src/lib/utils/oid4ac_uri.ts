/**
 * `oid4ac://pay?...` URI builder.
 *
 * The QR code the storefront prints in the bottom sheet encodes a
 * `oid4ac://pay` URI that the agent (any MCP-aware client)
 * understands. The QR carries the offer url, the spend cap, and an
 * optional CSRF token, expanded into a stable, RFC-3986 compliant
 * shape:
 *
 *   oid4ac://pay
 *     ?offer_url=<urlencoded absolute https:// url>
 *     &amount=<minor-units integer>
 *     &currency=<ISO-4217>
 *     &merchant=<merchant-id>
 *     [&csrf=<token>]
 *
 * The amount stays in minor units so the agent and the AS agree on
 * the same bytes; locale-formatted strings (`1,99`) are a fraud
 * surface (price-MITM).
 */

export interface BuildOid4acPayUriOptions {
	/**
	 * The merchant offer URL the agent fetches. An absolute `https://` URL
	 * (`http://` is accepted only for localhost). A relative URL such as
	 * `/api/offer` is resolved against `location.origin` when running in a
	 * browser; anywhere else (server render, tests in a plain Node
	 * environment) a relative URL throws an `Oid4acUriError`.
	 */
	offerUrl: string;
	merchantId: string;
	amountMinor: number;
	currency: string;
	csrf?: string;
}

/** Stable machine-readable reasons a URI cannot be built. */
export type Oid4acUriErrorCode =
	| 'offer_url_required'
	| 'offer_url_invalid'
	| 'offer_url_relative_without_origin'
	| 'offer_url_scheme'
	| 'merchant_id_required'
	| 'amount_invalid'
	| 'currency_invalid';

/** Thrown by `buildOid4acPayUri` and `resolveOfferUrl`; switch on `code`. */
export class Oid4acUriError extends Error {
	readonly code: Oid4acUriErrorCode;

	constructor(code: Oid4acUriErrorCode, message: string) {
		super(message);
		this.name = 'Oid4acUriError';
		this.code = code;
	}
}

const ISO_4217 = /^[A-Z]{3}$/;

/** The page origin when running in a browser, otherwise null. */
function browserOrigin(): string | null {
	const loc = (globalThis as { location?: { origin?: unknown } }).location;
	const origin = loc?.origin;
	// `file:` pages and sandboxed frames report the literal string "null".
	return typeof origin === 'string' && origin !== '' && origin !== 'null' ? origin : null;
}

function isLocalhost(hostname: string): boolean {
	return (
		hostname === 'localhost' ||
		hostname.endsWith('.localhost') ||
		hostname === '127.0.0.1' ||
		hostname === '[::1]'
	);
}

/**
 * Validates an offer URL and returns the absolute form to embed in the
 * URI and to fetch. Absolute URLs are returned byte for byte (the signed
 * offer is bound to the exact target URI); a relative URL is resolved
 * against `location.origin` in a browser. Only `https:` is accepted, plus
 * `http:` for localhost.
 */
export function resolveOfferUrl(offerUrl: string): string {
	if (typeof offerUrl !== 'string' || offerUrl.length === 0) {
		throw new Oid4acUriError('offer_url_required', 'buildOid4acPayUri: offerUrl is required');
	}
	let parsed: URL;
	let resolved = offerUrl;
	try {
		parsed = new URL(offerUrl);
	} catch {
		const origin = browserOrigin();
		if (origin === null) {
			throw new Oid4acUriError(
				'offer_url_relative_without_origin',
				`buildOid4acPayUri: offerUrl must be an absolute URL outside a browser, got ${JSON.stringify(offerUrl)}`
			);
		}
		try {
			parsed = new URL(offerUrl, origin);
		} catch {
			throw new Oid4acUriError(
				'offer_url_invalid',
				`buildOid4acPayUri: offerUrl is not a valid URL, got ${JSON.stringify(offerUrl)}`
			);
		}
		resolved = parsed.href;
	}
	const secure = parsed.protocol === 'https:';
	const localHttp = parsed.protocol === 'http:' && isLocalhost(parsed.hostname);
	if (!secure && !localHttp) {
		throw new Oid4acUriError(
			'offer_url_scheme',
			`buildOid4acPayUri: offerUrl must use https (http is allowed only for localhost), got ${JSON.stringify(parsed.protocol + '//' + parsed.host)}`
		);
	}
	return resolved;
}

export function buildOid4acPayUri(options: BuildOid4acPayUriOptions): string {
	const offerUrl = resolveOfferUrl(options.offerUrl);
	if (typeof options.merchantId !== 'string' || options.merchantId.length === 0) {
		throw new Oid4acUriError('merchant_id_required', 'buildOid4acPayUri: merchantId is required');
	}
	if (!Number.isInteger(options.amountMinor) || options.amountMinor < 0) {
		throw new Oid4acUriError('amount_invalid', `buildOid4acPayUri: amountMinor must be a non-negative integer, got ${options.amountMinor}`);
	}
	if (typeof options.currency !== 'string' || !ISO_4217.test(options.currency)) {
		throw new Oid4acUriError('currency_invalid', `buildOid4acPayUri: currency must be a three-letter ISO 4217 code, got ${JSON.stringify(options.currency)}`);
	}

	const params = new URLSearchParams();
	params.set('offer_url', offerUrl);
	params.set('amount', String(options.amountMinor));
	params.set('currency', options.currency);
	params.set('merchant', options.merchantId);
	if (typeof options.csrf === 'string' && options.csrf.length > 0) {
		params.set('csrf', options.csrf);
	}
	return `oid4ac://pay?${params.toString()}`;
}
