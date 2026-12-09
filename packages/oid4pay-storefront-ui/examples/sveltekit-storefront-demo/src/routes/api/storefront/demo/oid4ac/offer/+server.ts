/**
 * Mock `/oid4ac/offer` endpoint for the demo. Returns a schema.org
 * Offer JSON-LD body so an agent (or the wallet via deep-link) can
 * fetch it.
 *
 * In production, the storefront's server route signs the response
 * with RFC 9421 HTTP Message Signatures plus the per-merchant signing
 * key; the demo skips signing because no merchant key is provisioned
 * at boot. A real deployment ships the signature headers; the
 * <OfferSignatureBadge> on the storefront then verifies them.
 */

import { json } from '@sveltejs/kit';
import type { RequestHandler } from '@sveltejs/kit';

export const GET: RequestHandler = ({ url }) => {
	const sku = url.searchParams.get('sku') ?? 'oid4pay-test-coffee';
	const qty = Number.parseInt(url.searchParams.get('qty') ?? '1', 10);
	const body = {
		'@context': 'https://schema.org',
		'@type': 'Offer',
		url: url.href,
		priceCurrency: 'EUR',
		price: (1499 * Math.max(qty, 1)) / 100,
		availability: 'https://schema.org/InStock',
		sku,
		potentialAction: {
			'@type': 'BuyAction',
			target: {
				'@type': 'EntryPoint',
				urlTemplate: url.href,
				contentType: 'application/json'
			}
		}
	};
	return json(body);
};

export const POST: RequestHandler = GET;
