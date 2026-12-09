// @vitest-environment node
/**
 * Server render with a relative offer URL: a closed sheet must not read the
 * URI (there is no page origin on the server), so the storefront page still
 * renders. Opening it on the server with a relative URL is a typed error.
 */

import { describe, it, expect } from 'vitest';
import { render } from 'svelte/server';
import AgentCheckoutSheet from '../src/lib/components/AgentCheckoutSheet.svelte';
import { useAgentCheckout } from '../src/lib/hooks/use_agent_checkout.svelte.js';
import { Oid4acUriError } from '../src/lib/utils/oid4ac_uri.js';

function relativeStore() {
	return useAgentCheckout({
		merchantOfferUrl: '/api/oid4ac/offer',
		merchantId: 'merch_demo',
		amountMinor: 1999,
		currency: 'EUR',
		mandateStatusUrl: '/api/oid4ac/mandate-status'
	});
}

describe('server render with a relative offer URL', () => {
	it('renders a closed sheet without reading the URI', () => {
		const { body } = render(AgentCheckoutSheet, {
			props: { open: false, store: relativeStore(), onclose: () => undefined }
		});
		expect(body).not.toContain('oid4ac://');
	});

	it('throws a typed error when an open sheet needs the URI', () => {
		let caught: unknown;
		try {
			const result = render(AgentCheckoutSheet, {
				props: { open: true, store: relativeStore(), onclose: () => undefined }
			});
			void result.body;
		} catch (err) {
			caught = err;
		}
		expect(caught).toBeInstanceOf(Oid4acUriError);
		expect((caught as Oid4acUriError).code).toBe('offer_url_relative_without_origin');
	});
});
