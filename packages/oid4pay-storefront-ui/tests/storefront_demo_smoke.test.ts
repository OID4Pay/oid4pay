/**
 * Test: test_storefront_demo_smoke
 *
 * Simulates an end-to-end agent checkout against an in-process
 * harness that mounts the same composition the SvelteKit demo uses
 * (product list page composition -> cart with radio + sheet -> mock
 * mandate-status -> succeeded). Equivalent in coverage to a
 * Playwright spec, but runs under the package's vitest harness so
 * `bun run test` covers the whole flow without a headed browser.
 *
 * The mock fetch walks the same four-step status ladder the demo's
 * `+server.ts` returns: pending -> presented -> verifying -> succeeded.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { render, cleanup, fireEvent, waitFor } from '@testing-library/svelte';
import { tick } from 'svelte';

import StorefrontDemoHarness from './harness/StorefrontDemoHarness.svelte';

beforeEach(() => cleanup());

describe('test_storefront_demo_smoke', () => {
	it('navigates product list -> cart -> PayWithAgent -> mock-mandate-present -> succeeded', async () => {
		// Mock fetch: returns the next ladder step on every call.
		const ladder = [
			{ status: 'pending' as const },
			{ status: 'presented' as const, mandate_id: 'mandate-demo-001' },
			{ status: 'verifying' as const, mandate_id: 'mandate-demo-001' },
			{
				status: 'succeeded' as const,
				mandate_id: 'mandate-demo-001',
				transaction_id: 'txn-demo-001',
				receipt_url: '/receipt/txn-demo-001'
			}
		];
		let cursor = 0;
		const fetchImpl: typeof fetch = async () => {
			const body = ladder[Math.min(cursor, ladder.length - 1)]!;
			cursor += 1;
			return new Response(JSON.stringify(body), {
				status: 200,
				headers: { 'content-type': 'application/json' }
			});
		};

		const { container } = render(StorefrontDemoHarness, {
			props: {
				fetchImpl,
				pollIntervalMs: 5
			}
		});

		// Step 1: product list renders three products.
		const products = container.querySelectorAll('[data-testid="demo-product"]');
		expect(products.length).toBe(3);

		// Step 2: click "Add to cart" on the first product.
		const addButton = container.querySelector(
			'[data-testid="demo-product-add"][data-sku="demo-socks-merino"]'
		) as HTMLButtonElement;
		expect(addButton).not.toBeNull();
		await fireEvent.click(addButton);
		await tick();

		// Step 3: navigate to the cart view (harness toggles).
		const gotoCart = container.querySelector(
			'[data-testid="demo-go-to-cart"]'
		) as HTMLButtonElement;
		expect(gotoCart).not.toBeNull();
		await fireEvent.click(gotoCart);
		await tick();

		const cartLine = container.querySelector(
			'[data-testid="demo-cart-line"][data-sku="demo-socks-merino"]'
		);
		expect(cartLine).not.toBeNull();

		// Step 4: select Pay With Agent.
		const radio = container.querySelector(
			'[data-testid="pay-with-agent-radio-input"]'
		) as HTMLInputElement;
		expect(radio).not.toBeNull();
		await fireEvent.change(radio);
		await tick();

		// Step 5: the bottom sheet mounts.
		await waitFor(() => {
			expect(
				container.querySelector('[data-testid="agent-checkout-sheet-panel"]')
			).not.toBeNull();
		});

		// Step 6: poll-driven status reaches 'succeeded'.
		await waitFor(
			() => {
				const status = container.querySelector(
					'[data-testid="agent-checkout-status"]'
				);
				expect(status?.getAttribute('data-status')).toBe('succeeded');
			},
			{ timeout: 5000 }
		);

		// Step 7: the mandate id and txn id are surfaced.
		const mandateNode = container.querySelector(
			'[data-testid="agent-checkout-mandate-id"]'
		);
		const txnNode = container.querySelector(
			'[data-testid="agent-checkout-transaction-id"]'
		);
		expect(mandateNode?.textContent ?? '').toContain('mandate-demo-001');
		expect(txnNode?.textContent ?? '').toContain('txn-demo-001');
	});
});
