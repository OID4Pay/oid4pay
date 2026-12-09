/**
 * Tests for the <AgentCheckoutSheet> component and the parent
 * radio-to-sheet coordination pattern.
 *
 * - test_sheet_opens_on_radio_select
 * - test_qr_encodes_oid4ac_uri_with_required_params
 * - test_focus_moves_into_dialog_on_open
 * - test_tab_is_trapped_within_dialog
 * - test_focus_restored_to_trigger_on_close
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { render, cleanup, fireEvent, waitFor } from '@testing-library/svelte';
import { tick } from 'svelte';

import RadioAndSheetHarness from './harness/RadioAndSheetHarness.svelte';
import AgentCheckoutSheet from '../src/lib/components/AgentCheckoutSheet.svelte';
import type { AgentCheckoutStore } from '../src/lib/types.js';

beforeEach(() => cleanup());

function fakeStore(uri: string): AgentCheckoutStore {
	return {
		status: 'waiting',
		mandateId: null,
		transactionId: null,
		receipt: null,
		errorCode: null,
		errorDescription: null,
		oid4acUri: uri,
		open: () => undefined,
		cancel: () => undefined
	};
}

describe('test_sheet_opens_on_radio_select', () => {
	it('mounts the bottom sheet panel when the radio is selected', async () => {
		const { container } = render(RadioAndSheetHarness, {
			props: {
				enabled: true,
				merchantOfferUrl: 'https://shop.example/api/offer?sku=abc',
				merchantId: 'merch_demo',
				amountMinor: 1999,
				currency: 'EUR',
				mandateStatusUrl: 'https://shop.example/api/status'
			}
		});

		// Sheet panel is initially absent.
		expect(
			container.querySelector('[data-testid="agent-checkout-sheet-panel"]')
		).toBeNull();

		const input = container.querySelector(
			'[data-testid="pay-with-agent-radio-input"]'
		) as HTMLInputElement;
		await fireEvent.change(input);
		await tick();

		await waitFor(() => {
			expect(
				container.querySelector('[data-testid="agent-checkout-sheet-panel"]')
			).not.toBeNull();
		});
	});
});

describe('test_qr_encodes_oid4ac_uri_with_required_params', () => {
	it('renders a QR <img> whose data-oid4ac-uri carries offer_url, amount, currency, and merchant', async () => {
		const offerUrl = 'https://shop.example/api/offer?sku=abc';
		const uri =
			`oid4ac://pay?offer_url=${encodeURIComponent(offerUrl)}` +
			`&amount=1999&currency=EUR&merchant=merch_demo`;

		const { container } = render(AgentCheckoutSheet, {
			props: {
				open: true,
				store: fakeStore(uri),
				onclose: () => undefined
			}
		});

		// The URI block always renders synchronously; the data-URI
		// for the actual PNG may take one tick of microtask.
		const uriEl = container.querySelector(
			'[data-testid="agent-checkout-sheet-qr-uri"]'
		);
		expect(uriEl).not.toBeNull();
		expect(uriEl?.textContent ?? '').toContain('oid4ac://pay');
		expect(uriEl?.textContent ?? '').toContain(`offer_url=${encodeURIComponent(offerUrl)}`);
		expect(uriEl?.textContent ?? '').toContain('amount=1999');
		expect(uriEl?.textContent ?? '').toContain('currency=EUR');
		expect(uriEl?.textContent ?? '').toContain('merchant=merch_demo');

		// Eventually the <img> renders; the data-oid4ac-uri attribute
		// carries the full URI for downstream automation.
		await waitFor(
			() => {
				const img = container.querySelector(
					'[data-testid="agent-checkout-sheet-qr-image"]'
				) as HTMLImageElement | null;
				expect(img).not.toBeNull();
				expect(img?.getAttribute('data-oid4ac-uri')).toBe(uri);
				expect(img?.getAttribute('src') ?? '').toMatch(/^data:image\/png;base64,/);
			},
			{ timeout: 3000 }
		);
	});
});

const focusUri =
	'oid4ac://pay?offer_url=https%3A%2F%2Fshop.example%2Foffer&amount=100&currency=EUR&merchant=m';

describe('test_focus_moves_into_dialog_on_open', () => {
	it('moves focus into the panel when the dialog opens', async () => {
		const { container } = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(focusUri), onclose: () => undefined }
		});

		const panel = container.querySelector(
			'[data-testid="agent-checkout-sheet-panel"]'
		) as HTMLElement;
		await waitFor(() => {
			expect(panel.contains(document.activeElement)).toBe(true);
		});
	});
});

describe('test_tab_is_trapped_within_dialog', () => {
	it('wraps Tab from last to first and Shift+Tab from first to last', async () => {
		const { container } = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(focusUri), onclose: () => undefined }
		});

		const panel = container.querySelector(
			'[data-testid="agent-checkout-sheet-panel"]'
		) as HTMLElement;
		await waitFor(() => {
			expect(panel.contains(document.activeElement)).toBe(true);
		});

		const focusables = Array.from(
			panel.querySelectorAll<HTMLElement>(
				'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
			)
		);
		expect(focusables.length).toBeGreaterThan(1);
		const firstEl = focusables[0];
		const lastEl = focusables[focusables.length - 1];

		// Tab off the last element wraps to the first.
		lastEl.focus();
		lastEl.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true }));
		expect(document.activeElement).toBe(firstEl);

		// Shift+Tab off the first element wraps to the last.
		firstEl.focus();
		firstEl.dispatchEvent(
			new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true })
		);
		expect(document.activeElement).toBe(lastEl);
	});
});

describe('test_focus_restored_to_trigger_on_close', () => {
	it('restores focus to the element that was focused before opening', async () => {
		const trigger = document.createElement('button');
		trigger.textContent = 'open sheet';
		document.body.appendChild(trigger);
		trigger.focus();
		expect(document.activeElement).toBe(trigger);

		const { rerender, container } = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(focusUri), onclose: () => undefined }
		});

		const panel = container.querySelector(
			'[data-testid="agent-checkout-sheet-panel"]'
		) as HTMLElement;
		await waitFor(() => {
			expect(panel.contains(document.activeElement)).toBe(true);
		});

		// Closing unmounts the dialog; the effect cleanup must hand focus back.
		await rerender({ open: false, store: fakeStore(focusUri), onclose: () => undefined });
		await tick();
		await waitFor(() => {
			expect(document.activeElement).toBe(trigger);
		});

		trigger.remove();
	});
});
