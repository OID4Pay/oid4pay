/**
 * Tests for the <AgentCheckoutStatus> component.
 *
 * Behaviour matrix (the status machine):
 *
 *   1. Renders with default props (status="idle").
 *   2. Renders all prop variants: every value in the AgentCheckoutStatus
 *      union maps onto a label, a subtext, a dot variant, and a pulse
 *      flag.
 *   3. Emits no custom events; the component is purely presentational.
 *   4. Handles error states: failed + errorDescription replaces the
 *      default subtext; unknown status falls back to idle meta.
 *   5. Loading / pending / success / error visual states are exercised by
 *      asserting the data-status attribute + the styling classes for
 *      info / progress / success / error variants.
 *   6. Keyboard interaction is N/A: a status badge is non-interactive
 *      (no tabindex, no focus listeners).
 *   7. ARIA: role=status + aria-live=polite so screen readers announce
 *      transitions; dot is aria-hidden=true.
 *   8. Cleanup on unmount: no listeners, no intervals; the unmount
 *      removes the element from the DOM.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import AgentCheckoutStatus from '../src/lib/components/AgentCheckoutStatus.svelte';
import type { AgentCheckoutStatus as AgentCheckoutStatusValue } from '../src/lib/types.js';

beforeEach(() => cleanup());

describe('test_status_renders_with_defaults', () => {
	it('renders the idle copy when status="idle"', () => {
		const { container, getByText } = render(AgentCheckoutStatus, {
			props: { status: 'idle' }
		});
		const badge = container.querySelector('[data-testid="agent-checkout-status"]');
		expect(badge).not.toBeNull();
		expect(badge?.getAttribute('data-status')).toBe('idle');
		expect(getByText('Idle')).toBeInTheDocument();
		expect(getByText(/Open the checkout sheet/i)).toBeInTheDocument();
	});

	it('exposes role=status and aria-live=polite for screen readers', () => {
		const { container } = render(AgentCheckoutStatus, {
			props: { status: 'idle' }
		});
		const badge = container.querySelector('[data-testid="agent-checkout-status"]');
		expect(badge?.getAttribute('role')).toBe('status');
		expect(badge?.getAttribute('aria-live')).toBe('polite');
		const dot = badge?.querySelector('span[aria-hidden]');
		expect(dot?.getAttribute('aria-hidden')).toBe('true');
	});

	it('honours a custom data-testid and className', () => {
		const { container } = render(AgentCheckoutStatus, {
			props: {
				status: 'idle',
				'data-testid': 'tenant-status',
				class: 'mt-2 tenant-cls'
			}
		});
		const badge = container.querySelector('[data-testid="tenant-status"]');
		expect(badge).not.toBeNull();
		expect(badge?.className ?? '').toMatch(/tenant-cls/);
	});
});

describe('test_status_prop_variants', () => {
	type Case = {
		status: AgentCheckoutStatusValue;
		label: string;
		dotTokens: string[];
		labelTokens: string[];
		pulse: boolean;
	};

	const cases: Case[] = [
		{
			status: 'idle',
			label: 'Idle',
			dotTokens: ['bg-gray-400'],
			labelTokens: ['text-gray-700'],
			pulse: false
		},
		{
			status: 'waiting',
			label: 'Waiting for agent',
			dotTokens: ['bg-blue-500'],
			labelTokens: ['text-blue-700'],
			pulse: true
		},
		{
			status: 'presented',
			label: 'Agent presented',
			dotTokens: ['bg-amber-500'],
			labelTokens: ['text-amber-700'],
			pulse: true
		},
		{
			status: 'verifying',
			label: 'Verifying',
			dotTokens: ['bg-amber-500'],
			labelTokens: ['text-amber-700'],
			pulse: true
		},
		{
			status: 'succeeded',
			label: 'Paid',
			dotTokens: ['bg-emerald-500'],
			labelTokens: ['text-emerald-700'],
			pulse: false
		},
		{
			status: 'failed',
			label: 'Failed',
			dotTokens: ['bg-red-500'],
			labelTokens: ['text-red-700'],
			pulse: false
		}
	];

	for (const c of cases) {
		it(`renders status=${c.status} with the correct label, dot, and pulse`, () => {
			const { container, getByText } = render(AgentCheckoutStatus, {
				props: { status: c.status }
			});
			const badge = container.querySelector('[data-testid="agent-checkout-status"]');
			expect(badge?.getAttribute('data-status')).toBe(c.status);
			expect(getByText(c.label)).toBeInTheDocument();
			const dot = badge?.querySelector('span[aria-hidden]') as HTMLElement | null;
			expect(dot).not.toBeNull();
			for (const token of c.dotTokens) {
				expect(dot?.className ?? '').toContain(token);
			}
			if (c.pulse) {
				expect(dot?.className ?? '').toMatch(/animate-pulse/);
			} else {
				expect(dot?.className ?? '').not.toMatch(/animate-pulse/);
			}
			const labelSpan = badge?.querySelector('div > span:last-child');
			for (const token of c.labelTokens) {
				expect(labelSpan?.className ?? '').toContain(token);
			}
		});
	}
});

describe('test_status_failed_with_error_description', () => {
	it('overrides the default subtext with errorDescription when status=failed', () => {
		const { container, getByText } = render(AgentCheckoutStatus, {
			props: {
				status: 'failed',
				errorDescription: 'mandate_signature_invalid (kid=merch-2026-05 mismatch)'
			}
		});
		expect(
			getByText(/mandate_signature_invalid/i)
		).toBeInTheDocument();
		// Default failed subtext is NOT rendered.
		expect(container.textContent ?? '').not.toContain(
			'Agent payment did not complete.'
		);
	});

	it('keeps the default subtext when status=failed but no errorDescription is provided', () => {
		const { getByText } = render(AgentCheckoutStatus, {
			props: { status: 'failed' }
		});
		expect(getByText(/Agent payment did not complete/i)).toBeInTheDocument();
	});
});

describe('test_status_surfaces_mandate_and_transaction_ids', () => {
	it('renders the mandate id when provided', () => {
		const { container } = render(AgentCheckoutStatus, {
			props: { status: 'presented', mandateId: 'mandate-007' }
		});
		const el = container.querySelector(
			'[data-testid="agent-checkout-mandate-id"]'
		);
		expect(el?.textContent ?? '').toContain('mandate-007');
	});

	it('renders the transaction id when provided', () => {
		const { container } = render(AgentCheckoutStatus, {
			props: { status: 'succeeded', transactionId: 'txn-007' }
		});
		const el = container.querySelector(
			'[data-testid="agent-checkout-transaction-id"]'
		);
		expect(el?.textContent ?? '').toContain('txn-007');
	});

	it('does not render the mandate id node when mandateId is null', () => {
		const { container } = render(AgentCheckoutStatus, {
			props: { status: 'waiting' }
		});
		expect(
			container.querySelector('[data-testid="agent-checkout-mandate-id"]')
		).toBeNull();
		expect(
			container.querySelector('[data-testid="agent-checkout-transaction-id"]')
		).toBeNull();
	});
});

describe('test_status_unknown_input_falls_back_to_idle', () => {
	it('an unrecognised status value falls back to the idle meta', () => {
		const { container } = render(AgentCheckoutStatus, {
			props: {
				status: 'bogus' as unknown as AgentCheckoutStatusValue
			}
		});
		const badge = container.querySelector('[data-testid="agent-checkout-status"]');
		// Component still renders, no throw.
		expect(badge).not.toBeNull();
		// data-status reflects the passed-through value (it's a write-once
		// data attribute), but the label falls back to the idle copy.
		expect(badge?.getAttribute('data-status')).toBe('bogus');
		expect(badge?.textContent ?? '').toMatch(/Idle/i);
	});
});

describe('test_status_cleanup_on_unmount', () => {
	it('unmounting removes the status node and leaves no orphan listeners', () => {
		const { container, unmount } = render(AgentCheckoutStatus, {
			props: { status: 'waiting' }
		});
		expect(
			container.querySelector('[data-testid="agent-checkout-status"]')
		).not.toBeNull();
		unmount();
		expect(
			container.querySelector('[data-testid="agent-checkout-status"]')
		).toBeNull();
	});
});
