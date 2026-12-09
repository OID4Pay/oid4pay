/**
 * Tests for the <PayWithAgentRadio> component.
 *
 * - test_radio_renders_when_oid4ac_enabled
 * - test_radio_hidden_when_oid4ac_disabled
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import PayWithAgentRadio from '../src/lib/components/PayWithAgentRadio.svelte';

beforeEach(() => cleanup());

describe('test_radio_renders_when_oid4ac_enabled', () => {
	it('renders the radio, label, and "powered by OID4Pay" subtext when enabled=true', () => {
		const oncheck = vi.fn();
		const { container, getByText } = render(PayWithAgentRadio, {
			props: { enabled: true, selected: false, oncheck }
		});

		const wrapper = container.querySelector('[data-testid="pay-with-agent-radio"]');
		expect(wrapper).not.toBeNull();
		expect(wrapper?.getAttribute('data-selected')).toBe('false');

		// The label and the subtext are both rendered.
		expect(getByText('Pay With Agent')).toBeInTheDocument();
		expect(getByText(/powered by OID4Pay/i)).toBeInTheDocument();

		// The radio input itself must carry value="oid4ac" so the
		// surrounding <form> submits the right paymentMethod.
		const input = container.querySelector(
			'[data-testid="pay-with-agent-radio-input"]'
		) as HTMLInputElement;
		expect(input).not.toBeNull();
		expect(input.value).toBe('oid4ac');
		expect(input.checked).toBe(false);

		// Selecting the input calls the oncheck callback.
		fireEvent.change(input);
		expect(oncheck).toHaveBeenCalledTimes(1);
	});

	it('reflects the selected prop on the data attribute and checked state', () => {
		const { container } = render(PayWithAgentRadio, {
			props: { enabled: true, selected: true, oncheck: () => undefined }
		});
		const wrapper = container.querySelector('[data-testid="pay-with-agent-radio"]');
		expect(wrapper?.getAttribute('data-selected')).toBe('true');
		const input = container.querySelector(
			'[data-testid="pay-with-agent-radio-input"]'
		) as HTMLInputElement;
		expect(input.checked).toBe(true);
	});
});

describe('test_radio_hidden_when_oid4ac_disabled', () => {
	it('renders nothing when enabled=false', () => {
		const { container } = render(PayWithAgentRadio, {
			props: { enabled: false, selected: false, oncheck: () => undefined }
		});
		expect(
			container.querySelector('[data-testid="pay-with-agent-radio"]')
		).toBeNull();
		expect(container.textContent ?? '').not.toContain('Pay With Agent');
	});
});
