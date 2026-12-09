/**
 * Tests for the `labels` prop on the four components and for the neutral
 * default copy.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, cleanup, waitFor } from '@testing-library/svelte';
import PayWithAgentRadio from '../src/lib/components/PayWithAgentRadio.svelte';
import AgentCheckoutSheet from '../src/lib/components/AgentCheckoutSheet.svelte';
import AgentCheckoutStatus from '../src/lib/components/AgentCheckoutStatus.svelte';
import OfferSignatureBadge from '../src/lib/components/OfferSignatureBadge.svelte';
import { defaultLabels, resolveLabels } from '../src/lib/labels.js';
import { verifyOfferOnMount } from '../src/lib/utils/verify_offer.js';
import type { AgentCheckoutStore } from '../src/lib/types.js';

beforeEach(() => cleanup());

const URI =
	'oid4ac://pay?offer_url=https%3A%2F%2Fshop.example%2Foffer&amount=100&currency=EUR&merchant=m';

function fakeStore(over: Partial<AgentCheckoutStore> = {}): AgentCheckoutStore {
	return {
		status: 'waiting',
		mandateId: null,
		transactionId: null,
		receipt: null,
		errorCode: null,
		errorDescription: null,
		oid4acUri: URI,
		open: () => undefined,
		cancel: () => undefined,
		...over
	};
}

describe('neutral defaults', () => {
	it('names no third-party product in any default string', () => {
		const everything = JSON.stringify(defaultLabels);
		expect(everything).not.toMatch(/Claude|ChatGPT|OpenAI|Anthropic/i);
	});

	it('the sheet default text says "your AI agent"', () => {
		const { container } = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(), onclose: () => undefined }
		});
		const text = container.textContent ?? '';
		expect(text).toContain('Scan with your AI agent');
		expect(text).not.toMatch(/Claude|ChatGPT/);
	});

	it('the radio default text names no product', () => {
		const { container } = render(PayWithAgentRadio, {
			props: { enabled: true, selected: false, oncheck: () => undefined }
		});
		expect(container.textContent ?? '').not.toMatch(/Claude|ChatGPT|MCP/);
	});
});

describe('resolveLabels', () => {
	it('returns the defaults for undefined and merges a partial over them', () => {
		expect(resolveLabels()).toBe(defaultLabels);
		const merged = resolveLabels({
			title: 'Bezahlen mit Agent',
			status: { failed: { label: 'Fehlgeschlagen' } }
		});
		expect(merged.title).toBe('Bezahlen mit Agent');
		expect(merged.cancelLabel).toBe('Cancel');
		expect(merged.status.failed.label).toBe('Fehlgeschlagen');
		expect(merged.status.failed.subtext).toBe(defaultLabels.status.failed.subtext);
		expect(merged.status.idle).toEqual(defaultLabels.status.idle);
	});
});

describe('PayWithAgentRadio labels', () => {
	it('overrides the heading, description and attribution', () => {
		const { getByText, queryByText } = render(PayWithAgentRadio, {
			props: {
				enabled: true,
				selected: false,
				oncheck: () => undefined,
				labels: {
					radioLabel: 'Mit KI-Agent zahlen',
					radioDescription: 'QR-Code mit Ihrem Agenten scannen.',
					poweredBy: 'Agent-Zahlung'
				}
			}
		});
		expect(getByText('Mit KI-Agent zahlen')).toBeInTheDocument();
		expect(getByText('QR-Code mit Ihrem Agenten scannen.')).toBeInTheDocument();
		expect(getByText('Agent-Zahlung')).toBeInTheDocument();
		expect(queryByText(/powered by OID4Pay/i)).toBeNull();
	});

	it('hides the attribution when poweredBy is an empty string', () => {
		const { container, queryByText } = render(PayWithAgentRadio, {
			props: {
				enabled: true,
				selected: false,
				oncheck: () => undefined,
				labels: { poweredBy: '' }
			}
		});
		expect(queryByText(/powered by/i)).toBeNull();
		expect(container.textContent ?? '').not.toMatch(/OID4Pay/);
	});
});

describe('AgentCheckoutSheet labels', () => {
	it('overrides every sheet string and passes the status labels down', () => {
		const { container, getByText, getByLabelText } = render(AgentCheckoutSheet, {
			props: {
				open: true,
				store: fakeStore(),
				onclose: () => undefined,
				labels: {
					title: 'Titel',
					instructions: 'Anleitung',
					fallbackButtonLabel: 'In Wallet oeffnen',
					closeLabel: 'Schliessen',
					cancelLabel: 'Abbrechen',
					qrAlt: 'QR-Code',
					status: { waiting: { label: 'Warte auf Agent', subtext: 'Bitte scannen.' } }
				}
			}
		});
		expect(getByText('Titel')).toBeInTheDocument();
		expect(getByText('Anleitung')).toBeInTheDocument();
		expect(getByText('In Wallet oeffnen')).toBeInTheDocument();
		expect(getByText('Abbrechen')).toBeInTheDocument();
		expect(getByLabelText('Schliessen')).toBeInTheDocument();
		expect(getByText('Warte auf Agent')).toBeInTheDocument();
		expect(getByText('Bitte scannen.')).toBeInTheDocument();
		expect(container.textContent ?? '').not.toContain('Pay With Agent');
	});

	it('keeps the title, instructions and fallbackButtonLabel props working and ahead of labels', () => {
		const { getByText } = render(AgentCheckoutSheet, {
			props: {
				open: true,
				store: fakeStore(),
				onclose: () => undefined,
				title: 'From prop',
				instructions: 'Instructions from prop',
				fallbackButtonLabel: 'Button from prop',
				labels: { title: 'From labels', instructions: 'x', fallbackButtonLabel: 'y' }
			}
		});
		expect(getByText('From prop')).toBeInTheDocument();
		expect(getByText('Instructions from prop')).toBeInTheDocument();
		expect(getByText('Button from prop')).toBeInTheDocument();
	});

	it('uses a per-instance id for aria-labelledby that points at the heading', () => {
		const first = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(), onclose: () => undefined }
		});
		const second = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(), onclose: () => undefined }
		});
		const ids = [first, second].map((r) => {
			const dialog = r.container.querySelector('[role="dialog"]') as HTMLElement;
			const id = dialog.getAttribute('aria-labelledby') ?? '';
			expect(id).not.toBe('');
			expect(id).not.toBe('agent-checkout-sheet-title');
			const heading = r.container.querySelector(`[id="${id}"]`);
			expect(heading?.tagName).toBe('H2');
			return id;
		});
		expect(ids[0]).not.toBe(ids[1]);
	});

	it('moves initial focus into the panel', async () => {
		const { container } = render(AgentCheckoutSheet, {
			props: { open: true, store: fakeStore(), onclose: () => undefined }
		});
		const panel = container.querySelector(
			'[data-testid="agent-checkout-sheet-panel"]'
		) as HTMLElement;
		expect(panel.getAttribute('tabindex')).toBe('-1');
		await waitFor(() => expect(panel.contains(document.activeElement)).toBe(true));
	});
});

describe('AgentCheckoutStatus labels', () => {
	it('overrides the per-status copy and the id prefixes', () => {
		const { getByText } = render(AgentCheckoutStatus, {
			props: {
				status: 'succeeded',
				mandateId: 'm_1',
				transactionId: 't_1',
				labels: {
					status: { succeeded: { label: 'Bezahlt', subtext: 'Bestellung aufgegeben.' } },
					mandateLabel: 'Mandat',
					transactionLabel: 'Vorgang'
				}
			}
		});
		expect(getByText('Bezahlt')).toBeInTheDocument();
		expect(getByText('Bestellung aufgegeben.')).toBeInTheDocument();
		expect(getByText('Mandat: m_1')).toBeInTheDocument();
		expect(getByText('Vorgang: t_1')).toBeInTheDocument();
	});

	it('maps a failed errorCode through labels.errors ahead of the store description', () => {
		const { getByText, queryByText } = render(AgentCheckoutStatus, {
			props: {
				status: 'failed',
				errorCode: 'agent_checkout_timeout',
				errorDescription: 'Agent did not present a mandate within 60s.',
				labels: { errors: { agent_checkout_timeout: 'Zeitueberschreitung.' } }
			}
		});
		expect(getByText('Zeitueberschreitung.')).toBeInTheDocument();
		expect(queryByText(/Agent did not present/)).toBeNull();
	});

	it('shows the localisable default for a store timeout, with no English description from the store', () => {
		const { getByText } = render(AgentCheckoutStatus, {
			props: { status: 'failed', errorCode: 'agent_checkout_timeout', errorDescription: null }
		});
		expect(getByText(defaultLabels.errors.agent_checkout_timeout)).toBeInTheDocument();
	});

	it('falls back to the localised failed subtext when the backend sends no description', () => {
		const { getByText } = render(AgentCheckoutStatus, {
			props: {
				status: 'failed',
				errorCode: 'mandate_failed',
				errorDescription: null,
				labels: { status: { failed: { subtext: 'Zahlung nicht abgeschlossen.' } } }
			}
		});
		expect(getByText('Zahlung nicht abgeschlossen.')).toBeInTheDocument();
	});

	it('merges labels.errors over the default error texts instead of replacing them', () => {
		const merged = resolveLabels({ errors: { card_declined: 'Karte abgelehnt.' } });
		expect(merged.errors.card_declined).toBe('Karte abgelehnt.');
		expect(merged.errors.agent_checkout_timeout).toBe(defaultLabels.errors.agent_checkout_timeout);
	});

	it('still shows the store description when no mapping exists', () => {
		const { getByText } = render(AgentCheckoutStatus, {
			props: { status: 'failed', errorCode: 'other', errorDescription: 'Declined.' }
		});
		expect(getByText('Declined.')).toBeInTheDocument();
	});
});

describe('OfferSignatureBadge labels', () => {
	it('overrides the valid, invalid and unknown strings', () => {
		const valid = render(OfferSignatureBadge, {
			props: { result: { valid: true }, labels: { badgeValid: 'Angebot geprueft' } }
		});
		expect(valid.container.querySelector('span > span')?.textContent).toBe('Angebot geprueft');
		cleanup();

		const invalid = render(OfferSignatureBadge, {
			props: {
				result: { valid: false },
				labels: { badgeInvalid: 'Signatur ungueltig', badgeInvalidDetail: 'Details fehlen' }
			}
		});
		expect(invalid.container.textContent).toContain('Signatur ungueltig');
		expect(
			invalid.container.querySelector('[data-testid="offer-signature-badge"]')?.getAttribute('title')
		).toBe('Details fehlen');
		cleanup();

		const unknown = render(OfferSignatureBadge, {
			props: { labels: { badgeUnknown: 'Nicht geprueft' } }
		});
		expect(unknown.container.textContent).toContain('Nicht geprueft');
	});
});

describe('verifyOfferOnMount offer URL policy', () => {
	const jwks = { keys: [] };

	it('refuses plain http for a remote host without fetching', async () => {
		const fetchImpl = vi.fn() as unknown as typeof fetch;
		const result = await verifyOfferOnMount('http://shop.example/offer', { jwks, fetchImpl });
		expect(result.valid).toBe(false);
		expect(result.code).toBe('offer_url_scheme');
		expect(fetchImpl).not.toHaveBeenCalled();
	});

	it('resolves a relative url against the page origin before fetching', async () => {
		const fetchImpl = vi.fn(
			async () => new Response('{}', { status: 500 })
		) as unknown as typeof fetch;
		await verifyOfferOnMount('/api/offer', { jwks, fetchImpl });
		expect(fetchImpl).toHaveBeenCalledTimes(1);
		const [calledUrl] = (fetchImpl as unknown as ReturnType<typeof vi.fn>).mock.calls[0] as [string];
		expect(calledUrl).toBe(`${location.origin}/api/offer`);
	});
});
