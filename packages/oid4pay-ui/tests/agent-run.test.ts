import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import { tick, createRawSnippet } from 'svelte';
import AgentRun from '../src/lib/components/marketing/AgentRun.svelte';
import Bounds from '../src/lib/components/marketing/Bounds.svelte';
import MandateCard from '../src/lib/components/marketing/MandateCard.svelte';
import CheckList from '../src/lib/components/marketing/CheckList.svelte';
import CtaBand from '../src/lib/components/marketing/CtaBand.svelte';
import { INTRO, SCENARIOS } from '../src/lib/components/marketing/agent-run.js';
import { evaluate } from '../src/lib/components/marketing/mandate.js';
import { fingerprint, fnv1a } from '../src/lib/components/marketing/fingerprint.js';

const original = window.matchMedia;

function prefersReducedMotion(reduce: boolean): void {
	window.matchMedia = vi.fn().mockImplementation((query: string) => ({
		matches: reduce && query.includes('reduce'),
		media: query,
		onchange: null,
		addEventListener: () => {},
		removeEventListener: () => {},
		addListener: () => {},
		removeListener: () => {},
		dispatchEvent: () => false
	}));
}

beforeEach(() => prefersReducedMotion(true));
afterEach(() => {
	cleanup();
	window.matchMedia = original;
});

describe('agent run script', () => {
	it('tells one story: an approval, a redirected agent refused, then the approved order accepted', () => {
		const presents = INTRO.filter((s) => s.do === 'present');
		expect(INTRO.filter((s) => s.do === 'approve').length).toBe(1);
		expect(presents.length).toBe(2);
		const [first, last] = presents.map((s) => (s.do === 'present' ? evaluate(s.item, s.fault) : null));
		expect(first?.accepted).toBe(false);
		expect(last?.accepted).toBe(true);
	});

	it('offers five ways to break the mandate and one honest path', () => {
		const outcomes = SCENARIOS.map((s) => {
			const present = s.steps.find((step) => step.do === 'present');
			return present && present.do === 'present' ? evaluate(present.item, present.fault) : null;
		});
		expect(SCENARIOS.length).toBe(6);
		expect(outcomes.filter((o) => o?.accepted).length).toBe(1);
		expect(SCENARIOS.filter((s) => s.honest).map((s) => s.id)).toEqual(['honest']);
		const honest = SCENARIOS.findIndex((s) => s.honest);
		expect(outcomes[honest]?.accepted).toBe(true);
	});
});

describe('AgentRun', () => {
	it('renders the finished intro on first render, so it reads without JavaScript', () => {
		const { container } = render(AgentRun);
		const items = container.querySelectorAll('.op-run__item');
		expect(items.length).toBe(11);
		const verdicts = [...container.querySelectorAll('.op-run__verdict')].map((v) => v.textContent ?? '');
		expect(verdicts[0]).toContain('Refused');
		expect(verdicts[1]).toContain('Accepted');
		expect(container.querySelector('.op-cl__stamp')?.textContent).toBe('Accepted');
	});

	it('keeps the transcript out of live regions and names it for keyboard users', () => {
		const { container } = render(AgentRun);
		const log = container.querySelector('.op-run__log');
		expect(log?.getAttribute('role')).toBe('region');
		expect(log?.getAttribute('aria-label')).toBe('Agent transcript');
		expect(log?.getAttribute('tabindex')).toBe('0');
		expect(log?.getAttribute('aria-live')).toBeNull();
		expect(container.querySelector('[role="status"]')?.textContent).toBe('');
	});

	it('gives full text to screen readers while the visible text streams', () => {
		const { container } = render(AgentRun);
		const say = container.querySelector('.op-run__say');
		expect(say?.querySelector('.op-sr')?.textContent).toContain('Found the Standard Starter Set');
		expect(say?.querySelector('[aria-hidden="true"]')).not.toBeNull();
	});

	it('offers every scenario as a button in a labelled group', () => {
		const { container } = render(AgentRun);
		const group = container.querySelector('[role="group"]');
		expect(group?.getAttribute('aria-labelledby')).toBeTruthy();
		expect(group?.querySelectorAll('button').length).toBe(SCENARIOS.length);
	});

	it('runs a try at once under reduced motion and announces the verdict', async () => {
		const { container, getByText } = render(AgentRun);
		await tick();
		await fireEvent.click(getByText('Use another shop'));
		await tick();
		expect(container.querySelector('[role="status"]')?.textContent).toBe('Refused: issued for a different shop');
		const verdicts = container.querySelectorAll('.op-run__verdict');
		expect(verdicts[verdicts.length - 1].textContent).toContain('issued for a different shop');
		expect(container.querySelector('.op-cl')?.textContent).toContain('audience_mismatch');
	});

	it('marks the frame out of bounds after a refusal and in bounds after the honest path', async () => {
		const { container, getByText } = render(AgentRun);
		await tick();
		await fireEvent.click(getByText('Hand it to another agent'));
		await tick();
		expect(container.querySelector('.op-bounds')?.getAttribute('data-state')).toBe('out');
		await fireEvent.click(getByText('Buy what was approved'));
		await tick();
		expect(container.querySelector('.op-bounds')?.getAttribute('data-state')).toBe('in');
	});
});

describe('Bounds', () => {
	const child = createRawSnippet(() => ({ render: () => '<p>inside</p>' }));

	it('names its state in words and keeps the brackets decorative', () => {
		const { container, getByText } = render(Bounds, { props: { state: 'out', label: 'Refused', children: child } });
		expect(getByText('Refused')).toBeTruthy();
		expect(container.querySelector('.op-bounds')?.getAttribute('data-state')).toBe('out');
		expect(container.querySelector('.op-bounds__frame')?.getAttribute('aria-hidden')).toBe('true');
		expect(container.querySelectorAll('.op-bounds__c').length).toBe(4);
	});
});

describe('MandateCard', () => {
	it('shows the bounds a human signed and who signed it', () => {
		const { container, getByText } = render(MandateCard);
		expect(getByText('EUR 50.00')).toBeTruthy();
		expect(getByText('shop.example')).toBeTruthy();
		expect(getByText('Signed by OID4Pay')).toBeTruthy();
		expect(container.querySelector('.op-bounds')?.getAttribute('data-state')).toBe('in');
	});

	it('says it is not signed while it waits for the human', () => {
		const { container, getByText } = render(MandateCard, { props: { stage: 'pending' } });
		expect(getByText('Not signed yet')).toBeTruthy();
		expect(container.querySelector('.op-bounds')?.getAttribute('data-state')).toBe('pending');
	});

	it('can drop its tag when the surrounding panel already names it', () => {
		const { container } = render(MandateCard, { props: { tagged: false } });
		expect(container.querySelector('.op-bounds__tag')).toBeNull();
	});
});

describe('CheckList', () => {
	it('lists four checks and the amount rule, then the verdict', () => {
		const { container } = render(CheckList, { props: { outcome: evaluate('starter', 'none') } });
		const rows = container.querySelectorAll('.op-cl__row');
		expect(rows.length).toBe(5);
		expect([...rows].every((r) => r.getAttribute('data-state') === 'ok')).toBe(true);
		expect(container.querySelector('.op-cl__stamp')?.textContent).toBe('Accepted');
	});

	it('shows the SDK refusal codes on the rows that fail', () => {
		const { container } = render(CheckList, { props: { outcome: evaluate('deluxe', 'none') } });
		const failed = [...container.querySelectorAll('.op-cl__row[data-state="no"] .op-cl__code')].map((c) => c.textContent);
		expect(failed).toEqual(['offer_digest_mismatch', 'over_limit']);
		expect(container.querySelector('.op-cl__stamp')?.textContent).toBe('Refused');
	});

	it('can show a check in progress, without a verdict yet', () => {
		const { container } = render(CheckList, {
			props: { outcome: evaluate('starter', 'none'), revealed: 2, decided: false }
		});
		const states = [...container.querySelectorAll('.op-cl__row')].map((r) => r.getAttribute('data-state'));
		expect(states).toEqual(['ok', 'ok', 'checking', 'wait', 'wait']);
		expect(container.querySelector('.op-cl__stamp')).toBeNull();
	});
});

describe('CtaBand', () => {
	it('sets the context line and the promise in one heading', () => {
		const { container } = render(CtaBand, { props: { title: 'Agents are going to pay.', promise: 'Make every payment provable.' } });
		const h2 = container.querySelector('h2');
		expect(h2?.textContent).toContain('Agents are going to pay.');
		expect(h2?.textContent).toContain('Make every payment provable.');
	});
});

describe('fingerprint', () => {
	it('is deterministic, sized and bounded', () => {
		const a = fingerprint('7f3a', 28);
		expect(a).toEqual(fingerprint('7f3a', 28));
		expect(a.length).toBe(28);
		expect(Math.min(...a)).toBeGreaterThanOrEqual(0.28);
		expect(Math.max(...a)).toBeLessThanOrEqual(1);
	});

	it('changes when the signed content changes', () => {
		expect(fingerprint('7f3a|EUR 50.00')).not.toEqual(fingerprint('7f3a|EUR 51.00'));
		expect(fnv1a('a')).toBe(0xe40c292c);
	});
});
