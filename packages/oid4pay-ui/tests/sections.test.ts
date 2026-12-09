import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, cleanup, fireEvent } from '@testing-library/svelte';
import { tick, createRawSnippet } from 'svelte';
import Hero from '../src/lib/components/marketing/Hero.svelte';
import FourChecks from '../src/lib/components/marketing/FourChecks.svelte';
import BoundsCompare from '../src/lib/components/marketing/BoundsCompare.svelte';
import EvidenceTrail from '../src/lib/components/marketing/EvidenceTrail.svelte';
import CredibilityStrip from '../src/lib/components/marketing/CredibilityStrip.svelte';
import FactsLedger from '../src/lib/components/marketing/FactsLedger.svelte';
import Faq from '../src/lib/components/marketing/Faq.svelte';
import WhereItRuns from '../src/lib/components/marketing/WhereItRuns.svelte';
import VerifierTerminal from '../src/lib/components/marketing/VerifierTerminal.svelte';
import HowItWorksStory from '../src/lib/components/marketing/HowItWorksStory.svelte';
import Icon, { ICON_PATHS } from '../src/lib/components/marketing/Icon.svelte';
import PageHero from '../src/lib/components/marketing/PageHero.svelte';

afterEach(() => {
	cleanup();
	vi.useRealTimers();
});

const text = (value: string) => createRawSnippet(() => ({ render: () => `<span>${value}</span>` }));

describe('Hero', () => {
	it('renders exactly one h1 with the title snippet', () => {
		const { container } = render(Hero, { props: { title: text('Let AI agents pay.') } });
		const h1s = container.querySelectorAll('h1');
		expect(h1s.length).toBe(1);
		expect(h1s[0].textContent).toBe('Let AI agents pay.');
	});

	it('labels the section with the heading and renders eyebrow, lead and status', () => {
		const { container, getByText } = render(Hero, {
			props: {
				eyebrow: 'Authorization and proof for agent payments',
				title: text('T'),
				lead: 'A human sets the limit.',
				status: text('Developer preview')
			}
		});
		expect(container.querySelector('section')?.getAttribute('aria-labelledby')).toBe('op-hero-title');
		expect(getByText('Authorization and proof for agent payments')).toBeTruthy();
		expect(getByText('A human sets the limit.')).toBeTruthy();
		expect(container.querySelector('.op-hero__status')?.textContent).toContain('Developer preview');
	});

	it('sits on the cobalt ground, with the eyebrow as a pill and a decorative curve', () => {
		const { container } = render(Hero, { props: { title: text('T'), eyebrow: 'E' } });
		expect(container.querySelector('section.op-on-brand')).not.toBeNull();
		expect(container.querySelector('.op-eyebrow--on-brand')?.textContent).toContain('E');
		expect(container.querySelector('.op-hero__wave')?.getAttribute('aria-hidden')).toBe('true');
	});

	it('uses no photograph, video or image element', () => {
		const { container } = render(Hero, { props: { title: text('T') } });
		expect(container.querySelector('img, video, picture, source')).toBeNull();
	});
});

describe('PageHero', () => {
	it('sits on the cobalt ground and ends in a decorative curve', () => {
		const { container } = render(PageHero, { props: { title: 'T' } });
		expect(container.querySelector('section.op-on-brand')).not.toBeNull();
		expect(container.querySelector('.op-page-hero__wave')?.getAttribute('aria-hidden')).toBe('true');
	});

	it('gives a visual the right-hand column, larger when asked', () => {
		const visual = createRawSnippet(() => ({ render: () => '<div id="v">v</div>' }));
		const a = render(PageHero, { props: { title: 'T', visual } });
		expect(a.container.querySelector('.op-page-hero--split')).not.toBeNull();
		expect(a.container.querySelector('.op-page-hero--wide-visual')).toBeNull();
		cleanup();
		const b = render(PageHero, { props: { title: 'T', visual, wideVisual: true } });
		expect(b.container.querySelector('.op-page-hero--wide-visual')).not.toBeNull();
	});

	it('sets a quiet first line inside the same h1', () => {
		const { container } = render(PageHero, { props: { quiet: 'Out of bounds.', title: 'Not on the mandate.' } });
		const h1 = container.querySelector('h1');
		expect(h1?.textContent).toContain('Out of bounds.');
		expect(h1?.textContent).toContain('Not on the mandate.');
		expect(container.querySelectorAll('h1').length).toBe(1);
	});
});

describe('FourChecks', () => {
	const items = [
		{ icon: 'signature' as const, title: 'Issued on human approval', body: 'The mandate carries a valid signature.' },
		{
			icon: 'order' as const,
			title: 'This order, this shop',
			body: 'It matches the offer.',
			fails: 'Refused when another shop or order.',
			code: 'offer_digest_mismatch'
		}
	];

	it('renders an ordered list with serial numbers, failure lines and refusal codes', () => {
		const { container } = render(FourChecks, { props: { items } });
		expect(container.querySelector('ol')).not.toBeNull();
		expect(container.querySelectorAll('.op-checks__cell').length).toBe(2);
		expect(container.querySelectorAll('.op-checks__serial')[1].textContent).toBe('02');
		expect(container.querySelectorAll('.op-checks__fails').length).toBe(1);
		expect(container.querySelector('.op-checks__fails code')?.textContent).toBe('offer_digest_mismatch');
	});
});

describe('BoundsCompare', () => {
	it('shows a card with four open limits next to a signed mandate, each with a sentence', () => {
		const { container, getByText } = render(BoundsCompare);
		expect(container.querySelectorAll('.op-bc__limit').length).toBe(4);
		expect(getByText('Any amount')).toBeTruthy();
		expect(container.querySelector('.op-mc')).not.toBeNull();
		expect(getByText('A card number')).toBeTruthy();
		expect(getByText('A mandate')).toBeTruthy();
	});
});

describe('EvidenceTrail', () => {
	it('renders the four artifacts in order, with no hash chain drawn between them', () => {
		const items = ['Merchant', 'OID4Pay', 'Agent', 'Merchant'].map((who, i) => ({
			icon: 'receipt' as const,
			who,
			title: `Artifact ${i + 1}`,
			body: 'x'
		}));
		const { container } = render(EvidenceTrail, { props: { items } });
		expect(container.querySelectorAll('.op-trail__item').length).toBe(4);
		expect(container.querySelector('.op-trail__who')?.textContent).toBe('Merchant');
		expect(container.querySelector('.op-trail__hash')).toBeNull();
		expect(container.textContent).not.toContain('prev');
	});
});

describe('CredibilityStrip', () => {
	it('renders one item per entry', () => {
		const { container } = render(CredibilityStrip, {
			props: { items: [{ icon: 'layers' as const, title: 'Open standards', body: 'OAuth 2.0.' }] }
		});
		expect(container.querySelectorAll('.op-cred__item').length).toBe(1);
	});
});

describe('FactsLedger', () => {
	it('names what it is, what it is not and who stands behind it', () => {
		const { container, getByText } = render(FactsLedger, {
			props: { is: ['a proof layer'], isNot: ['a wallet with a balance'], company: ['OID4Pay B.V.'] }
		});
		expect(getByText('It is')).toBeTruthy();
		expect(getByText('It is not')).toBeTruthy();
		expect(container.querySelectorAll('section').length).toBe(3);
		// Meaning is never colour alone: every "is not" line carries an icon.
		const notSection = container.querySelectorAll('section')[1];
		expect(notSection.querySelectorAll('li svg').length).toBe(1);
	});
});

describe('Faq', () => {
	it('uses native details so it works without JavaScript', () => {
		const { container } = render(Faq, {
			props: { items: [{ q: 'Does OID4Pay move money?', a: 'The verifier does not.' }] }
		});
		const details = container.querySelector('details');
		expect(details).not.toBeNull();
		expect(details?.querySelector('summary')?.textContent).toContain('Does OID4Pay move money?');
		expect(details?.hasAttribute('open')).toBe(false);
	});
});

describe('WhereItRuns', () => {
	const nodes = [
		{ icon: 'agent' as const, label: 'Agent', sub: 'carries the mandate' },
		{ icon: 'merchant' as const, label: 'Checkout', sub: 'merchant site' },
		{ icon: 'shield' as const, label: 'OID4Pay verifier', sub: 'reads only', highlight: true },
		{ icon: 'card' as const, label: 'Authorisation', sub: 'your processing' }
	];

	it('renders the flow with the verifier highlighted and the caption', () => {
		const { container, getByText } = render(WhereItRuns, {
			props: { nodes, caption: 'The verifier only reads.' }
		});
		expect(container.querySelectorAll('.op-wir__node').length).toBe(4);
		expect(container.querySelectorAll('.op-wir__node--hl').length).toBe(1);
		expect(getByText('The verifier only reads.')).toBeTruthy();
	});

	it('shows the finished state (verifier locked in bounds) without scrolling or JavaScript', () => {
		const { container } = render(WhereItRuns, { props: { nodes } });
		expect(container.querySelector('.op-wir')?.getAttribute('data-phase')).toBe('done');
		expect(container.querySelector('.op-wir__node--hl [data-state]')?.getAttribute('data-state')).toBe('in');
	});
});

describe('VerifierTerminal', () => {
	const tabs = [
		{
			id: 'node',
			label: 'Node',
			install: 'npm install @oid4pay/oid4ac-merchant',
			run: 'node try-the-verifier.mjs',
			output: [
				{ kind: 'ok' as const, text: 'accepted  EUR 45.00' },
				{ kind: 'no' as const, text: 'refused   audience_mismatch' }
			]
		},
		{
			id: 'python',
			label: 'Python',
			install: 'pip install oid4pay-oid4ac',
			run: 'python try_the_verifier.py',
			output: [{ kind: 'ok' as const, text: 'accepted  EUR 45.00' }]
		}
	];

	it('prints the finished output with no JavaScript needed', () => {
		const { container } = render(VerifierTerminal, { props: { tabs } });
		expect(container.querySelectorAll('.op-term__line').length).toBe(2);
		expect(container.querySelector('.op-term__out')?.textContent).toContain('audience_mismatch');
	});

	it('switches tabs and shows that language\'s commands', async () => {
		const { container, getAllByRole } = render(VerifierTerminal, { props: { tabs } });
		await fireEvent.click(getAllByRole('tab')[1]);
		expect(container.textContent).toContain('pip install oid4pay-oid4ac');
		expect(getAllByRole('tab')[1].getAttribute('aria-selected')).toBe('true');
		expect(getAllByRole('tab')[0].getAttribute('aria-selected')).toBe('false');
	});

	it('moves between tabs with the arrow keys', async () => {
		const { getAllByRole } = render(VerifierTerminal, { props: { tabs } });
		await fireEvent.keyDown(getAllByRole('tab')[0], { key: 'ArrowRight' });
		expect(getAllByRole('tab')[1].getAttribute('aria-selected')).toBe('true');
		await fireEvent.keyDown(getAllByRole('tab')[1], { key: 'ArrowRight' });
		expect(getAllByRole('tab')[0].getAttribute('aria-selected')).toBe('true');
	});

	it('prints the output line by line when run', async () => {
		vi.useFakeTimers();
		const { container, getByText } = render(VerifierTerminal, { props: { tabs } });
		await tick();
		await fireEvent.click(getByText('Run again'));
		await tick();
		expect(container.querySelectorAll('.op-term__line').length).toBe(0);
		vi.advanceTimersByTime(270);
		await tick();
		expect(container.querySelectorAll('.op-term__line').length).toBe(1);
		vi.advanceTimersByTime(600);
		await tick();
		expect(container.querySelectorAll('.op-term__line').length).toBe(2);
	});
});

describe('HowItWorksStory', () => {
	const steps = [
		{ title: 'A human approves', body: 'b1' },
		{ title: 'OID4Pay signs the mandate', body: 'b2' },
		{ title: 'The agent presents it', body: 'b3' },
		{ title: 'The merchant checks before the charge', body: 'b4' }
	];

	it('renders every step as readable text with its own inline visual', () => {
		const { container, getByText } = render(HowItWorksStory, { props: { steps } });
		expect(container.querySelectorAll('.op-story__step').length).toBe(4);
		steps.forEach((s) => expect(getByText(s.title)).toBeTruthy());
		expect(container.querySelectorAll('.op-story__inline .op-sv').length).toBe(4);
	});

	it('hides both visual layers from the accessibility tree (the steps carry the meaning)', () => {
		const { container } = render(HowItWorksStory, { props: { steps } });
		expect(container.querySelector('.op-story__pin')?.getAttribute('aria-hidden')).toBe('true');
		container
			.querySelectorAll('.op-story__inline')
			.forEach((el) => expect(el.getAttribute('aria-hidden')).toBe('true'));
	});

	it('pins the last step (the accepted check) when nothing is observed', () => {
		const { container } = render(HowItWorksStory, { props: { steps } });
		expect(container.querySelector('.op-story__pin')?.textContent).toContain('Accepted');
	});

	it('gives each inline visual its own step: approval, signature, presentation, check', () => {
		const { container } = render(HowItWorksStory, { props: { steps } });
		const inline = [...container.querySelectorAll('.op-story__inline')].map((e) => e.textContent ?? '');
		expect(inline[0]).toContain('Approve');
		expect(inline[1]).toContain('Signed by OID4Pay');
		expect(inline[2]).toContain('present_mandate');
		expect(inline[3]).toContain('Accepted');
	});
});

describe('Icon', () => {
	it('is decorative unless labelled', () => {
		const a = render(Icon, { props: { name: 'check' } });
		expect(a.container.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
		cleanup();
		const b = render(Icon, { props: { name: 'check', label: 'Passed' } });
		expect(b.container.querySelector('svg')?.getAttribute('role')).toBe('img');
		expect(b.container.querySelector('svg')?.getAttribute('aria-label')).toBe('Passed');
	});

	it('has a path for every icon name', () => {
		for (const [name, d] of Object.entries(ICON_PATHS)) {
			expect(d.length, name).toBeGreaterThan(10);
		}
	});
});
