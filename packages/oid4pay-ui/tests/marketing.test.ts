import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import PageHero from '../src/lib/components/marketing/PageHero.svelte';
import FeatureCard from '../src/lib/components/marketing/FeatureCard.svelte';
import CtaBand from '../src/lib/components/marketing/CtaBand.svelte';
import SectionHead from '../src/lib/components/marketing/SectionHead.svelte';
import Prose from '../src/lib/components/marketing/Prose.svelte';
import BrandMark from '../src/lib/components/shell/BrandMark.svelte';

afterEach(cleanup);

describe('PageHero', () => {
	it('renders the title as the single h1', () => {
		const { container } = render(PageHero, { props: { title: 'Let your agent pay' } });
		const h1s = container.querySelectorAll('h1');
		expect(h1s.length).toBe(1);
		expect(h1s[0]?.textContent).toBe('Let your agent pay');
	});

	it('renders the eyebrow when provided', () => {
		const { getByText } = render(PageHero, { props: { title: 'T', eyebrow: 'For you' } });
		expect(getByText('For you')).toBeTruthy();
	});

	it('omits the sub paragraph when not provided', () => {
		const { container } = render(PageHero, { props: { title: 'T' } });
		expect(container.querySelector('.op-page-hero__sub')).toBeNull();
	});

	it('applies the tone modifier class and the on-brand ground', () => {
		const { container } = render(PageHero, { props: { title: 'T', tone: 'muted' } });
		expect(container.querySelector('.op-page-hero--muted')).not.toBeNull();
		expect(container.querySelector('.op-on-brand')).not.toBeNull();
	});
});

describe('FeatureCard', () => {
	const base = { title: 'Open protocol', body: 'OAuth and the standards track.' };

	it('renders title and body', () => {
		const { container, getByText } = render(FeatureCard, { props: base });
		expect(container.querySelector('.op-feature__title')?.textContent).toBe('Open protocol');
		expect(getByText('OAuth and the standards track.')).toBeTruthy();
	});

	it('omits the icon and link by default', () => {
		const { container } = render(FeatureCard, { props: base });
		expect(container.querySelector('.op-feature__icon')).toBeNull();
		expect(container.querySelector('.op-feature__link')).toBeNull();
	});

	it('renders an arrow link when href is set', () => {
		const { container } = render(FeatureCard, {
			props: { ...base, href: '/spec', linkLabel: 'Read the spec' }
		});
		const a = container.querySelector('a.op-feature__link');
		expect(a?.getAttribute('href')).toBe('/spec');
		expect(a?.textContent?.trim()).toBe('Read the spec');
	});

	it('applies the size modifier', () => {
		const { container } = render(FeatureCard, { props: { ...base, size: 'lg' } });
		expect(container.querySelector('.op-feature--lg')).not.toBeNull();
	});
});

describe('CtaBand', () => {
	it('renders the title as an h2', () => {
		const { container } = render(CtaBand, { props: { title: 'Build on the open standard.' } });
		const h2 = container.querySelector('.op-cta__title');
		expect(h2?.tagName).toBe('H2');
		expect(h2?.textContent?.trim()).toBe('Build on the open standard.');
	});

	it('renders the sub when provided', () => {
		const { getByText } = render(CtaBand, { props: { title: 'T', sub: 'Talk to us.' } });
		expect(getByText('Talk to us.')).toBeTruthy();
	});

	it('omits the actions container when no actions snippet is passed', () => {
		const { container } = render(CtaBand, { props: { title: 'T' } });
		expect(container.querySelector('.op-cta__actions')).toBeNull();
	});

	it('quiets the context line only when a promise follows it', () => {
		const a = render(CtaBand, { props: { title: 'T' } });
		expect(a.container.querySelector('.op-cta__quiet')).toBeNull();
		cleanup();
		const b = render(CtaBand, { props: { title: 'Agents are going to pay.', promise: 'Make every payment provable.' } });
		expect(b.container.querySelector('.op-cta__quiet')?.textContent).toBe('Agents are going to pay.');
	});
});

describe('SectionHead', () => {
	it('renders the title as the single h2', () => {
		const { container } = render(SectionHead, { props: { title: 'Trust, not just tokens.' } });
		const h2s = container.querySelectorAll('h2');
		expect(h2s.length).toBe(1);
		expect(h2s[0]?.textContent).toBe('Trust, not just tokens.');
	});

	it('renders eyebrow and lead when provided', () => {
		const { getByText } = render(SectionHead, {
			props: { title: 'T', eyebrow: 'Why OID4Pay', lead: 'The trust layer.' }
		});
		expect(getByText('Why OID4Pay')).toBeTruthy();
		expect(getByText('The trust layer.')).toBeTruthy();
	});

	it('shows the chapter serial before the eyebrow', () => {
		const { container } = render(SectionHead, { props: { title: 'T', eyebrow: 'The problem', serial: '01' } });
		expect(container.querySelector('.op-eyebrow__serial')?.textContent).toBe('01 /');
	});

	it('omits eyebrow and lead when not provided', () => {
		const { container } = render(SectionHead, { props: { title: 'T' } });
		expect(container.querySelector('.op-eyebrow')).toBeNull();
		expect(container.querySelector('.op-sectionhead__lead')).toBeNull();
	});

	it('applies the align modifier', () => {
		const { container } = render(SectionHead, { props: { title: 'T', align: 'center' } });
		expect(container.querySelector('.op-sectionhead--center')).not.toBeNull();
	});
});

describe('Prose', () => {
	it('renders the prose container', () => {
		const { container } = render(Prose);
		expect(container.querySelector('.op-prose')).not.toBeNull();
	});
});

describe('BrandMark', () => {
	it('renders a labelled link with the wordmark when href is set', () => {
		const { container } = render(BrandMark, { props: { href: '/' } });
		const a = container.querySelector('a.op-brand__link');
		expect(a?.getAttribute('href')).toBe('/');
		expect(a?.getAttribute('aria-label')).toBe('OID4Pay home');
		expect(container.querySelector('.op-brand__wordmark')?.textContent).toBe('OID4Pay');
	});

	it('renders without a link when no href is set', () => {
		const { container } = render(BrandMark);
		expect(container.querySelector('a')).toBeNull();
		expect(container.querySelector('.op-brand')).not.toBeNull();
	});
});
