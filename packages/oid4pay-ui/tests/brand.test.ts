import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import Marker from '../src/lib/components/marketing/Marker.svelte';
import Sticker from '../src/lib/components/marketing/Sticker.svelte';
import Photo from '../src/lib/components/marketing/Photo.svelte';
import ApprovalCard from '../src/lib/components/marketing/ApprovalCard.svelte';
import StepGrid from '../src/lib/components/marketing/StepGrid.svelte';
import Section from '../src/lib/components/primitives/Section.svelte';
import Button from '../src/lib/components/primitives/Button.svelte';
import SiteHeader from '../src/lib/components/shell/SiteHeader.svelte';
import SiteFooter from '../src/lib/components/shell/SiteFooter.svelte';

afterEach(cleanup);

const text = (value: string) => createRawSnippet(() => ({ render: () => `<span>${value}</span>` }));

describe('Marker', () => {
	it('keeps the word readable inside a mark element', () => {
		const { container } = render(Marker, { props: { children: text('human') } });
		expect(container.querySelector('mark.op-marker')?.textContent).toBe('human');
	});
});

describe('Sticker', () => {
	it('carries its meaning in words, tilts by the given angle and can show an icon', () => {
		const { container, getByText } = render(Sticker, {
			props: { tone: 'sun', rotate: -4, icon: 'check', children: text('Accepted') }
		});
		expect(getByText('Accepted')).toBeTruthy();
		expect(container.querySelector('.op-sticker--sun')).not.toBeNull();
		expect(container.querySelector('.op-sticker')?.getAttribute('style')).toContain('--rot: -4deg');
		expect(container.querySelector('svg')).not.toBeNull();
	});
});

describe('Photo', () => {
	const base = { id: 'kitchen-phone', alt: 'A woman reads a request', widths: [480, 800, 896], width: 896, height: 1200 };

	it('builds a srcset from the real file names and sets intrinsic size', () => {
		const { container } = render(Photo, { props: base });
		const img = container.querySelector('img');
		expect(img?.getAttribute('srcset')).toBe(
			'/photos/kitchen-phone-480.webp 480w, /photos/kitchen-phone-800.webp 800w, /photos/kitchen-phone-896.webp 896w'
		);
		expect(img?.getAttribute('src')).toBe('/photos/kitchen-phone-800.webp');
		expect(img?.getAttribute('width')).toBe('896');
		expect(img?.getAttribute('height')).toBe('1200');
		expect(img?.getAttribute('alt')).toBe('A woman reads a request');
	});

	it('loads lazily unless it is the one above-the-fold photo', () => {
		const a = render(Photo, { props: base });
		expect(a.container.querySelector('img')?.getAttribute('loading')).toBe('lazy');
		cleanup();
		const b = render(Photo, { props: { ...base, eager: true } });
		expect(b.container.querySelector('img')?.getAttribute('loading')).toBe('eager');
		expect(b.container.querySelector('img')?.getAttribute('fetchpriority')).toBe('high');
	});

	it('applies the shape and keeps the original aspect unless told otherwise', () => {
		const a = render(Photo, { props: { ...base, shape: 'arch' } });
		expect(a.container.querySelector('.op-photo--arch')).not.toBeNull();
		expect(a.container.querySelector('.op-photo')?.getAttribute('style')).toContain('896 / 1200');
		cleanup();
		const b = render(Photo, { props: { ...base, aspect: '4 / 5' } });
		expect(b.container.querySelector('.op-photo')?.getAttribute('style')).toContain('4 / 5');
	});
});

describe('ApprovalCard', () => {
	it('is an illustration: hidden from assistive technology, with the limit and the shop', () => {
		const { container } = render(ApprovalCard);
		const card = container.querySelector('.op-ac');
		expect(card?.getAttribute('aria-hidden')).toBe('true');
		expect(card?.textContent).toContain('EUR 50.00');
		expect(card?.textContent).toContain('shop.example');
		expect(card?.textContent).toContain('Approve');
	});

	it('shows the approval line once approved', () => {
		const { container } = render(ApprovalCard, { props: { state: 'approved' } });
		expect(container.querySelector('.op-ac__done')?.textContent).toContain('second factor');
		expect(container.querySelector('.op-ac__row')).toBeNull();
	});
});

describe('StepGrid', () => {
	const cells = [
		{ title: 'A human approves', body: 'b1', tone: 'photo' as const, photo: { id: 'man-desk', alt: 'A man', widths: [480], width: 480, height: 320 } },
		{ title: 'OID4Pay signs a mandate', body: 'b2', tone: 'sun' as const },
		{ title: 'The agent presents it', body: 'b3', tone: 'brand' as const },
		{ title: 'The merchant checks it', body: 'b4', tone: 'photo' as const, photo: { id: 'bookshop-owner', alt: 'A bookseller', widths: [480], width: 480, height: 320 } }
	];

	it('renders four numbered cells as an ordered list with a heading each', () => {
		const { container } = render(StepGrid, { props: { cells } });
		expect(container.querySelector('ol')).not.toBeNull();
		expect(container.querySelectorAll('li').length).toBe(4);
		expect(container.querySelectorAll('h3').length).toBe(4);
		expect([...container.querySelectorAll('.op-steps__n')].map((n) => n.textContent)).toEqual(['1', '2', '3', '4']);
	});

	it('puts photo cells on the white-text ground with a scrim, and keeps the numeral decorative', () => {
		const { container } = render(StepGrid, { props: { cells } });
		const photos = container.querySelectorAll('.op-steps__cell--photo');
		expect(photos.length).toBe(2);
		photos.forEach((p) => {
			expect(p.classList.contains('op-on-brand')).toBe(true);
			expect(p.querySelector('.op-steps__scrim')?.getAttribute('aria-hidden')).toBe('true');
			expect(p.querySelector('img')).not.toBeNull();
		});
		container.querySelectorAll('.op-steps__n').forEach((n) => expect(n.getAttribute('aria-hidden')).toBe('true'));
	});

	it('hides the product visuals of colour cells from assistive technology', () => {
		const visual = createRawSnippet<[number]>((i) => ({ render: () => `<span>visual ${i()}</span>` }));
		const { container } = render(StepGrid, { props: { cells, visual } });
		const visuals = container.querySelectorAll('.op-steps__visual');
		expect(visuals.length).toBe(2);
		visuals.forEach((v) => expect(v.getAttribute('aria-hidden')).toBe('true'));
	});
});

describe('Section', () => {
	it('puts the cobalt bands on their on-band ground and the ink band on the ink ground', () => {
		const a = render(Section, { props: { tone: 'brand' } });
		expect(a.container.querySelector('.op-on-brand')).not.toBeNull();
		cleanup();
		const b = render(Section, { props: { tone: 'deep' } });
		expect(b.container.querySelector('.op-section--deep.op-on-brand')).not.toBeNull();
		cleanup();
		const c = render(Section, { props: { tone: 'strong' } });
		expect(c.container.querySelector('.op-section--strong.op-on-ink')).not.toBeNull();
		cleanup();
		const d = render(Section, { props: { tone: 'default' } });
		expect(d.container.querySelector('.op-on-brand, .op-on-ink')).toBeNull();
	});

	it('draws curved edges only when asked, and hides them from assistive technology', () => {
		const a = render(Section, { props: { tone: 'deep' } });
		expect(a.container.querySelector('.op-section__curve')).toBeNull();
		cleanup();
		const b = render(Section, { props: { tone: 'deep', edges: 'both' } });
		const curves = b.container.querySelectorAll('.op-section__curve');
		expect(curves.length).toBe(2);
		curves.forEach((c) => expect(c.getAttribute('aria-hidden')).toBe('true'));
	});
});

describe('Button', () => {
	it('renders a link or a button and uses the pill variants', () => {
		const a = render(Button, { props: { href: '/x', variant: 'secondary', size: 'lg' } });
		expect(a.container.querySelector('a.op-btn--secondary.op-btn--lg')?.getAttribute('href')).toBe('/x');
		cleanup();
		const b = render(Button, { props: {} });
		expect(b.container.querySelector('button.op-btn--primary')).not.toBeNull();
	});
});

describe('SiteHeader', () => {
	it('paints the brand bar cobalt on its on-brand ground', () => {
		const { container } = render(SiteHeader, { props: { tone: 'brand' } });
		const header = container.querySelector('header');
		expect(header?.classList.contains('op-header--brand')).toBe(true);
		expect(header?.classList.contains('op-on-brand')).toBe(true);
	});

	it('keeps the page-surface bar by default', () => {
		const { container } = render(SiteHeader);
		expect(container.querySelector('header.op-header--default')).not.toBeNull();
		expect(container.querySelector('.op-on-brand')).toBeNull();
	});
});

describe('SiteFooter', () => {
	it('can close the page with a decorative wordmark that assistive technology skips', () => {
		const { container } = render(SiteFooter, { props: { tone: 'strong', wordmark: 'OID4Pay' } });
		const mark = container.querySelector('.op-footer__wordmark');
		// Drawn from a data attribute through a pseudo-element: not text in the document.
		expect(mark?.getAttribute('data-wordmark')).toBe('OID4Pay');
		expect(mark?.textContent).toBe('');
		expect(mark?.getAttribute('aria-hidden')).toBe('true');
		expect(container.querySelector('footer.op-on-ink')).not.toBeNull();
	});
});
