import { describe, it, expect, afterEach } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import Button from '../src/lib/components/primitives/Button.svelte';
import Code from '../src/lib/components/primitives/Code.svelte';
import Table from '../src/lib/components/primitives/Table.svelte';

afterEach(cleanup);

describe('Button', () => {
	it('renders a <button> by default', () => {
		const { container } = render(Button, { props: { type: 'button' } });
		expect(container.querySelector('button.op-btn')).not.toBeNull();
		expect(container.querySelector('a')).toBeNull();
	});

	it('renders an <a> when href is set', () => {
		const { container } = render(Button, { props: { href: '/x' } });
		const a = container.querySelector('a.op-btn');
		expect(a).not.toBeNull();
		expect(a?.getAttribute('href')).toBe('/x');
	});

	it('maps the primary/default aliases to the same style class', () => {
		const { container: c1 } = render(Button, { props: { variant: 'primary' } });
		const { container: c2 } = render(Button, { props: { variant: 'default' } });
		expect(c1.querySelector('.op-btn--primary')).not.toBeNull();
		expect(c2.querySelector('.op-btn--primary')).not.toBeNull();
	});
});

describe('Code', () => {
	it('renders the source verbatim as text (braces/angles are inert)', () => {
		const src = '{ "a": 1, "b": "<x>" }';
		const { container } = render(Code, { props: { src, lang: 'json' } });
		const code = container.querySelector('pre code');
		expect(code).not.toBeNull();
		// Text content is the exact string; no markup was parsed from it.
		expect(code?.textContent).toBe(src);
		expect(container.querySelector('.op-code')?.getAttribute('data-lang')).toBe('json');
		// The literal "<x>" did not create an <x> element.
		expect(container.querySelector('x')).toBeNull();
	});
});

describe('Table', () => {
	it('renders a caption, scope=col headers and a scope=row header cell', () => {
		const { container, getByText } = render(Table, {
			props: {
				caption: 'Recent payments',
				columns: [
					{ key: 'id', label: 'ID' },
					{ key: 'amount', label: 'Amount', align: 'end' }
				],
				rows: [{ id: 'pay_1', amount: '4.99' }],
				rowHeaderKey: 'id'
			}
		});
		expect(container.querySelector('caption')?.textContent?.trim()).toBe('Recent payments');
		const colHeaders = container.querySelectorAll('th[scope="col"]');
		expect(colHeaders.length).toBe(2);
		const rowHeader = container.querySelector('th[scope="row"]');
		expect(rowHeader).not.toBeNull();
		expect(getByText('pay_1')).toBeTruthy();
	});
});
