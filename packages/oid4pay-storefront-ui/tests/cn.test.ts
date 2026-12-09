/**
 * Tests for the cn() Tailwind className combiner. cn is the shared
 * wallet + storefront helper from utils/cn.ts; trivial but exercised
 * inside every Svelte component, so we lock its behaviour here.
 */

import { describe, it, expect } from 'vitest';
import { cn } from '../src/lib/utils/cn.js';

describe('cn', () => {
	it('joins string inputs', () => {
		expect(cn('a', 'b', 'c')).toBe('a b c');
	});

	it('skips falsy values', () => {
		expect(cn('a', false, undefined, null, 'b')).toBe('a b');
	});

	it('merges conflicting tailwind tokens (last wins)', () => {
		// twMerge collapses padding-x classes; the second one wins.
		const out = cn('px-2', 'px-4');
		expect(out).toBe('px-4');
	});

	it('preserves non-conflicting tokens', () => {
		const out = cn('px-2 py-1', 'text-sm');
		expect(out).toContain('px-2');
		expect(out).toContain('py-1');
		expect(out).toContain('text-sm');
	});

	it('accepts arrays and conditional objects (clsx semantics)', () => {
		const out = cn(['a', 'b'], { c: true, d: false }, 'e');
		expect(out).toBe('a b c e');
	});

	it('returns an empty string for no input', () => {
		expect(cn()).toBe('');
	});
});
