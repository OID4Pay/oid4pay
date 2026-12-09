import { describe, it, expect } from 'vitest';
import {
	cycle,
	parseDefaultMode,
	resolveMode,
	decideClassChange,
	THEME_STORAGE_KEY,
	DARK_CLASS
} from '../src/lib/stores/theme.svelte.js';

describe('theme decision logic', () => {
	it('cycles light -> dark -> system -> light', () => {
		expect(cycle('light')).toBe('dark');
		expect(cycle('dark')).toBe('system');
		expect(cycle('system')).toBe('light');
	});

	it('cycle is total for unknown values', () => {
		// @ts-expect-error testing the fallthrough for a non-member value
		expect(cycle('bogus')).toBe('light');
	});

	it('resolves explicit modes without consulting the OS preference', () => {
		expect(resolveMode('light', true)).toBe('light');
		expect(resolveMode('dark', false)).toBe('dark');
	});

	it('resolves system against the OS preference', () => {
		expect(resolveMode('system', true)).toBe('dark');
		expect(resolveMode('system', false)).toBe('light');
	});

	it('maps a resolved mode to the dark-class decision', () => {
		expect(decideClassChange('dark')).toEqual({ addDark: true, colorScheme: 'dark' });
		expect(decideClassChange('light')).toEqual({ addDark: false, colorScheme: 'light' });
	});

	it('pins the storage key and class to the no-flash init contract', () => {
		expect(THEME_STORAGE_KEY).toBe('mode-watcher-mode');
		expect(DARK_CLASS).toBe('dark');
	});
});

describe('default mode', () => {
	it('uses an explicit light or dark default', () => {
		expect(parseDefaultMode('dark')).toBe('dark');
		expect(parseDefaultMode('light')).toBe('light');
	});

	it('falls back to system for anything else', () => {
		expect(parseDefaultMode(null)).toBe('system');
		expect(parseDefaultMode(undefined)).toBe('system');
		expect(parseDefaultMode('system')).toBe('system');
		expect(parseDefaultMode('purple')).toBe('system');
	});
});
