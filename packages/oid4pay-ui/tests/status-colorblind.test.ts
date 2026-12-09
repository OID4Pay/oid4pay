import { describe, it, expect } from 'vitest';
import { STATUS_ICON_PATHS } from '../src/lib/components/primitives/StatusBanner.svelte';

// The colorblind contract: every status variant carries a distinct, non-empty
// icon glyph so state is conveyed by icon + text (not hue alone). If a variant
// loses its glyph the redundant-encoding guarantee is broken.
describe('status icon mapping (colorblind redundancy)', () => {
	const variants = ['success', 'warning', 'info', 'destructive', 'neutral'] as const;

	it('defines a glyph for every variant', () => {
		for (const v of variants) {
			expect(STATUS_ICON_PATHS[v], `missing glyph for ${v}`).toBeTruthy();
			expect(typeof STATUS_ICON_PATHS[v]).toBe('string');
		}
	});

	it('gives each variant a distinct glyph (no two share a path)', () => {
		const paths = variants.map((v) => STATUS_ICON_PATHS[v]);
		expect(new Set(paths).size).toBe(paths.length);
	});
});
