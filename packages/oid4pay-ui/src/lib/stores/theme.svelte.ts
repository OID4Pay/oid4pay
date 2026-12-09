/**
 * Self-contained theme controller (light / dark / system).
 *
 * Class-based: it toggles a `dark` class on <html> and sets color-scheme. The
 * class application runs in a page-lifetime `$effect` (started once via
 * `$effect.root`) so a toggle (or an OS change while in `system`) always
 * re-applies, independent of which component stays mounted in a long-lived
 * SPA. The persisted localStorage key and the class match the no-flash init
 * script (theme-init.js) consumers add to <head>, so first paint and later
 * toggles stay consistent.
 *
 * SSR / prerender safe: every browser-API touch is guarded behind `isBrowser`
 * or deferred into the constructor's runtime path, so importing this module on
 * the server (prerendering and SSR) does not throw and
 * does not read `document` / `localStorage` at module top level.
 *
 * Pure decision logic (`cycle`, `resolveMode`, `decideClassChange`) is exported
 * separately so it is unit-testable without DOM or effect timing.
 */

export type ThemeMode = 'light' | 'dark' | 'system';
export type ResolvedMode = 'light' | 'dark';

/** localStorage key. Kept identical to the no-flash init script. */
export const THEME_STORAGE_KEY = 'mode-watcher-mode';

/** The class strategy `@oid4pay/tokens` dark-class.css keys off. */
export const DARK_CLASS = 'dark';

const MODE_ORDER: ThemeMode[] = ['light', 'dark', 'system'];

const isBrowser = typeof document !== 'undefined';

/** Advance light -> dark -> system -> light (the toggle cycle order). */
export function cycle(current: ThemeMode, order: ThemeMode[] = MODE_ORDER): ThemeMode {
	const index = order.indexOf(current);
	// Unknown values fall through to the first entry so the cycle is total.
	const nextIndex = (index + 1) % order.length;
	return order[nextIndex];
}

/**
 * Resolve a `mode` to a concrete light/dark value. `system` consults the
 * supplied OS preference (true === prefers dark).
 */
export function resolveMode(mode: ThemeMode, systemPrefersDark: boolean): ResolvedMode {
	if (mode === 'light') return 'light';
	if (mode === 'dark') return 'dark';
	return systemPrefersDark ? 'dark' : 'light';
}

/**
 * Decide the DOM mutation for a resolved mode. Returned as data (not applied)
 * so the decision is testable in isolation. `addDark === true` means the
 * `dark` class must be present.
 */
export function decideClassChange(resolved: ResolvedMode): {
	addDark: boolean;
	colorScheme: ResolvedMode;
} {
	return { addDark: resolved === 'dark', colorScheme: resolved };
}

/**
 * The mode used when the visitor has not chosen one: the value of
 * `<html data-theme-default>` when it is `light` or `dark`, otherwise `system`.
 * Pure, so it is testable without a DOM.
 */
export function parseDefaultMode(attr: string | null | undefined): ThemeMode {
	return attr === 'light' || attr === 'dark' ? attr : 'system';
}

function readStoredMode(): ThemeMode {
	if (!isBrowser) return 'system';
	try {
		const raw = localStorage.getItem(THEME_STORAGE_KEY);
		if (raw === 'light' || raw === 'dark' || raw === 'system') return raw;
	} catch {
		// localStorage can throw (privacy mode / disabled storage); fall back.
	}
	return parseDefaultMode(document.documentElement.getAttribute('data-theme-default'));
}

function persistMode(mode: ThemeMode): void {
	if (!isBrowser) return;
	try {
		localStorage.setItem(THEME_STORAGE_KEY, mode);
	} catch {
		// Best effort; a failed persist must not break theme switching.
	}
}

function applyResolved(resolved: ResolvedMode): void {
	if (!isBrowser) return;
	const { addDark, colorScheme } = decideClassChange(resolved);
	const root = document.documentElement;
	root.classList.toggle(DARK_CLASS, addDark);
	root.style.colorScheme = colorScheme;
}

/**
 * Reactive theme controller. A single instance is exported as `theme`.
 *
 * `mode` is the persisted user choice; `resolved` derives the concrete
 * light/dark value (reactive to the OS preference when `mode === 'system'`).
 * The class application runs in a page-lifetime `$effect` so the toggle always
 * re-applies, regardless of component mount churn.
 */
export class ThemeController {
	#mode = $state<ThemeMode>('system');
	#systemPrefersDark = $state(false);

	constructor() {
		this.#mode = readStoredMode();

		if (!isBrowser) return;

		// `matchMedia` is absent in some old engines and in the jsdom test
		// environment; degrade to "prefers light" rather than throwing.
		const mql =
			typeof window !== 'undefined' && typeof window.matchMedia === 'function'
				? window.matchMedia('(prefers-color-scheme: dark)')
				: null;
		if (mql) {
			this.#systemPrefersDark = mql.matches;
			mql.addEventListener('change', (event) => {
				this.#systemPrefersDark = event.matches;
			});
		}

		// Page-lifetime scope: keeps the class-application effect alive
		// independent of any component, so a toggle (or an OS change while in
		// `system`) always re-applies. Intentionally never torn down; this is a
		// singleton that lives as long as the document.
		$effect.root(() => {
			$effect(() => {
				applyResolved(this.resolved);
			});
		});
	}

	get mode(): ThemeMode {
		return this.#mode;
	}

	/** Concrete light/dark value after resolving `system`. */
	get resolved(): ResolvedMode {
		return resolveMode(this.#mode, this.#systemPrefersDark);
	}

	/** Set + persist the user's mode. */
	setMode(mode: ThemeMode): void {
		this.#mode = mode;
		persistMode(mode);
	}

	/** Advance to the next mode in the cycle and persist. */
	cycle(): void {
		this.setMode(cycle(this.#mode));
	}
}

export const theme = new ThemeController();
