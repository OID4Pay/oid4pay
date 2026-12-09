/**
 * @oid4pay/ui
 *
 * Framework-neutral, Tailwind-free Svelte 5 component library. Every component
 * styles itself with a scoped <style> block driven by @oid4pay/tokens custom
 * properties, so the same components render identically in a plain-CSS site
 * (prerendered) and a Tailwind app (SSR) with no utility-class runtime
 * requirement and no visual drift.
 *
 * Consume the components from the root or from `@oid4pay/ui/components`; the
 * theme controller + toggle from `@oid4pay/ui/theme`; the `cn` helper from
 * `@oid4pay/ui/utils`. The no-flash `theme-init.js` is exported via the
 * package's exports map; import the token CSS from `@oid4pay/tokens`.
 *
 * SSR / prerender safe: no module-level browser-API access. All window /
 * document / localStorage touches are guarded inside effects or event handlers.
 */

// Components (primitives, card, a11y, shell, theme toggle).
export * from './components/index.js';

// Utilities.
export { cn } from './utils/cn.js';

// Theme controller + decision logic (also available at @oid4pay/ui/theme).
export {
	theme,
	ThemeController,
	cycle as cycleTheme,
	resolveMode,
	decideClassChange,
	THEME_STORAGE_KEY,
	DARK_CLASS
} from './stores/theme.svelte.js';
export type { ThemeMode, ResolvedMode } from './stores/theme.svelte.js';
