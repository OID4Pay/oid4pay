export { default as ThemeToggle } from './ThemeToggle.svelte';

// The controller singleton + its pure decision logic and constants, re-exported
// so consumers can read/set the theme without reaching into the store path.
export {
	theme,
	ThemeController,
	cycle,
	resolveMode,
	decideClassChange,
	THEME_STORAGE_KEY,
	DARK_CLASS
} from '../../stores/theme.svelte.js';
export type { ThemeMode, ResolvedMode } from '../../stores/theme.svelte.js';
