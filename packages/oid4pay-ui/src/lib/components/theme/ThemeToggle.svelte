<!--
	ThemeToggle: a single button that cycles light -> dark -> system, driven by
	the shared theme controller. The glyph and label reflect the current mode;
	the label is hidden on narrow viewports. Tailwind-free: a bordered pill with
	accent hover, icon + label.

	The controller is a singleton imported for its side effect, so dropping this
	component into a layout boots the page-lifetime class-application effect.
-->
<script lang="ts">
	import { theme, type ThemeMode } from '$lib/stores/theme.svelte.js';

	const modes: { value: ThemeMode; label: string; path: string }[] = [
		{
			value: 'light',
			label: 'Light',
			// Sun glyph
			path: 'M12 2v2 M12 20v2 M4.93 4.93l1.41 1.41 M17.66 17.66l1.41 1.41 M2 12h2 M20 12h2 M4.93 19.07l1.41-1.41 M17.66 6.34l1.41-1.41 M12 6a6 6 0 1 0 0 12 6 6 0 0 0 0-12z'
		},
		{
			value: 'dark',
			label: 'Dark',
			// Moon glyph
			path: 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z'
		},
		{
			value: 'system',
			label: 'System',
			// Monitor glyph
			path: 'M3 4h18v12H3z M8 20h8 M12 16v4'
		}
	];

	let currentMode = $derived(modes.find((m) => m.value === theme.mode) ?? modes[2]);
</script>

<button
	type="button"
	onclick={() => theme.cycle()}
	data-testid="theme-toggle"
	class="op-theme-toggle"
	title={`Toggle theme (${currentMode.label})`}
	aria-label="Toggle theme"
>
	<svg
		class="op-theme-toggle__icon"
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		stroke-width="2"
		stroke-linecap="round"
		stroke-linejoin="round"
		aria-hidden="true"
	>
		<path d={currentMode.path}></path>
	</svg>
	<span class="op-theme-toggle__label">
		<span class="op-theme-toggle__label-text">{currentMode.label}</span>
	</span>
</button>
<span class="op-sr-only" aria-live="polite">Theme: {currentMode.label}</span>

<style>
	.op-theme-toggle {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border: 1px solid hsl(var(--border));
		border-radius: var(--radius-lg);
		background: transparent;
		color: hsl(var(--foreground));
		font-family: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		cursor: pointer;
		transition:
			background-color var(--duration-fast) var(--ease-standard),
			color var(--duration-fast) var(--ease-standard);
	}
	.op-theme-toggle:hover {
		background-color: hsl(var(--accent));
		color: hsl(var(--accent-foreground));
	}
	.op-theme-toggle:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}

	.op-theme-toggle__icon {
		height: 1rem;
		width: 1rem;
	}

	/* Label hidden below 640px as with `hidden sm:inline`. Above that
	   it reserves the width of the widest mode name ("System") via an overlaid
	   sizer, so cycling the label (and the SSR "System" default resolving to the
	   persisted mode on hydration) never changes the button width and reflows the
	   header. The visible text and the hidden sizer share one grid cell. */
	.op-theme-toggle__label {
		display: none;
	}
	@media (min-width: 640px) {
		.op-theme-toggle__label {
			display: inline-grid;
			grid-template-areas: 'label';
		}
	}
	.op-theme-toggle__label-text {
		grid-area: label;
		text-align: center;
	}
	.op-theme-toggle__label::after {
		grid-area: label;
		content: 'System';
		height: 0;
		visibility: hidden;
		pointer-events: none;
	}

	/* Visually hidden but kept in the a11y tree, so the polite live region can
	   announce the new mode after each cycle (a focused button's name change is
	   not reliably re-announced). */
	.op-sr-only {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}
</style>
