<!--
	SiteHeader: a composable top-bar shell. It owns layout, the sticky bar, and
	the accessible mobile drawer plumbing; the consumer supplies the content via
	props/snippets so the library hardcodes no site copy or routes.

	Slots:
	  brand     left-aligned brand mark / wordmark (link is the consumer's job)
	  nav       inline navigation, shown from the `lg` breakpoint up
	  actions   right-aligned controls (e.g. a ThemeToggle, a CTA button)
	  drawer    the mobile drawer body (usually the same nav, vertically); if
	            omitted, `nav` is reused inside the drawer

	A hamburger button appears below `lg`; it opens a focus-trapped NavDrawer
	(bind:open is managed internally). Set `sticky` false for a static header.
	`tone="brand"` paints the bar cobalt with white text so it merges with the
	cobalt hero beneath it; a soft shadow appears after 8px of scroll. SSR-safe
	(no top-level browser API access); without JavaScript the bar is simply
	always flat.
-->
<script lang="ts">
	import NavDrawer from '../a11y/NavDrawer.svelte';
	import type { Snippet } from 'svelte';

	interface Props {
		brand?: Snippet;
		nav?: Snippet;
		actions?: Snippet;
		drawer?: Snippet;
		/** Pinned to the bottom of the mobile drawer (e.g. a theme control that is
		    hidden in the bar at narrow widths). */
		drawerFooter?: Snippet;
		/** Stick to the top of the viewport on scroll. */
		sticky?: boolean;
		/** Bar colour: the page surface, or the cobalt brand band. */
		tone?: 'default' | 'brand';
		/** Accessible label for the primary nav region. */
		navLabel?: string;
		/** Drawer title shown in its header. */
		drawerTitle?: string;
		class?: string;
	}

	let {
		brand,
		nav,
		actions,
		drawer,
		drawerFooter,
		sticky = true,
		tone = 'default',
		navLabel = 'Primary',
		drawerTitle = 'Menu',
		class: className = ''
	}: Props = $props();

	let drawerOpen = $state(false);
	let scrolled = $state(false);

	$effect(() => {
		if (typeof window === 'undefined') return;
		let frame = 0;
		const update = () => {
			frame = 0;
			scrolled = window.scrollY > 8;
		};
		const onScroll = () => {
			if (!frame) frame = requestAnimationFrame(update);
		};
		update();
		window.addEventListener('scroll', onScroll, { passive: true });
		return () => {
			window.removeEventListener('scroll', onScroll);
			if (frame) cancelAnimationFrame(frame);
		};
	});
</script>

<header
	class={`op-header op-header--${tone} ${sticky ? 'op-header--sticky' : ''} ${tone === 'brand' ? 'op-on-brand' : ''} ${className}`}
	data-scrolled={scrolled}
>
	<div class="op-header__inner">
		<div class="op-header__left">
			<button
				type="button"
				class="op-header__menu"
				onclick={() => (drawerOpen = true)}
				aria-expanded={drawerOpen}
				aria-controls="op-site-drawer"
				aria-label="Open navigation menu"
				data-testid="site-nav-trigger"
			>
				<svg
					class="op-header__menu-icon"
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
					aria-hidden="true"
					focusable="false"
				>
					<path d="M3 6h18"></path>
					<path d="M3 12h18"></path>
					<path d="M3 18h18"></path>
				</svg>
			</button>
			{#if brand}
				<div class="op-header__brand">{@render brand()}</div>
			{/if}
		</div>

		{#if nav}
			<nav class="op-header__nav" aria-label={navLabel}>
				{@render nav()}
			</nav>
		{/if}

		{#if actions}
			<div class="op-header__actions">{@render actions()}</div>
		{/if}
	</div>
</header>

<NavDrawer bind:open={drawerOpen} id="op-site-drawer" title={drawerTitle}>
	<nav class="op-header__drawer-nav" aria-label={navLabel}>
		{#if drawer}
			{@render drawer()}
		{:else if nav}
			{@render nav()}
		{/if}
	</nav>
	{#if drawerFooter}
		<div class="op-header__drawer-footer">{@render drawerFooter()}</div>
	{/if}
</NavDrawer>

<style>
	.op-header {
		width: 100%;
		border-bottom: 1px solid hsl(var(--border));
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
	}
	.op-header--sticky {
		position: sticky;
		top: 0;
		z-index: 30;
	}

	/* The brand bar: cobalt, white text, the logo in white and sun-yellow. */
	.op-header--brand {
		border-bottom-color: transparent;
		background-color: hsl(var(--band-brand, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
		--brand-frame: 0 0% 100%;
		--brand-dot: var(--sun-400);
		transition: box-shadow var(--duration) var(--ease-standard);
	}
	.op-header--brand[data-scrolled='true'] {
		box-shadow: 0 10px 30px -18px hsl(var(--cobalt-950) / 0.7);
	}
	.op-header__inner {
		display: flex;
		height: 4.5rem;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-4);
		width: 100%;
		max-width: var(--container-max);
		margin-inline: auto;
		padding-inline: var(--space-4);
	}
	@media (min-width: 640px) {
		.op-header__inner {
			padding-inline: var(--space-6);
		}
	}
	@media (min-width: 1024px) {
		.op-header__inner {
			padding-inline: var(--space-8);
		}
	}

	.op-header__left {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
	}

	.op-header__brand {
		display: flex;
		align-items: center;
		min-width: 0;
	}

	/* Hamburger: shown below lg, hidden from lg up (inline nav takes over). */
	.op-header__menu {
		display: inline-flex;
		height: 2.75rem;
		width: 2.75rem;
		align-items: center;
		justify-content: center;
		border: none;
		border-radius: var(--radius-full);
		background: transparent;
		color: hsl(var(--mk-text-2, var(--muted-foreground)));
		cursor: pointer;
	}
	.op-header__menu:hover {
		background-color: hsl(var(--mk-text-1, var(--foreground)) / 0.1);
		color: hsl(var(--mk-text-1, var(--foreground)));
	}
	.op-header__menu:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}
	.op-header__menu-icon {
		height: 1.25rem;
		width: 1.25rem;
	}
	@media (min-width: 1024px) {
		.op-header__menu {
			display: none;
		}
	}

	/* Inline nav: hidden below lg (the drawer covers it). */
	.op-header__nav {
		display: none;
	}
	@media (min-width: 1024px) {
		.op-header__nav {
			display: flex;
			align-items: center;
			gap: var(--space-6);
		}
	}

	.op-header__actions {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		flex-shrink: 0;
	}

	.op-header__drawer-nav {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}

	/* Pinned controls at the foot of the drawer (e.g. the theme toggle that the
	   bar hides at narrow widths). */
	.op-header__drawer-footer {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		margin-top: var(--space-4);
		padding-top: var(--space-4);
		border-top: 1px solid hsl(var(--border));
		font-size: var(--text-sm);
		color: hsl(var(--muted-foreground));
	}
</style>
