<!--
	Button: a token-styled action affordance. Renders an <a> when `href` is set,
	otherwise a <button>. Tailwind-free.

	Variants:
	  primary   (alias: default)   the accent fill: cobalt on cream, sun on a cobalt band
	  secondary (alias: outline)   a 2px outline in the band's text colour
	  ghost                        no border/fill, accent on hover
	  destructive                  solid error fill
	  link                         text with an arrow that slides on hover
	Sizes: sm | default | lg (lg is 52px, the marketing call to action). Pill radius.
-->
<script lang="ts" module>
	export type ButtonVariant =
		| 'primary'
		| 'default'
		| 'secondary'
		| 'outline'
		| 'ghost'
		| 'destructive'
		| 'link';
	export type ButtonSize = 'sm' | 'default' | 'lg';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';
	import Icon from '../marketing/Icon.svelte';

	interface Props {
		class?: string;
		variant?: ButtonVariant;
		size?: ButtonSize;
		href?: string;
		type?: 'button' | 'submit' | 'reset';
		disabled?: boolean;
		onclick?: (event: MouseEvent) => void;
		children?: Snippet;
		// Catch-all for a11y + form attributes (form, name, value, aria-*, etc.)
		[key: string]: unknown;
	}

	let {
		class: className = undefined,
		variant = 'primary',
		size = 'default',
		href = undefined,
		type = 'button',
		disabled = false,
		onclick = undefined,
		children,
		...rest
	}: Props = $props();

	// Map the variant aliases to a single canonical style class. `primary` and
	// `default` are the same solid fill; `secondary` and `outline` are the same
	// bordered style. Both vocabularies are accepted.
	let variantClass = $derived(
		variant === 'default'
			? 'primary'
			: variant === 'outline'
				? 'secondary'
				: variant
	);

	// When a link is disabled it must be fully inert. Strip consumer-supplied
	// event handlers from the spread so a disabled <a> cannot still fire
	// on*-routed handlers (the native <button disabled> needs no such guard).
	let safeRest = $derived(
		disabled
			? Object.fromEntries(Object.entries(rest).filter(([k]) => !/^on[a-z]/i.test(k)))
			: rest
	);
</script>

{#if href}
	<a
		{...safeRest}
		href={disabled ? undefined : href}
		class={cn('op-btn', `op-btn--${variantClass}`, `op-btn--${size}`, className)}
		aria-disabled={disabled ? 'true' : undefined}
		tabindex={disabled ? -1 : undefined}
		onclick={disabled ? undefined : onclick}
	>
		{@render children?.()}
		{#if variantClass === 'link'}<Icon name="arrow" size={18} class="op-btn__arrow" />{/if}
	</a>
{:else}
	<button
		{type}
		{disabled}
		{onclick}
		class={cn('op-btn', `op-btn--${variantClass}`, `op-btn--${size}`, className)}
		{...rest}
	>
		{@render children?.()}
		{#if variantClass === 'link'}<Icon name="arrow" size={18} class="op-btn__arrow" />{/if}
	</button>
{/if}

<style>
	.op-btn {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
		white-space: nowrap;
		border: 2px solid transparent;
		border-radius: var(--radius-control);
		font-family: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-bold);
		line-height: 1;
		text-decoration: none;
		cursor: pointer;
		transition:
			background-color var(--duration-fast) var(--ease-standard),
			color var(--duration-fast) var(--ease-standard),
			border-color var(--duration-fast) var(--ease-standard),
			filter var(--duration-fast) var(--ease-standard),
			transform var(--duration) var(--ease-out-expo);
	}

	.op-btn:focus-visible {
		outline: 3px solid hsl(var(--mk-focus, var(--ring)));
		outline-offset: 3px;
	}

	.op-btn:disabled,
	.op-btn[aria-disabled='true'] {
		pointer-events: none;
		opacity: 0.5;
	}

	.op-btn--default {
		height: var(--size-control);
		padding: 0 var(--space-5);
	}
	.op-btn--sm {
		height: var(--size-control-sm);
		padding: 0 var(--space-4);
	}
	.op-btn--lg {
		height: var(--size-control-lg);
		padding: 0 var(--space-8);
		font-size: var(--text-base);
	}

	/* primary: the accent fill (cobalt on cream, sun-yellow on a cobalt band).
	   Hover lifts 1px; press settles. */
	.op-btn--primary {
		background-color: hsl(var(--mk-accent, var(--primary)));
		color: hsl(var(--mk-accent-fg, var(--primary-foreground)));
	}
	.op-btn--primary:hover {
		filter: brightness(1.08);
		transform: translateY(-2px);
	}
	.op-btn--primary:active {
		filter: none;
		transform: scale(0.98);
	}

	/* secondary: a 2px outline in the band's text colour. */
	.op-btn--secondary {
		border-color: hsl(var(--mk-text-1, var(--foreground)) / 0.55);
		background-color: transparent;
		color: hsl(var(--mk-text-1, var(--foreground)));
	}
	.op-btn--secondary:hover {
		background-color: hsl(var(--mk-text-1, var(--foreground)) / 0.08);
		border-color: hsl(var(--mk-text-1, var(--foreground)));
	}

	.op-btn--ghost {
		background-color: transparent;
		color: hsl(var(--foreground));
	}
	.op-btn--ghost:hover {
		background-color: hsl(var(--accent));
		color: hsl(var(--accent-foreground));
	}

	.op-btn--destructive {
		background-color: hsl(var(--destructive));
		color: hsl(var(--destructive-foreground));
	}
	.op-btn--destructive:hover {
		filter: brightness(1.08);
	}

	/* link: text only, the arrow slides 2px on hover. */
	.op-btn--link {
		padding-inline: var(--space-1);
		background: none;
		color: hsl(var(--mk-text-1, var(--foreground)));
	}
	.op-btn--link:hover {
		text-decoration: underline;
		text-underline-offset: 0.3em;
	}
	.op-btn--link :global(.op-btn__arrow) {
		transition: transform var(--duration-fast) var(--ease-standard);
	}
	.op-btn--link:hover :global(.op-btn__arrow) {
		transform: translateX(2px);
	}

	@media (prefers-reduced-motion: reduce) {
		.op-btn--primary:hover {
			transform: none;
		}
	}
</style>
