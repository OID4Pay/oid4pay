<!--
	Eyebrow: a small mono, uppercase label that sits above a heading to set
	context ("PROTOCOL" over a section title). The machine voice of the brand:
	the same face as tool names and refusal codes. Pass `serial` for a chapter
	number ("01 /").

	  brand     the accent colour (cobalt on cream)
	  muted     a quiet kicker
	  on-brand  a translucent pill with a sun-yellow dot, for the cobalt hero
	Renders a <p> by default; pass `as="span"` to inline it.
-->
<script lang="ts" module>
	export type EyebrowTone = 'brand' | 'muted' | 'on-brand';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		tone?: EyebrowTone;
		/** Chapter number shown before the label, e.g. "01". */
		serial?: string;
		as?: 'p' | 'span';
		class?: string;
		children?: Snippet;
	}

	let { tone = 'brand', serial = undefined, as = 'p', class: className = '', children }: Props = $props();
</script>

<svelte:element this={as} class={cn('op-eyebrow', `op-eyebrow--${tone}`, className)}>
	{#if serial}<span class="op-eyebrow__serial">{serial} /</span>{/if}
	{@render children?.()}
</svelte:element>

<style>
	.op-eyebrow {
		margin: 0;
		display: inline-flex;
		align-items: center;
		gap: 0.6em;
		font-family: var(--font-mono);
		font-size: var(--text-eyebrow);
		font-weight: var(--weight-medium);
		letter-spacing: 0.08em;
		text-transform: uppercase;
		line-height: 1.3;
	}
	.op-eyebrow__serial {
		color: hsl(var(--mk-text-3, var(--muted-foreground)));
	}
	.op-eyebrow--brand {
		color: hsl(var(--eyebrow, var(--mk-accent, var(--primary))));
	}
	.op-eyebrow--muted {
		color: hsl(var(--mk-text-3, var(--muted-foreground)));
	}
	.op-eyebrow--on-brand {
		padding: 0.5rem 0.85rem;
		border-radius: var(--radius-full);
		background: hsl(0 0% 100% / 0.14);
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	/* The pill is white at 14% over the band, a lighter ground than the band
	   itself: the serial takes the full text colour to clear 4.5:1 on it. */
	.op-eyebrow--on-brand .op-eyebrow__serial {
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	.op-eyebrow--on-brand::before {
		content: '';
		width: 0.5rem;
		height: 0.5rem;
		border-radius: 50%;
		background: hsl(var(--mk-highlight, var(--sun-400)));
	}
</style>
