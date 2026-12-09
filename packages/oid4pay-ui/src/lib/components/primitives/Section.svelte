<!--
	Section: a full-bleed layout band with a centered, max-width inner container.
	The `tone` prop sets the band surface:
	  default  page background + foreground (cream on the marketing grounds)
	  muted    the muted surface (cream, one step deeper)
	  card     the card surface (white)
	  brand    the cobalt band (marketing); needs theme-brand.css
	  deep     a deeper cobalt band
	  strong   the ink-navy band
	  stage    alias of default
	On brand, deep and strong the foreground flips to white and the --mk-* tokens
	switch to their on-band values (see theme-brand.css), so headings, links and
	buttons placed inside read correctly with no extra props.

	`as` controls the wrapper element (default <section>). Set `bleed` false to
	keep the band visually identical but skip the negative-margin assumption
	(the band already spans its own width; bleed is purely semantic here).
-->
<script lang="ts" module>
	export type SectionTone = 'default' | 'muted' | 'card' | 'brand' | 'deep' | 'strong' | 'stage';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		tone?: SectionTone;
		as?: 'section' | 'div' | 'header' | 'footer';
		/** Vertical rhythm of the band. */
		spacing?: 'sm' | 'default' | 'lg' | 'none';
		/** Constrain the inner container to --container-max (default true). */
		contained?: boolean;
		/** Curved edges that cut the neighbouring page colour into a band. */
		edges?: 'none' | 'top' | 'bottom' | 'both';
		class?: string;
		/** Class applied to the inner container element. */
		innerClass?: string;
		children?: Snippet;
		[key: string]: unknown;
	}

	let {
		tone = 'default',
		as = 'section',
		spacing = 'default',
		contained = true,
		edges = 'none',
		class: className = '',
		innerClass = '',
		children,
		...rest
	}: Props = $props();
</script>

<svelte:element
	this={as}
	class={cn(
		'op-section',
		`op-section--${tone}`,
		`op-section--space-${spacing}`,
		(tone === 'brand' || tone === 'deep') && 'op-on-brand',
		tone === 'strong' && 'op-on-ink',
		className
	)}
	{...rest}
>
	{#if edges === 'top' || edges === 'both'}<span class="op-section__curve op-section__curve--top" aria-hidden="true"></span>{/if}
	{#if edges === 'bottom' || edges === 'both'}<span class="op-section__curve op-section__curve--bottom" aria-hidden="true"></span>{/if}
	<div class={cn('op-section__inner', contained && 'op-section__inner--contained', innerClass)}>
		{@render children?.()}
	</div>
</svelte:element>

<style>
	.op-section {
		position: relative;
		width: 100%;
	}

	/* A shallow curve in the neighbouring page colour (--curve, default the
	   stage) cut into the top or bottom of a coloured band. */
	.op-section__curve {
		position: absolute;
		left: 0;
		right: 0;
		z-index: 1;
		height: clamp(2rem, 4vw, 3rem);
		background: hsl(var(--curve, var(--stage, var(--background))));
		pointer-events: none;
	}
	.op-section__curve--top {
		top: -1px;
		clip-path: ellipse(60% 100% at 50% 0%);
	}
	.op-section__curve--bottom {
		bottom: -1px;
		clip-path: ellipse(60% 100% at 50% 100%);
	}

	.op-section__inner {
		width: 100%;
		margin-inline: auto;
		padding-inline: var(--space-4);
	}
	@media (min-width: 640px) {
		.op-section__inner {
			padding-inline: var(--space-6);
		}
	}
	@media (min-width: 1024px) {
		.op-section__inner {
			padding-inline: var(--space-8);
		}
	}
	.op-section__inner--contained {
		max-width: var(--container-max);
	}

	.op-section--space-none {
		padding-block: 0;
	}
	.op-section--space-sm {
		padding-block: var(--space-8);
	}
	.op-section--space-default {
		padding-block: var(--space-16);
	}
	.op-section--space-lg {
		padding-block: var(--space-section);
	}

	.op-section--default {
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
	}
	.op-section--muted {
		background-color: hsl(var(--muted));
		color: hsl(var(--foreground));
	}
	.op-section--card {
		background-color: hsl(var(--card));
		color: hsl(var(--card-foreground));
	}

	/* Colour bands. --band-* ship in @oid4pay/tokens theme-brand.css; the
	   fallbacks keep a band sane if a consumer forgets to import that file. The
	   --mk-* switch to on-band values comes from the op-on-* classes above. */
	.op-section--brand {
		background-color: hsl(var(--band-brand, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	.op-section--deep {
		background-color: hsl(var(--band-deep, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	.op-section--strong {
		background-color: hsl(var(--band-ink, var(--foreground)));
		color: hsl(var(--mk-text-1, var(--background)));
	}
	.op-section--stage {
		background-color: hsl(var(--stage, var(--background)));
		color: hsl(var(--foreground));
	}

	/* Tighter band rhythm on phones so a screen shows content, not padding. */
	@media (max-width: 640px) {
		.op-section--space-default {
			padding-block: var(--space-12);
		}
		.op-section--space-lg {
			padding-block: var(--space-section);
		}
	}
</style>
