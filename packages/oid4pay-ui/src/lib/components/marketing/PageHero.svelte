<!--
	PageHero: the subpage hero, the home hero's smaller sibling. A cobalt band
	with an optional eyebrow pill, a display title (optionally two-tone through
	`quiet`), an optional lead and an actions row. An optional `visual` snippet
	sits to the right on wide screens (`wideVisual` gives it the larger column).
	The band ends in the same shallow curve as the home hero.
-->
<script lang="ts" module>
	export type PageHeroTone = 'muted' | 'default';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import Eyebrow from '../primitives/Eyebrow.svelte';
	import type { Snippet } from 'svelte';

	interface Props {
		title: string;
		/** A quieter first line that sets context, shown above the title. */
		quiet?: string;
		eyebrow?: string;
		sub?: string;
		tone?: PageHeroTone;
		class?: string;
		actions?: Snippet;
		visual?: Snippet;
		/** Give the visual the larger column (for a terminal or a wide panel). */
		wideVisual?: boolean;
		[key: string]: unknown;
	}

	let {
		title,
		quiet = undefined,
		eyebrow = undefined,
		sub = undefined,
		tone = 'muted',
		class: className = '',
		actions,
		visual,
		wideVisual = false,
		...rest
	}: Props = $props();
</script>

<section
	class={cn(
		'op-page-hero op-on-brand',
		`op-page-hero--${tone}`,
		visual && 'op-page-hero--split',
		visual && wideVisual && 'op-page-hero--wide-visual',
		className
	)}
	{...rest}
>
	<div class="op-page-hero__inner">
		<div class="op-page-hero__content">
			{#if eyebrow}
				<Eyebrow tone="on-brand">{eyebrow}</Eyebrow>
			{/if}
			<h1>{#if quiet}<span class="op-page-hero__quiet">{quiet}</span>{' '}{/if}<span>{title}</span></h1>
			{#if sub}
				<p class="op-page-hero__sub">{sub}</p>
			{/if}
			{#if actions}
				<div class="op-page-hero__actions">{@render actions()}</div>
			{/if}
		</div>
		{#if visual}
			<div class="op-page-hero__visual">{@render visual()}</div>
		{/if}
	</div>
	<div class="op-page-hero__wave" aria-hidden="true"></div>
</section>

<style>
	.op-page-hero {
		position: relative;
		isolation: isolate;
		overflow: hidden;
		background-color: hsl(var(--band-brand, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	.op-page-hero::before {
		content: '';
		position: absolute;
		inset: 0;
		z-index: -1;
		background:
			radial-gradient(55% 80% at 85% 10%, hsl(0 0% 100% / 0.14), transparent 60%),
			radial-gradient(40% 50% at 6% 100%, hsl(var(--sun-400) / 0.12), transparent 70%);
	}

	.op-page-hero__inner {
		display: grid;
		gap: 3rem;
		max-width: var(--container-max);
		margin: 0 auto;
		padding: clamp(2.5rem, 5vw, 4rem) clamp(1.25rem, 4vw, 2rem) clamp(5rem, 8vw, 7rem);
	}
	@media (min-width: 64rem) {
		.op-page-hero--split .op-page-hero__inner {
			grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
			align-items: center;
			column-gap: clamp(3rem, 5vw, 5rem);
		}
		.op-page-hero--wide-visual .op-page-hero__inner {
			grid-template-columns: minmax(0, 5fr) minmax(0, 7fr);
		}
	}

	.op-page-hero__content {
		display: grid;
		gap: 1.5rem;
		justify-items: start;
		max-width: 50rem;
	}

	h1 {
		margin: 0;
		font-family: var(--font-display);
		font-size: var(--text-h1);
		font-weight: var(--weight-display);
		line-height: var(--leading-display);
		letter-spacing: var(--tracking-h1);
		color: hsl(var(--mk-text-1));
		text-wrap: balance;
	}
	h1 span {
		display: block;
	}
	.op-page-hero__quiet {
		color: hsl(var(--mk-text-3));
	}
	.op-page-hero__sub {
		margin: 0;
		max-width: 38rem;
		font-size: var(--text-lead);
		line-height: 1.5;
		color: hsl(var(--mk-text-2));
		text-wrap: pretty;
	}
	.op-page-hero__actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.75rem 1.1rem;
		padding-top: 0.5rem;
	}
	@media (max-width: 40rem) {
		.op-page-hero__actions {
			flex-direction: column;
			align-items: stretch;
		}
	}

	.op-page-hero__visual {
		position: relative;
		min-width: 0;
		padding-top: 1.75rem;
	}

	.op-page-hero__wave {
		position: absolute;
		left: 0;
		right: 0;
		bottom: -1px;
		height: clamp(2rem, 4vw, 3rem);
		background: hsl(var(--stage, var(--background)));
		clip-path: ellipse(60% 100% at 50% 100%);
	}

	@media (prefers-reduced-motion: no-preference) {
		.op-page-hero__content > :global(*),
		.op-page-hero__visual {
			animation: op-page-hero-rise 640ms var(--ease-out-expo) backwards;
		}
		.op-page-hero__content > :global(*:nth-child(2)) {
			animation-delay: 80ms;
		}
		.op-page-hero__content > :global(*:nth-child(3)) {
			animation-delay: 160ms;
		}
		.op-page-hero__content > :global(*:nth-child(4)) {
			animation-delay: 240ms;
		}
		.op-page-hero__visual {
			animation-delay: 320ms;
		}
	}
	@keyframes op-page-hero-rise {
		from {
			opacity: 0;
			translate: 0 12px;
		}
	}
</style>
