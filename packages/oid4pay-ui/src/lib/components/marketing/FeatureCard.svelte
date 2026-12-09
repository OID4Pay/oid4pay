<!--
	FeatureCard: a content card for the marketing surface, unifying the two prior
	hand-rolled shapes: the capability card (mk-card: larger heading, roomier
	padding, optional arrow link) and the icon Q&A card (mk-qa-item: an icon bubble
	and a smaller heading). One `size` prop selects between them; `icon` adds the
	bubble; `href` + `linkLabel` add the arrow link. Self-styled (the marketing cards
	use the xl radius, not the base Card's lg) and tokens only.
-->
<script lang="ts" module>
	export type FeatureCardSize = 'default' | 'lg';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';
	import Icon from './Icon.svelte';

	interface Props {
		title: string;
		body: string;
		size?: FeatureCardSize;
		/** Icon bubble (e.g. an inline <svg>). */
		icon?: Snippet;
		/** Optional arrow link at the foot of the card. */
		href?: string;
		linkLabel?: string;
		class?: string;
		[key: string]: unknown;
	}

	let {
		title,
		body,
		size = 'default',
		icon,
		href = undefined,
		linkLabel = undefined,
		class: className = '',
		...rest
	}: Props = $props();
</script>

<article class={cn('op-feature', `op-feature--${size}`, className)} {...rest}>
	{#if icon}
		<span class="op-feature__icon" aria-hidden="true">{@render icon()}</span>
	{/if}
	<h3 class="op-feature__title">{title}</h3>
	<p class="op-feature__body">{body}</p>
	{#if href}
		<a class="op-feature__link" {href}
			>{linkLabel ?? 'Learn more'}<Icon name="arrow" size={16} class="op-feature__arrow" /></a
		>
	{/if}
</article>

<style>
	.op-feature {
		position: relative;
		display: flex;
		flex-direction: column;
		border-radius: var(--radius-card);
		background-color: hsl(var(--mk-surface, var(--card)));
		color: hsl(var(--mk-text-1, var(--card-foreground)));
		box-shadow: var(--shadow-card);
		transition:
			transform var(--duration) var(--ease-out-expo),
			box-shadow var(--duration) var(--ease-standard);
	}
	.op-feature:hover {
		transform: translateY(-3px);
		box-shadow: var(--shadow-float);
	}
	.op-feature--default {
		padding: var(--space-6);
	}
	.op-feature--lg {
		padding: var(--space-8);
	}

	.op-feature__icon {
		display: inline-flex;
		align-items: center;
		justify-content: center;
		width: var(--size-icon-sm);
		height: var(--size-icon-sm);
		border-radius: 50%;
		color: hsl(var(--mk-accent, var(--primary)));
		background-color: hsl(var(--cobalt-50));
		margin-bottom: var(--space-5);
	}

	.op-feature__title {
		margin: 0 0 var(--space-2);
		font-family: var(--font-display);
		font-weight: var(--weight-bold);
		letter-spacing: var(--tracking-heading);
		line-height: var(--leading-heading);
	}
	.op-feature--default .op-feature__title {
		font-size: var(--text-xl);
	}
	.op-feature--lg .op-feature__title {
		font-size: var(--text-2xl);
		margin-bottom: var(--space-3);
	}

	.op-feature__body {
		margin: 0;
		color: hsl(var(--mk-text-2, var(--muted-foreground)));
		font-size: var(--text-base);
		line-height: 1.55;
		text-wrap: pretty;
	}

	.op-feature__link {
		display: inline-flex;
		align-items: center;
		gap: var(--space-2);
		margin-top: auto;
		padding-top: var(--space-5);
		font-weight: var(--weight-bold);
		font-size: var(--text-sm);
		color: hsl(var(--mk-accent, var(--primary)));
		text-decoration: none;
	}
	.op-feature__link:hover {
		text-decoration: underline;
		text-underline-offset: 0.25em;
	}
	.op-feature__link :global(.op-feature__arrow) {
		transition: transform var(--duration-fast) var(--ease-standard);
	}
	.op-feature__link:hover :global(.op-feature__arrow) {
		transform: translateX(2px);
	}
	.op-feature__link:focus-visible {
		outline: 3px solid hsl(var(--mk-focus, var(--ring)));
		outline-offset: 4px;
		border-radius: var(--radius-sm);
	}

	@media (prefers-reduced-motion: reduce) {
		.op-feature:hover {
			transform: none;
		}
	}
</style>
