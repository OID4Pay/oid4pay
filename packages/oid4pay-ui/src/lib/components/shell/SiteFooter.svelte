<!--
	SiteFooter: a composable footer shell. Layout + bands only; the consumer
	supplies the content via snippets so no site copy or routes are hardcoded.

	Slots:
	  brand    top-left brand block (mark, one-line description)
	  columns  the link columns (the consumer renders its own <nav>/lists)
	  legal    the bottom row (copyright, legal links)

	`tone` selects the band surface (default | muted | brand | strong); on a
	brand/strong band the foreground flips to the band's light text.
	`wordmark` closes the page with the brand name set very large in a deeper
	cobalt, cropped at the baseline. It is a pure decoration (tone on tone, hidden
	from assistive technology) and is drawn from a data attribute through a
	pseudo-element, so it is not text in the document. On the ink band (tone
	strong) the logo uses white and sun-yellow. SSR-safe.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';

	type FooterTone = 'default' | 'muted' | 'brand' | 'strong';

	interface Props {
		brand?: Snippet;
		columns?: Snippet;
		legal?: Snippet;
		tone?: FooterTone;
		/** Large decorative brand name at the very bottom. */
		wordmark?: string;
		class?: string;
	}

	let {
		brand,
		columns,
		legal,
		tone = 'muted',
		wordmark = undefined,
		class: className = ''
	}: Props = $props();
</script>

<footer class={`op-footer op-footer--${tone} ${tone === 'strong' || tone === 'brand' ? 'op-on-ink' : ''} ${className}`}>
	<div class="op-footer__inner">
		<div class="op-footer__top">
			{#if brand}
				<div class="op-footer__brand">{@render brand()}</div>
			{/if}
			{#if columns}
				<div class="op-footer__columns">{@render columns()}</div>
			{/if}
		</div>
		{#if legal}
			<div class="op-footer__legal">{@render legal()}</div>
		{/if}
	</div>
	{#if wordmark}
		<div class="op-footer__wordmark" aria-hidden="true" data-wordmark={wordmark}></div>
	{/if}
</footer>

<style>
	.op-footer {
		width: 100%;
		border-top: 1px solid hsl(var(--border));
	}

	.op-footer__inner {
		width: 100%;
		max-width: var(--container-max);
		margin-inline: auto;
		padding-block: var(--space-12);
		padding-inline: var(--space-4);
	}
	@media (min-width: 640px) {
		.op-footer__inner {
			padding-inline: var(--space-6);
		}
	}
	@media (min-width: 1024px) {
		.op-footer__inner {
			padding-inline: var(--space-8);
		}
	}

	.op-footer__top {
		display: flex;
		flex-direction: column;
		gap: var(--space-8);
	}
	@media (min-width: 768px) {
		.op-footer__top {
			flex-direction: row;
			justify-content: space-between;
		}
	}

	.op-footer__brand {
		max-width: 22rem;
	}

	.op-footer__columns {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-12);
	}

	.op-footer__legal {
		margin-top: var(--space-8);
		padding-top: var(--space-6);
		border-top: 1px solid hsl(var(--border));
		font-size: var(--text-sm);
		color: hsl(var(--muted-foreground));
	}

	.op-footer--default {
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
	}
	.op-footer--muted {
		background-color: hsl(var(--muted));
		color: hsl(var(--foreground));
	}
	.op-footer--brand {
		background-color: hsl(var(--band-brand, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
		--brand-frame: 0 0% 100%;
		--brand-dot: var(--sun-400);
	}
	.op-footer--strong {
		background-color: hsl(var(--band-ink, var(--foreground)));
		color: hsl(var(--mk-text-1, var(--background)));
		--brand-frame: 0 0% 100%;
		--brand-dot: var(--sun-400);
	}
	/* On a coloured band the dividers follow the band's own line colour. */
	.op-footer--brand,
	.op-footer--strong {
		border-top: 0;
	}
	.op-footer--brand .op-footer__legal,
	.op-footer--strong .op-footer__legal {
		border-top-color: hsl(var(--mk-line, var(--border)));
		color: hsl(var(--mk-text-3, var(--muted-foreground)));
	}

	.op-footer {
		overflow: hidden;
	}
	.op-footer__wordmark {
		max-width: var(--container-max);
		margin: 0 auto -0.22em;
		padding-inline: clamp(1rem, 3vw, 2rem);
		font-family: var(--font-display);
		font-size: clamp(5rem, 19vw, 17rem);
		font-weight: var(--weight-display);
		line-height: 0.9;
		letter-spacing: -0.05em;
		white-space: nowrap;
		user-select: none;
		color: hsl(var(--cobalt-900));
	}
	.op-footer__wordmark::before {
		content: attr(data-wordmark);
	}
</style>
