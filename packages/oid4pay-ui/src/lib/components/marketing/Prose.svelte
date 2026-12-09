<!--
	Prose: the one long-form text container (legal pages and any document copy). It
	constrains width to --measure-prose and styles the descendant headings,
	paragraphs, lists, and links so a page writes plain HTML inside it. Replaces the
	duplicated .mk-prose (legal) and .op-prose (trust) blocks. Descendant rules use
	:global because the content is passed in as children (owned by the parent scope).
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		class?: string;
		children?: Snippet;
		[key: string]: unknown;
	}

	let { class: className = '', children, ...rest }: Props = $props();
</script>

<div class={cn('op-prose', className)} {...rest}>
	{@render children?.()}
</div>

<style>
	.op-prose {
		max-width: var(--measure-prose);
		margin-inline: auto;
	}
	.op-prose :global(h1) {
		margin: 0 0 var(--space-4);
		font-family: var(--font-display);
		font-weight: var(--weight-semibold);
		font-size: var(--text-h1);
		letter-spacing: var(--tracking-heading);
		line-height: 1.1;
	}
	.op-prose :global(h2) {
		margin: var(--space-10) 0 var(--space-3);
		font-family: var(--font-display);
		font-weight: var(--weight-semibold);
		font-size: var(--text-2xl);
		letter-spacing: var(--tracking-heading);
		line-height: 1.25;
	}
	.op-prose :global(p:not(.op-eyebrow)),
	.op-prose :global(li) {
		font-size: var(--text-base);
		line-height: var(--leading-normal);
		color: hsl(var(--foreground));
	}
	.op-prose :global(a) {
		color: hsl(var(--primary));
	}
	.op-prose :global(code) {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
	}
</style>
