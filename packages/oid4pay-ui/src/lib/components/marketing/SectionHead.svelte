<!--
	SectionHead: the standard section heading block (eyebrow + display H2 +
	optional lead). `serial` adds a chapter number to the eyebrow ("01 /"). Pass
	`titleContent` instead of `title` when a word needs markup (a coloured word or
	a Marker). Colours come from the --mk-* tokens, so the block reads correctly on
	cream, white and cobalt grounds.
-->
<script lang="ts" module>
	export type SectionHeadAlign = 'start' | 'center';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import Eyebrow from '../primitives/Eyebrow.svelte';
	import type { EyebrowTone } from '../primitives/Eyebrow.svelte';
	import type { Snippet } from 'svelte';

	interface Props {
		title?: string;
		titleContent?: Snippet;
		eyebrow?: string;
		/** Chapter number shown before the eyebrow, e.g. "01". */
		serial?: string;
		lead?: string;
		align?: SectionHeadAlign;
		eyebrowTone?: EyebrowTone;
		class?: string;
		[key: string]: unknown;
	}

	let {
		title = '',
		titleContent = undefined,
		eyebrow = undefined,
		serial = undefined,
		lead = undefined,
		align = 'start',
		eyebrowTone = 'brand',
		class: className = '',
		...rest
	}: Props = $props();
</script>

<div class={cn('op-sectionhead', `op-sectionhead--${align}`, className)} {...rest}>
	{#if eyebrow}
		<Eyebrow tone={eyebrowTone} {serial}>{eyebrow}</Eyebrow>
	{/if}
	<h2 class="op-sectionhead__title">{#if titleContent}{@render titleContent()}{:else}{title}{/if}</h2>
	{#if lead}
		<p class="op-sectionhead__lead">{lead}</p>
	{/if}
</div>

<style>
	.op-sectionhead {
		max-width: 52rem;
		margin-bottom: clamp(2.5rem, 5vw, 3.5rem);
	}
	.op-sectionhead--center {
		margin-inline: auto;
		text-align: center;
	}
	.op-sectionhead__title {
		margin: var(--space-4) 0 0;
		font-family: var(--font-display);
		font-weight: var(--weight-display);
		font-size: var(--text-section);
		letter-spacing: var(--tracking-h1);
		line-height: var(--leading-display);
		color: hsl(var(--mk-text-1, var(--foreground)));
		text-wrap: balance;
	}
	.op-sectionhead__lead {
		margin: var(--space-5) 0 0;
		max-width: 40rem;
		font-size: var(--text-lead);
		line-height: 1.5;
		color: hsl(var(--mk-text-2, var(--muted-foreground)));
		text-wrap: pretty;
	}
	.op-sectionhead--center .op-sectionhead__lead {
		margin-inline: auto;
	}
</style>
