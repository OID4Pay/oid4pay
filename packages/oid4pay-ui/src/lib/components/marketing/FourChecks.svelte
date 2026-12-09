<!--
	FourChecks: the checks a merchant's verifier runs, as four panels in a 2 by
	2 grid. Each panel: a serial and an icon, a title, a sentence, and what
	happens when it fails, with the SDK's refusal code in the machine voice.
	The same four labels appear in the agent run on the home page.
-->
<script lang="ts" module>
	import type { IconName } from './Icon.svelte';

	export interface CheckRow {
		icon: IconName;
		title: string;
		body: string;
		fails?: string;
		/** The refusal code the verifier SDK returns. */
		code?: string;
	}
</script>

<script lang="ts">
	import Icon from './Icon.svelte';

	interface Props {
		items: CheckRow[];
		class?: string;
	}

	let { items, class: className = '' }: Props = $props();
</script>

<ol class="op-checks {className}">
	{#each items as item, i (item.title)}
		<li class="op-checks__cell">
			<div class="op-checks__top">
				<span class="op-checks__icon"><Icon name={item.icon} size={22} /></span>
				<span class="op-checks__serial" aria-hidden="true">{String(i + 1).padStart(2, '0')}</span>
			</div>
			<h3 class="op-checks__title">{item.title}</h3>
			<p class="op-checks__body">{item.body}</p>
			{#if item.fails}
				<p class="op-checks__fails">
					<Icon name="refuse" size={14} />
					<span>{item.fails}</span>
					{#if item.code}<code>{item.code}</code>{/if}
				</p>
			{/if}
		</li>
	{/each}
</ol>

<style>
	.op-checks {
		display: grid;
		gap: clamp(0.875rem, 1.6vw, 1.25rem);
		margin: 0;
		padding: 0;
		list-style: none;
	}
	@media (min-width: 48rem) {
		.op-checks {
			grid-template-columns: repeat(2, minmax(0, 1fr));
		}
	}
	.op-checks__cell {
		display: grid;
		align-content: start;
		gap: 0.75rem;
		padding: clamp(1.5rem, 3vw, 2.25rem);
		border-radius: var(--radius-card);
		background: hsl(var(--mk-surface));
		box-shadow: var(--shadow-card);
	}
	.op-checks__top {
		display: flex;
		align-items: center;
		justify-content: space-between;
		margin-bottom: 0.5rem;
	}
	.op-checks__icon {
		display: grid;
		place-items: center;
		width: 3rem;
		height: 3rem;
		border-radius: 50%;
		background: hsl(var(--cobalt-50));
		color: hsl(var(--mk-accent));
	}
	.op-checks__serial {
		font-family: var(--font-display);
		font-size: 2.25rem;
		font-weight: var(--weight-display);
		line-height: 1;
		letter-spacing: -0.04em;
		color: hsl(var(--cobalt-500));
	}
	.op-checks__title {
		margin: 0;
		font-family: var(--font-display);
		font-size: 1.625rem;
		font-weight: var(--weight-bold);
		letter-spacing: -0.02em;
		line-height: 1.1;
		color: hsl(var(--mk-text-1));
	}
	.op-checks__body {
		margin: 0;
		max-width: 34rem;
		font-size: 1.0625rem;
		line-height: 1.55;
		color: hsl(var(--mk-text-2));
		text-wrap: pretty;
	}
	.op-checks__fails {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.5rem 0.75rem;
		margin: 0.5rem 0 0;
		padding-top: 1rem;
		border-top: 1px solid hsl(var(--mk-line));
		font-size: 0.9375rem;
		color: hsl(var(--mk-text-2));
	}
	.op-checks__fails :global(svg) {
		color: hsl(var(--mk-out));
	}
	.op-checks__fails code {
		padding: 0.3rem 0.6rem;
		border-radius: var(--radius-full);
		background: hsl(var(--mk-out-soft));
		font-family: var(--font-mono);
		font-size: 0.75rem;
		font-weight: var(--weight-medium);
		color: hsl(var(--mk-out));
	}
</style>
