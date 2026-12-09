<!--
	PageHeader: the page-level <h1> plus an optional description and action
	clusters. Lay the primary actions in the `actions` snippet and any
	secondary controls in `secondaryActions`; both sit to the right on wide
	viewports and wrap below the title on narrow ones. Matches the wallet
	(text-2xl -> 3xl bold title, muted description, gap-3 action row).
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		title: string;
		description?: string;
		class?: string;
		actions?: Snippet;
		secondaryActions?: Snippet;
	}

	let {
		title,
		description = '',
		class: className = '',
		actions,
		secondaryActions
	}: Props = $props();
</script>

<div class={cn('op-pageheader', className)}>
	<div class="op-pageheader__row">
		<div class="op-pageheader__titles">
			<h1 class="op-pageheader__title">{title}</h1>
			{#if description}
				<p class="op-pageheader__desc">{description}</p>
			{/if}
		</div>

		{#if actions || secondaryActions}
			<div class="op-pageheader__actions">
				{#if secondaryActions}
					<div class="op-pageheader__cluster">{@render secondaryActions()}</div>
				{/if}
				{#if actions}
					<div class="op-pageheader__cluster">{@render actions()}</div>
				{/if}
			</div>
		{/if}
	</div>
</div>

<style>
	.op-pageheader {
		position: relative;
		margin-bottom: var(--space-8);
	}

	.op-pageheader__row {
		position: relative;
		display: flex;
		flex-direction: column;
		gap: var(--space-4);
	}
	@media (min-width: 640px) {
		.op-pageheader__row {
			flex-direction: row;
			align-items: flex-start;
			justify-content: space-between;
		}
	}

	.op-pageheader__titles {
		flex: 1 1 0%;
		min-width: 0;
	}

	.op-pageheader__title {
		margin: 0;
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		color: hsl(var(--foreground));
	}
	@media (min-width: 640px) {
		.op-pageheader__title {
			font-size: var(--text-3xl);
		}
	}

	.op-pageheader__desc {
		margin-top: var(--space-2);
		margin-bottom: 0;
		max-width: 42rem;
		font-size: var(--text-sm);
		color: hsl(var(--muted-foreground));
	}
	@media (min-width: 640px) {
		.op-pageheader__desc {
			font-size: var(--text-base);
		}
	}

	.op-pageheader__actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-3);
	}
	@media (min-width: 640px) {
		.op-pageheader__actions {
			flex-shrink: 0;
		}
	}

	.op-pageheader__cluster {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
</style>
