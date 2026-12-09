<!-- CardTitle: renders as <h2> by default so it nests under a page-level <h1>
	without skipping a level; override with level="h3"/"h4" when a Card nests
	inside another titled region. Styled text-2xl / semibold / tight leading +
	tracking. -->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	type HeadingLevel = 'h2' | 'h3' | 'h4';

	interface Props {
		class?: string;
		level?: HeadingLevel;
		children?: Snippet;
	}

	let { class: className = undefined, level = 'h2', children }: Props = $props();
</script>

{#if level === 'h2'}
	<h2 class={cn('op-card-title', className)}>{@render children?.()}</h2>
{:else if level === 'h3'}
	<h3 class={cn('op-card-title', className)}>{@render children?.()}</h3>
{:else}
	<h4 class={cn('op-card-title', className)}>{@render children?.()}</h4>
{/if}

<style>
	.op-card-title {
		margin: 0;
		font-size: var(--text-2xl);
		font-weight: var(--weight-semibold);
		line-height: 1;
		letter-spacing: var(--tracking-heading-sm);
	}
</style>
