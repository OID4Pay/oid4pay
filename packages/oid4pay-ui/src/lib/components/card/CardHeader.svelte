<!-- CardHeader: the title/description cluster at the top of a Card
	(flex column, 1.5-unit gap, p-6). -->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		class?: string;
		children?: Snippet;
		[key: string]: unknown;
	}

	let { class: className = undefined, children, ...rest }: Props = $props();
</script>

<div class={cn('op-card-header', className)} {...rest}>
	{@render children?.()}
</div>

<style>
	.op-card-header {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		padding: var(--space-6);
	}
</style>
