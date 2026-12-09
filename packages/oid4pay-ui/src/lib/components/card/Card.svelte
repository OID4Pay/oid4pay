<!-- Card: an elevated surface panel (rounded-lg / 1px border / card surface +
	foreground / shadow-sm). -->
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

<div class={cn('op-card', className)} {...rest}>
	{@render children?.()}
</div>

<style>
	.op-card {
		border: 1px solid hsl(var(--border));
		border-radius: var(--radius-lg);
		background-color: hsl(var(--card));
		color: hsl(var(--card-foreground));
		box-shadow: var(--shadow-sm);
	}
</style>
